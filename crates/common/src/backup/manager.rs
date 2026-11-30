use std::collections::{HashMap, HashSet};
use std::ffi::{OsStr, OsString};
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use anyhow::{bail, ensure, Context};
use rocksdb::backup::BackupEngineInfo;
use serde::{Deserialize, Serialize};
use sov_db::ledger_db::{LedgerDB, SharedLedgerOps};
use sov_db::native_db::NativeDB;
use sov_db::state_db::StateDB;
use tokio::sync::{Mutex, MutexGuard, Semaphore, SemaphorePermit};
use tracing::{info, warn};

use super::utils::{get_backup_engine, restore_from_backup, validate_backup};
use crate::backup::metadata::{self, BackupMetadata};
use crate::NodeType;

/// Configuration for database backups
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BackupConfig {
    /// List of database directories that should be included in backups
    pub backup_dirs: Vec<String>,
}

impl BackupConfig {
    fn new() -> Self {
        let backup_dirs = vec![
            LedgerDB::DB_PATH_SUFFIX.to_string(),
            StateDB::DB_PATH_SUFFIX.to_string(),
            NativeDB::DB_PATH_SUFFIX.to_string(),
        ];

        Self { backup_dirs }
    }
}

/// Manager for creating and restoring database backups while maintaining consistency
/// with L1/L2 block processing.
pub struct BackupManager {
    /// Node kind
    node_type: NodeType,
    /// Optional base path used for backups. Can be overridden via RPC
    base_path: Option<PathBuf>,
    /// Map of path to backupable database
    databases: RwLock<HashMap<String, Arc<sov_schema_db::DB>>>,
    /// Lock to hold during l1 block processing
    l1_processing_lock: Mutex<()>,
    /// Lock to hold during l2 block processing
    l2_processing_lock: Mutex<()>,
    /// Serializes backup creation and background pruning.
    backup_or_prune: Arc<Semaphore>,
    /// Serializes backup creation and purging, which only touch backups.
    backups: Arc<Semaphore>,
    /// Backup configuration. Holds required and optional dirs.
    pub config: BackupConfig,
}

/// A db checkpoint taken for a backup. Its directory is deleted when dropped.
struct BackupCheckpoint {
    /// A new directory next to the db, so that the checkpoint can hard-link the db files.
    dir: PathBuf,
    /// The checkpoint inside `dir`.
    path: PathBuf,
}

impl BackupCheckpoint {
    /// A file in every checkpoint directory that holds the name of the db the checkpoint is of.
    const OWNER_FILE: &'static str = "backup-checkpoint-owner";

    /// The directory that holds `db` and its checkpoints, and the name of the db's directory.
    fn location(db: &sov_schema_db::DB) -> anyhow::Result<(&Path, &OsStr)> {
        let path = db.path();
        let parent = path.parent().context("Database path has no parent")?;
        let name = path.file_name().context("Database path has no name")?;
        Ok((parent, name))
    }

    /// The prefix of the checkpoint directories of the db named `db_name`.
    fn dir_prefix(db_name: &OsStr) -> OsString {
        let mut prefix = OsString::from(".");
        prefix.push(db_name);
        prefix.push(".backup-checkpoint-");
        prefix
    }

    fn create(db: &sov_schema_db::DB) -> anyhow::Result<Self> {
        let (parent, name) = Self::location(db)?;
        let dir = tempfile::Builder::new()
            .prefix(&Self::dir_prefix(name))
            .tempdir_in(parent)
            .context("Failed to create a backup checkpoint directory")?
            .keep();
        let checkpoint = Self {
            path: dir.join("checkpoint"),
            dir,
        };
        // Mark the directory before checkpointing into it, so that a checkpoint that a crash
        // leaves behind can be found and removed.
        std::fs::write(
            checkpoint.dir.join(Self::OWNER_FILE),
            name.as_encoded_bytes(),
        )
        .context("Failed to mark the backup checkpoint directory")?;
        info!("Creating backup checkpoint {}", checkpoint.path.display());
        db.create_checkpoint(&checkpoint.path)?;
        Ok(checkpoint)
    }

    /// Removes the checkpoints that interrupted backups left next to `db`.
    ///
    /// A process that dies during a backup never drops its checkpoints. They hard-link the db
    /// files, so a leftover keeps files that the db has compacted away since, and can take as
    /// much disk as the db itself. Call it only with `db` open and no backup of it running:
    /// RocksDB's lock keeps other processes from opening the db, so they cannot be backing it up.
    ///
    /// Only removes directories that name `db` in their owner file. Others, such as backups that
    /// an operator keeps next to the dbs, are left alone, whatever their name.
    fn remove_interrupted(db: &sov_schema_db::DB) {
        let Ok((parent, name)) = Self::location(db) else {
            return;
        };
        let prefix = Self::dir_prefix(name);
        let entries = match std::fs::read_dir(parent) {
            Ok(entries) => entries,
            Err(e) => {
                warn!(
                    "Failed to look for interrupted backup checkpoints in {}: {e}",
                    parent.display()
                );
                return;
            }
        };
        for entry in entries.flatten() {
            let has_prefix = entry
                .file_name()
                .as_encoded_bytes()
                .starts_with(prefix.as_encoded_bytes());
            // `file_type` does not follow symlinks, so a link is never followed and emptied.
            if !has_prefix || !entry.file_type().is_ok_and(|kind| kind.is_dir()) {
                continue;
            }
            let dir = entry.path();
            let is_owned = std::fs::read(dir.join(Self::OWNER_FILE))
                .is_ok_and(|owner| owner == name.as_encoded_bytes());
            if !is_owned {
                continue;
            }
            info!("Removing interrupted backup checkpoint {}", dir.display());
            if let Err(e) = std::fs::remove_dir_all(&dir) {
                warn!(
                    "Failed to remove interrupted backup checkpoint {}: {e}",
                    dir.display()
                );
            }
        }
    }
}

impl Drop for BackupCheckpoint {
    fn drop(&mut self) {
        if let Err(e) = std::fs::remove_dir_all(&self.dir) {
            warn!(
                "Failed to remove backup checkpoint {}: {e}",
                self.dir.display()
            );
        }
    }
}

/// Information about a created backup
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateBackupInfo {
    /// Node kind
    pub node_type: String,
    /// L2 block height when backup was created
    pub l2_block_height: Option<u64>,
    /// Last scanned L1 block height when backup was created
    pub l1_block_height: Option<u64>,
    /// Full path to the backup directory
    pub backup_path: PathBuf,
    /// Unix timestamp when backup was created
    pub created_at: u64,
    /// Backup id
    pub backup_id: u32,
}

impl BackupManager {
    /// Creates a new BackupManager instance.
    ///
    /// # Arguments
    /// * `node_type` - The citrea node kind associated with the BackupManager
    /// * `base_path` - Optional base_path which will be used for creating backups.
    /// * `config` - Optional config to override required/optional directories
    pub fn new(
        // Todo Wait on https://github.com/chainwayxyz/citrea/pull/1714 and RollupClient enum
        node_type: NodeType,
        base_path: Option<PathBuf>,
        config: Option<BackupConfig>,
    ) -> Self {
        let config = config.unwrap_or_else(BackupConfig::new);

        Self {
            node_type,
            base_path,
            databases: RwLock::new(HashMap::new()),
            l1_processing_lock: Mutex::new(()),
            l2_processing_lock: Mutex::new(()),
            config,
            backup_or_prune: Arc::new(Semaphore::new(1)),
            backups: Arc::new(Semaphore::new(1)),
        }
    }

    /// Acquires a lock for L1 block processing.
    /// Should be held while any L1 block operation is taken
    pub async fn start_l1_processing(&self) -> MutexGuard<'_, ()> {
        self.l1_processing_lock.lock().await
    }

    /// Acquires a lock for L2 block processing.
    /// Should be held while any L2 block operation is taken
    pub async fn start_l2_processing(&self) -> MutexGuard<'_, ()> {
        self.l2_processing_lock.lock().await
    }

    /// Keep backup creation from reading databases during a pruning run.
    pub async fn start_pruning(&self) -> SemaphorePermit<'_> {
        self.backup_or_prune
            .acquire()
            .await
            .expect("backup and pruning semaphore is never closed")
    }

    /// Register a database with the backup manager.
    ///
    /// Also removes the checkpoints that backups interrupted by a crash left next to the database.
    ///
    /// # Arguments
    /// * `path` - Identifier/path for the database (e.g. "ledger", "state", "native-db")
    /// * `db` - Reference to the database instance
    ///
    /// # Returns
    /// * `Ok(())` if registration succeeds
    /// * `Err` if the path is not in the configured backup directories
    ///
    /// # Errors
    /// Returns error if the provided path is not present in backup_dirs configuration
    pub fn register_database(
        &self,
        path: String,
        db: Arc<sov_schema_db::DB>,
    ) -> anyhow::Result<()> {
        ensure!(
            self.config.backup_dirs.contains(&path),
            "Unexpected database identifier"
        );
        // A backup holds the permit for as long as its checkpoints exist, so holding it here
        // keeps the cleanup away from the checkpoints of a backup in progress.
        if let Ok(_permit) = self.backup_or_prune.try_acquire() {
            BackupCheckpoint::remove_interrupted(&db);
        }
        self.databases.write().unwrap().insert(path, db);
        Ok(())
    }

    /// Creates a backup of all the databases held in config at the specified path.
    ///
    /// Holds both L1 and L2 processing locks while it checkpoints the dbs, so that they are
    /// backed up at the same height.
    ///
    /// # Arguments
    /// * `path`      - Base directory where the backup will be created
    /// * `l2_height` - L2 height at which the backup was created
    ///
    /// # Returns
    /// Information about the created backup including block height, path and timestamp
    pub async fn create_backup(
        &self,
        path: Option<PathBuf>,
        ledger_db: &LedgerDB,
    ) -> anyhow::Result<CreateBackupInfo> {
        // Pruning goes first, so that a backup waiting for a purge does not hold up pruning for
        // longer than the purge.
        let permits = Arc::new((
            self.backup_or_prune.clone().acquire_owned().await?,
            self.backups.clone().acquire_owned().await?,
        ));

        let backup_path = path
            .as_ref()
            .or(self.base_path.as_ref())
            .context("Missing path and no backup_path found in config.")?;

        let l1_lock = self.l1_processing_lock.lock().await;
        let l2_lock = self.l2_processing_lock.lock().await;

        let (l1_block_height, l2_block_height) = match self.node_type {
            NodeType::LightClientProver => {
                // Light client prover does not have L2 blocks, so we use L1 height
                (ledger_db.get_last_scanned_l1_height()?.map(|h| h.0), None)
            }
            NodeType::Sequencer | NodeType::FullNode | NodeType::BatchProver => (
                ledger_db.get_last_scanned_l1_height()?.map(|h| h.0),
                ledger_db.get_head_l2_block_height()?,
            ),
        };

        let start_time = Instant::now();
        info!("Starting database backup process...");

        let timestamp = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
        info!(
            "Creating {} backup at path {}",
            self.node_type,
            backup_path.display()
        );

        // Checkpoint every db while no blocks are processed, then back up the checkpoints.
        // Checkpoints hard-link the db files, so this is quick, and blocks processed after
        // the locks are released cannot reach the backup.
        let mut checkpoints = Vec::new();
        {
            let dbs = self.databases.read().unwrap();
            for dir in &self.config.backup_dirs {
                let db = dbs.get(dir).context("Missing required db")?;
                checkpoints.push((backup_path.join(dir), BackupCheckpoint::create(db)?));
            }
        }
        drop(l2_lock);
        drop(l1_lock);

        let mut handles = Vec::new();
        for (path, checkpoint) in checkpoints {
            let permits = permits.clone();
            handles.push(tokio::task::spawn_blocking(move || {
                // The backup can continue even if its RPC request is cancelled.
                let _permits = permits;
                sov_schema_db::DB::backup_checkpoint(&checkpoint.path, &path)
            }));
        }

        let mut backup_id = None;
        for handle in handles {
            let result = handle.await??;

            // Get backup_id from last `BackupEngineInfo` returned from `create_backup`
            // Any database can be used as the three of them should always match on `backup_id`
            let current_id = result.last().map(|v| v.backup_id);
            if backup_id.is_none() {
                backup_id = current_id;
            } else {
                anyhow::ensure!(backup_id == current_id, "Backup id mismatch");
            }
        }

        let backup_id = backup_id.ok_or(anyhow::anyhow!("Failed to get backup_id"))?;
        let info = CreateBackupInfo {
            node_type: self.node_type.to_string(),
            l2_block_height,
            l1_block_height,
            backup_path: backup_path.to_path_buf(),
            created_at: timestamp,
            backup_id,
        };

        info!(
            "Backup process completed successfully in {:.2}s. Backup info: {:?}",
            start_time.elapsed().as_secs_f32(),
            info
        );

        metadata::set_metadata(&backup_path, &info, self.node_type).await?;

        Ok(info)
    }

    /// Atomically restore databases from a backup at backup_path.
    ///
    /// # Safety Guarantees
    /// - Validates backup integrity before starting restoration
    /// - Uses temporary directory for restoration to prevent partial/corrupted restores
    /// - Preserves existing database by renaming it with .bak extension if present
    /// - Performs atomic rename operations for final restoration
    ///
    /// # Process
    /// 1. Validates backup integrity via validate_backup()
    /// 2. Creates a temporary directory with .tmp extension
    /// 3. Restores all required databases to temp directory
    /// 4. Restores any optional databases if present in backup
    /// 5. If original database exists, keeps a raw fs backup and rename it to .bak
    /// 6. Atomically renames temp directory to target location
    ///
    /// # Arguments
    /// * `db_path` - Target path where databases should be restored
    /// * `backup_path` - Source backup path containing database backups
    ///
    /// # Errors
    /// Returns error if:
    /// - Backup validation fails
    /// - Any required database fails to restore
    /// - File system operations (create/rename) fail
    /// ```
    pub fn restore_dbs_from_backup<P: AsRef<Path>>(
        &self,
        db_path: P,
        backup_path: P,
        backup_id: u32,
    ) -> anyhow::Result<()> {
        // Validate backup before trying to restore
        self.validate_backup(&backup_path)?;

        let start_time = Instant::now();
        info!("Starting database restore process...");

        let original_path = db_path.as_ref();
        let backup_path = backup_path.as_ref();
        info!(
            "Restoring from backup at path {} to {}",
            backup_path.display(),
            original_path.display()
        );
        let timestamp = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
        let tmp_path = original_path.with_extension(format!("tmp-{timestamp}"));
        info!("Using {} as temporary restore path", tmp_path.display());

        for dir in &self.config.backup_dirs {
            let dir_start = Instant::now();
            info!("Restoring {dir} database");
            let backup_path = backup_path.join(dir);
            let path = tmp_path.join(dir);
            restore_from_backup(path, backup_path, backup_id)?;
            info!(
                "{dir} database restore completed in {:.2}s",
                dir_start.elapsed().as_secs_f32()
            );
        }

        if original_path.exists() {
            info!(
                "Database path already exists: {}, backing up to {}.bak-{timestamp}",
                original_path.display(),
                original_path.display()
            );

            std::fs::rename(
                original_path,
                original_path.with_extension(format!("bak-{timestamp}")),
            )
            .context("Failed to backup existing database")?;
        }
        std::fs::rename(&tmp_path, original_path)?;

        info!(
            "Successfully restored databases from backup at {} to {} in {:.2}s",
            backup_path.display(),
            original_path.display(),
            start_time.elapsed().as_secs_f32(),
        );
        Ok(())
    }

    /// Validates the integrity of a backup directory.
    ///
    /// Checks that:
    /// - All required directories exist and are not empty
    /// - Each database backup can be validated
    /// - Optional directories are validated if present
    ///
    /// # Arguments
    /// * `backup_path` - Path to the backup directory to validate
    pub fn validate_backup<P: AsRef<Path>>(&self, backup_path: P) -> anyhow::Result<()> {
        let backup_path = backup_path.as_ref();

        if !backup_path.exists() {
            bail!("Backup directory does not exist: {backup_path:?}");
        }

        let mut sizes = HashSet::new();
        for dir in &self.config.backup_dirs {
            let path = backup_path.join(dir);
            if !path.exists() {
                bail!("Missing required directory '{dir}' in backup");
            }

            if path.read_dir()?.next().is_none() {
                bail!("Directory '{dir}' is empty ");
            }

            let backup_size = validate_backup(&path)?;
            sizes.insert(backup_size);
        }

        if sizes.len() != 1 {
            bail!("Backup is corrupted. Each sub-dir should have the same number of incremental backups")
        }

        Ok(())
    }

    pub(super) fn get_backup_info<P: AsRef<Path>>(
        &self,
        backup_path: P,
    ) -> anyhow::Result<HashMap<String, Vec<BackupEngineInfo>>> {
        let backup_path = backup_path.as_ref();
        if !backup_path.exists() {
            bail!("Backup directory does not exist: {backup_path:?}");
        }

        let mut map = HashMap::new();

        for dir in &self.config.backup_dirs {
            let engine = get_backup_engine(backup_path.join(dir))?;
            map.insert(dir.to_string(), engine.get_backup_info());
        }

        Ok(map)
    }

    /// Purges backup files up to the specified backup_id.
    ///
    /// # Arguments
    /// * `backup_path` - Path to the backup directory containing database backups
    /// * `num_to_keep` - Optional. How many backup to keep.
    /// * `backup_id` - Optional. Required if num_to_keep is None. The backup ID up to which backups should be purged
    ///
    /// # Returns
    /// * `Ok(())` if all purging operations succeeded
    /// * `Err` if backup_path doesn't exist or if RocksDB purging fails
    pub async fn purge_backup(
        &self,
        backup_path: PathBuf,
        num_to_keep: Option<u32>,
        backup_id: Option<u32>,
    ) -> anyhow::Result<()> {
        // Purging does not read the databases, so it can run during a pruning run.
        let _permit = self.backups.acquire().await?;

        if !backup_path.exists() {
            bail!("Backup directory does not exist: {backup_path:?}");
        }

        let start_time = Instant::now();

        let backup_id = match (backup_id, num_to_keep) {
            (Some(backup_id), None) => backup_id,
            (None, Some(keep)) => {
                info!("Starting backup purge process keeping {keep} most recent backups");
                let metadata_path = backup_path.join(".metadata");
                if !metadata_path.exists() {
                    bail!("Metadata file not found at {}", metadata_path.display());
                }

                let content = std::fs::read_to_string(&metadata_path)?;
                let metadata: BackupMetadata = serde_json::from_str(&content)?;

                if metadata.backups.len() <= keep as usize {
                    warn!(
                        "No backups to purge: {} backups exist, requested to keep {}",
                        metadata.backups.len(),
                        keep
                    );
                    return Ok(());
                }

                let skip_count = metadata.backups.len() - keep as usize;
                let threshold_id = *metadata
                    .backups
                    .keys()
                    .nth(skip_count)
                    .context("Could not determine threshold backup ID")?;

                info!("Keep backups up to id {threshold_id}");
                threshold_id
            }
            _ => bail!("Only one of backup_id or num_to_keep must be specified"),
        };

        metadata::backup_metadata_file(&backup_path).await?;
        metadata::update_metadata_after_purge(&backup_path, backup_id).await?;

        match self.delete_backups(&backup_path, backup_id).await {
            Ok(()) => {
                let _ = metadata::remove_metadata_backup(&backup_path).await;
                info!(
                    "Backup purge process completed successfully in {:.2}s",
                    start_time.elapsed().as_secs_f32(),
                );
                Ok(())
            }
            Err(e) => {
                metadata::restore_metadata_backup(&backup_path)
                    .await
                    .context("Failed to restore metadata backup after deletion failure")?;
                Err(e)
            }
        }
    }

    async fn delete_backups(&self, backup_path: &Path, backup_id: u32) -> anyhow::Result<()> {
        for dir in &self.config.backup_dirs {
            let path = backup_path.join(dir);
            info!("Deleting physical backups in {dir}");

            let mut engine = get_backup_engine(&path)?;
            let backup_info = engine.get_backup_info();

            let num_to_purge = backup_info
                .iter()
                .filter(|info| info.backup_id < backup_id)
                .count();

            if num_to_purge == 0 {
                info!("No backups to purge in {dir}");
                continue;
            }

            let num_backups_to_keep = backup_info.len() - num_to_purge;

            info!("Deleting {num_to_purge} backups and keeping {num_backups_to_keep} in {dir}");
            engine
                .purge_old_backups(num_backups_to_keep)
                .with_context(|| format!("Failed to purge backups in directory {dir}"))?;

            info!("Successfully deleted backups in {dir}");
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use sov_db::rocks_db_config::RocksdbConfig;
    use sov_db::schema::tables::ModuleAccessoryState;

    use super::*;

    #[test]
    fn test_backup_checkpoint_owns_its_directory() {
        let dir = tempfile::tempdir().unwrap();
        let config = RocksdbConfig::new(dir.path(), None, None);
        let db = NativeDB::setup_schema_db(&config).unwrap();
        let unrelated = db.path().with_extension("backup-checkpoint");
        std::fs::create_dir(&unrelated).unwrap();
        std::fs::write(unrelated.join("file"), b"keep").unwrap();

        let first = BackupCheckpoint::create(&db).unwrap();
        let second = BackupCheckpoint::create(&db).unwrap();
        assert_eq!(first.dir.parent(), db.path().parent());
        let checkpoint_dir = first.dir.clone();
        assert_ne!(checkpoint_dir, second.dir);

        drop(first);
        assert!(!checkpoint_dir.exists());
        assert!(second.path.is_dir());
        assert_eq!(std::fs::read(unrelated.join("file")).unwrap(), b"keep");
    }

    #[test]
    fn test_registering_a_db_removes_checkpoints_of_interrupted_backups() {
        let dir = tempfile::tempdir().unwrap();
        let config = RocksdbConfig::new(dir.path(), None, None);
        let db = Arc::new(NativeDB::setup_schema_db(&config).unwrap());
        // A process that dies during a backup never drops its checkpoint.
        let interrupted = BackupCheckpoint::create(&db).unwrap();
        let interrupted_dir = interrupted.dir.clone();
        std::mem::forget(interrupted);
        let unrelated = db.path().with_extension("backup-checkpoint");
        std::fs::create_dir(&unrelated).unwrap();

        let manager = BackupManager::new(NodeType::FullNode, None, None);
        manager
            .register_database(NativeDB::DB_PATH_SUFFIX.to_string(), db.clone())
            .unwrap();

        assert!(!interrupted_dir.exists());
        assert!(unrelated.is_dir());
        // Checkpoints still work once the leftover is gone.
        assert!(BackupCheckpoint::create(&db).unwrap().path.is_dir());
    }

    #[test]
    fn test_registering_a_db_removes_only_checkpoints_it_owns() {
        let dir = tempfile::tempdir().unwrap();
        let config = RocksdbConfig::new(dir.path(), None, None);
        let native_db = Arc::new(NativeDB::setup_schema_db(&config).unwrap());
        let ledger_db = LedgerDB::with_config(&config).unwrap().inner();
        let interrupted = |db: &sov_schema_db::DB| {
            let checkpoint = BackupCheckpoint::create(db).unwrap();
            let dir = checkpoint.dir.clone();
            std::mem::forget(checkpoint);
            dir
        };
        let native_leftover = interrupted(&native_db);
        let ledger_leftover = interrupted(&ledger_db);
        // An operator may keep backups next to the dbs, under names like the checkpoints'.
        let storage = native_db.path().parent().unwrap();
        let backups = [
            storage.join(".backup-checkpoint-daily"),
            storage.join(format!(
                ".{}.backup-checkpoint-daily",
                NativeDB::DB_PATH_SUFFIX
            )),
        ];
        for backup in &backups {
            std::fs::create_dir(backup).unwrap();
            std::fs::write(backup.join("file"), b"keep").unwrap();
        }

        let manager = BackupManager::new(NodeType::FullNode, None, None);
        manager
            .register_database(NativeDB::DB_PATH_SUFFIX.to_string(), native_db)
            .unwrap();
        assert!(!native_leftover.exists());
        assert!(ledger_leftover.is_dir());
        for backup in &backups {
            assert_eq!(std::fs::read(backup.join("file")).unwrap(), b"keep");
        }

        manager
            .register_database(LedgerDB::DB_PATH_SUFFIX.to_string(), ledger_db)
            .unwrap();
        assert!(!ledger_leftover.exists());
        for backup in &backups {
            assert_eq!(std::fs::read(backup.join("file")).unwrap(), b"keep");
        }
    }

    #[tokio::test]
    async fn test_purging_backups_does_not_wait_for_pruning() {
        let dir = tempfile::tempdir().unwrap();
        let manager = BackupManager::new(NodeType::FullNode, None, None);
        let _pruning = manager.start_pruning().await;

        let purge = manager.purge_backup(dir.path().to_path_buf(), Some(1), None);
        let error = tokio::time::timeout(Duration::from_secs(10), purge)
            .await
            .expect("Purging should not wait for pruning")
            .unwrap_err();
        // The directory holds no backups, so the purge stops once it looks for them.
        assert!(error.to_string().contains("Metadata file not found"));
    }

    #[test]
    fn test_backup_excludes_blocks_processed_after_the_locks_are_released() {
        // With one blocking thread, which the test keeps busy, the backup's blocking work
        // cannot start until a block has been processed after the locks were released.
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .max_blocking_threads(1)
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            let dir = tempfile::tempdir().unwrap();
            let db_path = dir.path().join("db");
            let config = RocksdbConfig::new(&db_path, None, None);
            let ledger_db = LedgerDB::with_config(&config).unwrap();
            let native_db = Arc::new(NativeDB::setup_schema_db(&config).unwrap());
            let manager = Arc::new(BackupManager::new(NodeType::FullNode, None, None));
            for (dir, db) in [
                (LedgerDB::DB_PATH_SUFFIX, ledger_db.inner()),
                (
                    StateDB::DB_PATH_SUFFIX,
                    Arc::new(StateDB::setup_schema_db(&config).unwrap()),
                ),
                (NativeDB::DB_PATH_SUFFIX, native_db.clone()),
            ] {
                manager.register_database(dir.to_string(), db).unwrap();
            }
            let key = |name: &[u8]| (name.to_vec(), 1);
            native_db
                .put::<ModuleAccessoryState>(&key(b"before"), &Some(vec![1]))
                .unwrap();

            let (release, blocked) = std::sync::mpsc::channel::<()>();
            let blocker = tokio::task::spawn_blocking(move || blocked.recv());
            let backup_path = dir.path().join("backup");
            // Holding the L2 lock keeps the backup from releasing the L1 lock before it is seen.
            let l2_lock = manager.start_l2_processing().await;
            let backup = tokio::spawn({
                let manager = manager.clone();
                let ledger_db = ledger_db.clone();
                let backup_path = backup_path.clone();
                async move { manager.create_backup(Some(backup_path), &ledger_db).await }
            });

            tokio::time::timeout(Duration::from_secs(10), async {
                // Let the backup checkpoint after it takes the L1 lock, then process a block.
                while manager.l1_processing_lock.try_lock().is_ok() {
                    tokio::task::yield_now().await;
                }
                drop(l2_lock);
                let _lock = manager.start_l1_processing().await;
                native_db
                    .put::<ModuleAccessoryState>(&key(b"after"), &Some(vec![2]))
                    .unwrap();
            })
            .await
            .expect("The backup should acquire and release the L1 lock before copying");
            release.send(()).unwrap();
            blocker.await.unwrap().unwrap();
            let info = backup.await.unwrap().unwrap();

            let restore_path = dir.path().join("restored");
            manager
                .restore_dbs_from_backup(&restore_path, &backup_path, info.backup_id)
                .unwrap();
            let restored =
                NativeDB::setup_schema_db(&RocksdbConfig::new(&restore_path, None, None)).unwrap();
            assert_eq!(
                restored
                    .get::<ModuleAccessoryState>(&key(b"before"))
                    .unwrap(),
                Some(Some(vec![1]))
            );
            assert_eq!(
                restored
                    .get::<ModuleAccessoryState>(&key(b"after"))
                    .unwrap(),
                None
            );
        });
    }
}
