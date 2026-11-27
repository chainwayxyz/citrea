//! Temporary A/B benchmark for the state and native DB rollback scans.
//!
//! Wire it up with `#[cfg(test)] mod bench;` in `rollback/mod.rs`, then run
//! CARGO_PROFILE_RELEASE_LTO=false CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16 SKIP_GUEST_BUILD=1 \
//!   cargo nextest run -p citrea-storage-ops --release --run-ignored only \
//!   -E 'test(bench_rollback_scans)' --no-capture
//! BENCH_* variables set the dataset, see `Params::from_env`.

use std::hash::{DefaultHasher, Hasher};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use sov_db::native_db::NativeDB;
use sov_db::rocks_db_config::RocksdbConfig;
use sov_db::schema::tables::{JmtValues, ModuleAccessoryState};
use sov_db::state_db::StateDB;
use sov_schema_db::rocksdb::WriteBatch;
use sov_schema_db::schema::{KeyEncoder, ValueCodec};
use sov_schema_db::{Schema, DB};

type RollbackFn = Box<dyn Fn(Arc<DB>, u64) -> anyhow::Result<()>>;

/// The code before the optimization pass, verbatim.
mod baseline {
    use std::sync::Arc;

    use sov_db::schema::tables::{JmtNodes, JmtValues, ModuleAccessoryState, StaleNodes};
    use sov_schema_db::rocksdb::{IteratorMode, WriteBatch};
    use sov_schema_db::schema::KeyEncoder;
    use sov_schema_db::{ScanDirection, Schema};

    pub(super) fn rollback_state_db(
        state_db: Arc<sov_schema_db::DB>,
        target_version: u64,
    ) -> anyhow::Result<()> {
        let Some(first_discarded_version) = target_version.checked_add(1) else {
            return Ok(());
        };
        let mut batch = WriteBatch::default();
        let first_discarded_key = first_discarded_version.to_be_bytes();
        for cf_name in [JmtNodes::COLUMN_FAMILY_NAME, StaleNodes::COLUMN_FAMILY_NAME] {
            let cf_handle = state_db.get_cf_handle(cf_name)?;
            let Some((last_key, _)) = state_db
                .iter_cf(cf_handle, Some(IteratorMode::End))
                .next()
                .transpose()?
            else {
                continue;
            };
            if *last_key >= first_discarded_key[..] {
                let mut range_end = last_key.into_vec();
                range_end.push(0);
                batch.delete_range_cf(
                    cf_handle,
                    first_discarded_key.as_slice(),
                    range_end.as_slice(),
                );
            }
        }
        let values_cf_handle = state_db.get_cf_handle(JmtValues::COLUMN_FAMILY_NAME)?;
        let mut values = state_db.iter::<JmtValues>()?;
        values.seek_to_first();
        while let Some(value) = values.next() {
            let (key, version) = value?.key;
            if version > target_version {
                let encoded_key =
                    <(Vec<u8>, u64) as KeyEncoder<JmtValues>>::encode_key(&(key, version))?;
                batch.delete_cf(values_cf_handle, encoded_key);
            } else {
                values.seek(&(key.as_slice(), first_discarded_version))?;
            }
        }
        state_db.write(batch)?;
        state_db.flush()?;
        Ok(())
    }

    pub(super) fn rollback_native_db(
        native_db: Arc<sov_schema_db::DB>,
        target_version: u64,
    ) -> anyhow::Result<()> {
        let mut iter = native_db.iter_with_direction::<ModuleAccessoryState>(
            Default::default(),
            ScanDirection::Backward,
        )?;
        iter.seek_to_last();
        let mut keys_to_delete = vec![];
        for entry in iter {
            let entry = entry?;
            if entry.key.1 > target_version {
                keys_to_delete.push(entry.key);
            }
        }
        native_db.delete_batch::<ModuleAccessoryState>(keys_to_delete)?;
        native_db.flush()?;
        Ok(())
    }
}

fn env_u64(name: &str, default: u64) -> u64 {
    std::env::var(name)
        .ok()
        .map(|v| v.parse().unwrap())
        .unwrap_or(default)
}

/// Deterministic xorshift, so every golden DB with the same parameters is identical.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}

struct Params {
    blocks: u64,
    cold_keys: u64,
    warm_keys: u64,
    warm_versions: u64,
    hot_keys: u64,
    pareto_keys: u64,
    native_unique: u64,
    native_versioned: u64,
    native_hot: u64,
}

impl Params {
    fn from_env() -> Self {
        Self {
            blocks: env_u64("BENCH_BLOCKS", 200_000),
            cold_keys: env_u64("BENCH_COLD_KEYS", 2_000_000),
            warm_keys: env_u64("BENCH_WARM_KEYS", 200_000),
            warm_versions: env_u64("BENCH_WARM_VERSIONS", 10),
            hot_keys: env_u64("BENCH_HOT_KEYS", 20),
            pareto_keys: env_u64("BENCH_PARETO_KEYS", 0),
            native_unique: env_u64("BENCH_NATIVE_UNIQUE", 3_000_000),
            native_versioned: env_u64("BENCH_NATIVE_VERSIONED", 200_000),
            native_hot: env_u64("BENCH_NATIVE_HOT", 10),
        }
    }

    fn id(&self) -> String {
        format!(
            "rand-b{}-c{}-w{}x{}-h{}-p{}-nu{}-nv{}-nh{}",
            self.blocks,
            self.cold_keys,
            self.warm_keys,
            self.warm_versions,
            self.hot_keys,
            self.pareto_keys,
            self.native_unique,
            self.native_versioned,
            self.native_hot
        )
    }

    /// Versions are L2 heights plus one, as the nodes commit them.
    fn random_version(&self, rng: &mut Rng) -> u64 {
        rng.below(self.blocks) + 2
    }
}

struct Writer<'a> {
    db: &'a DB,
    cf: &'a sov_schema_db::rocksdb::ColumnFamily,
    batch: WriteBatch,
    rows: u64,
}

impl<'a> Writer<'a> {
    fn new(db: &'a DB, cf_name: &str) -> Self {
        Self {
            db,
            cf: db.get_cf_handle(cf_name).unwrap(),
            batch: WriteBatch::default(),
            rows: 0,
        }
    }

    fn put(&mut self, key: Vec<u8>, value: Vec<u8>) {
        self.batch.put_cf(self.cf, key, value);
        self.rows += 1;
        if self.batch.len() >= 100_000 {
            self.db.write(std::mem::take(&mut self.batch)).unwrap();
        }
    }

    fn finish(mut self) -> u64 {
        self.db.write(std::mem::take(&mut self.batch)).unwrap();
        self.rows
    }
}

fn state_key(prefix: &str, i: u64) -> Vec<u8> {
    // Module prefixes followed by a hashed map key, like the sov module state keys.
    let mut key = format!("{prefix}/").into_bytes();
    let mut h = DefaultHasher::new();
    h.write_u64(i);
    key.extend_from_slice(&h.finish().to_be_bytes());
    key.extend_from_slice(&i.to_be_bytes());
    let mut rng = Rng(h.finish() | 1);
    key.extend_from_slice(&random_bytes(&mut rng, 20));
    key
}

/// Incompressible bytes, like the hashes and balances the nodes store.
fn random_bytes(rng: &mut Rng, len: usize) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(len + 8);
    while bytes.len() < len {
        bytes.extend_from_slice(&rng.next().to_le_bytes());
    }
    bytes.truncate(len);
    bytes
}

fn jmt_row(rng: &mut Rng, key: &[u8], version: u64, value_len: usize) -> (Vec<u8>, Vec<u8>) {
    let k = <(&[u8], u64) as KeyEncoder<JmtValues>>::encode_key(&(key, version)).unwrap();
    let v = <Option<Vec<u8>> as ValueCodec<JmtValues>>::encode_value(&Some(random_bytes(
        rng, value_len,
    )))
    .unwrap();
    (k, v)
}

fn native_row(rng: &mut Rng, key: &[u8], version: u64, value_len: usize) -> (Vec<u8>, Vec<u8>) {
    let k = <(Vec<u8>, u64) as KeyEncoder<ModuleAccessoryState>>::encode_key(&(
        key.to_vec(),
        version,
    ))
    .unwrap();
    let v = <Option<Vec<u8>> as ValueCodec<ModuleAccessoryState>>::encode_value(&Some(
        random_bytes(rng, value_len),
    ))
    .unwrap();
    (k, v)
}

fn open(path: &Path) -> (Arc<DB>, Arc<DB>) {
    let config = RocksdbConfig::new(path, None, None);
    (
        Arc::new(StateDB::setup_schema_db(&config).unwrap()),
        Arc::new(NativeDB::setup_schema_db(&config).unwrap()),
    )
}

fn wait_for_compactions(db: &DB, cf_name: &str) {
    loop {
        let pending = db.get_property(cf_name, "rocksdb.compaction-pending").unwrap();
        let running = db
            .get_property(cf_name, "rocksdb.num-running-compactions")
            .unwrap();
        if pending == 0 && running == 0 {
            return;
        }
        std::thread::sleep(Duration::from_millis(200));
    }
}

fn generate(p: &Params, path: &Path) {
    let (state, native) = open(path);
    let mut rng = Rng(0x9e37_79b9_7f4a_7c15);

    let mut w = Writer::new(&state, JmtValues::COLUMN_FAMILY_NAME);
    for i in 0..p.cold_keys {
        let key = state_key("Evm/s", i);
        for _ in 0..1 + rng.below(2) {
            let (k, v) = { let version = p.random_version(&mut rng); jmt_row(&mut rng, &key, version, 32) };
            w.put(k, v);
        }
    }
    for i in 0..p.warm_keys {
        let key = state_key("Evm/a", i);
        for _ in 0..p.warm_versions {
            let (k, v) = { let version = p.random_version(&mut rng); jmt_row(&mut rng, &key, version, 64) };
            w.put(k, v);
        }
    }
    for i in 0..p.hot_keys {
        let key = state_key("L2BlockRuleEnforcer/x", i);
        for version in 2..=p.blocks + 1 {
            let (k, v) = jmt_row(&mut rng, &key, version, 32);
            w.put(k, v);
        }
    }
    for i in 0..p.pareto_keys {
        // Heavy-tailed version counts: most keys are written a few times, a few very often.
        let u = (rng.below(1 << 30) + 1) as f64 / (1u64 << 30) as f64;
        let versions = (u.powf(-1.0 / 1.1) as u64).clamp(1, 10_000);
        let key = state_key("Evm/p", i);
        for _ in 0..versions {
            let version = p.random_version(&mut rng);
            let (k, v) = jmt_row(&mut rng, &key, version, 48);
            w.put(k, v);
        }
    }
    let state_rows = w.finish();

    let mut w = Writer::new(&native, ModuleAccessoryState::COLUMN_FAMILY_NAME);
    for i in 0..p.native_unique {
        // Blocks, transactions and receipts are written once, at the version of their block.
        let table = ["E/blocks/e", "E/transactions/e", "E/receipts/e"][(i % 3) as usize];
        let mut key = table.as_bytes().to_vec();
        key.extend_from_slice(&(i / 3).to_le_bytes());
        let version = 2 + (i / 3) * p.blocks / (p.native_unique / 3 + 1);
        let (k, v) = { let len = 200 + rng.below(400) as usize; native_row(&mut rng, &key, version, len) };
        w.put(k, v);
    }
    for i in 0..p.native_versioned {
        let key = state_key("E/m", i);
        for _ in 0..5 {
            let (k, v) = { let version = p.random_version(&mut rng); native_row(&mut rng, &key, version, 40) };
            w.put(k, v);
        }
    }
    for i in 0..p.native_hot {
        let key = state_key("E/head", i);
        for version in 2..=p.blocks + 1 {
            let (k, v) = native_row(&mut rng, &key, version, 80);
            w.put(k, v);
        }
    }
    let native_rows = w.finish();

    state.flush().unwrap();
    native.flush().unwrap();
    wait_for_compactions(&state, JmtValues::COLUMN_FAMILY_NAME);
    wait_for_compactions(&native, ModuleAccessoryState::COLUMN_FAMILY_NAME);
    println!("generated {state_rows} state rows, {native_rows} native rows");
}

/// Hashes every key `cf_name` holds, to compare what two rollbacks leave behind.
fn digest(db: &DB, cf_name: &str) -> (u64, u64) {
    let cf = db.get_cf_handle(cf_name).unwrap();
    let mut h = DefaultHasher::new();
    let mut n = 0;
    for record in db.iter_cf(cf, None) {
        let (k, _) = record.unwrap();
        h.write(&k);
        n += 1;
    }
    (n, h.finish())
}

fn clone_dir(from: &Path, to: &Path) {
    let _ = std::fs::remove_dir_all(to);
    // APFS clones share the blocks, so every run starts from identical files.
    let status = std::process::Command::new("cp")
        .arg("-c")
        .arg("-R")
        .arg(from)
        .arg(to)
        .status()
        .unwrap();
    assert!(status.success());
}

fn time_one(
    golden: &Path,
    run_dir: &Path,
    cf_name: &str,
    state: bool,
    f: &RollbackFn,
    target_version: u64,
) -> (Duration, (u64, u64)) {
    clone_dir(golden, run_dir);
    let dbs = open(run_dir);
    let db = if state { dbs.0.clone() } else { dbs.1.clone() };
    let start = Instant::now();
    f(db.clone(), target_version).unwrap();
    let elapsed = start.elapsed();
    let digest = digest(&db, cf_name);
    drop(db);
    drop(dbs);
    (elapsed, digest)
}

fn median(mut v: Vec<Duration>) -> Duration {
    v.sort();
    v[v.len() / 2]
}

fn variants(state: bool) -> Vec<(String, RollbackFn)> {
    if state {
        vec![
            ("baseline".into(), Box::new(baseline::rollback_state_db)),
            ("current".into(), Box::new(super::state::rollback_state_db)),
        ]
    } else {
        vec![
            ("baseline".into(), Box::new(baseline::rollback_native_db)),
            ("current".into(), Box::new(super::native::rollback_native_db)),
        ]
    }
}

#[test]
#[ignore = "benchmark"]
fn bench_rollback_scans() {
    let p = Params::from_env();
    let base = PathBuf::from(
        std::env::var("BENCH_DIR").unwrap_or_else(|_| "/tmp/rollback-bench".to_string()),
    );
    let golden = base.join(p.id());
    if !golden.join("done").exists() {
        let _ = std::fs::remove_dir_all(&golden);
        std::fs::create_dir_all(&golden).unwrap();
        let start = Instant::now();
        generate(&p, &golden);
        std::fs::write(golden.join("done"), "").unwrap();
        println!("generation took {:?}", start.elapsed());
    }
    let run_dir = base.join("run");
    let reps = env_u64("BENCH_REPS", 3);
    let only = std::env::var("BENCH_ONLY").unwrap_or_default();
    let discards: Vec<u64> = std::env::var("BENCH_DISCARDS")
        .unwrap_or_else(|_| "1,1000".to_string())
        .split(',')
        .map(|x| x.parse().unwrap())
        .collect();
    let tip = p.blocks + 1;

    for (db_name, cf_name, state) in [
        ("state", JmtValues::COLUMN_FAMILY_NAME, true),
        ("native", ModuleAccessoryState::COLUMN_FAMILY_NAME, false),
    ] {
        if !only.is_empty() && only != db_name {
            continue;
        }
        let variants = variants(state);
        for &discarded in &discards {
            let target_version = tip - discarded;
            let mut times = vec![vec![]; variants.len()];
            let mut digests = vec![None; variants.len()];
            // Interleave the variants so drift in the machine's state hits them alike.
            for _ in 0..reps {
                for (i, (_, f)) in variants.iter().enumerate() {
                    let (t, d) = time_one(&golden, &run_dir, cf_name, state, f, target_version);
                    times[i].push(t);
                    assert!(digests[i].is_none_or(|prev| prev == d));
                    digests[i] = Some(d);
                }
            }
            let base_median = median(times[0].clone());
            for (i, (name, _)) in variants.iter().enumerate() {
                let m = median(times[i].clone());
                println!(
                    "{db_name:6} discard {discarded:4}: {name:12} median {:>9.3?} ({:>5.2}x)  all {:?}  rows left {}",
                    m,
                    base_median.as_secs_f64() / m.as_secs_f64(),
                    times[i],
                    digests[i].unwrap().0
                );
            }
            assert!(
                digests.iter().all(|d| *d == digests[0]),
                "variants disagree: {digests:?}"
            );
        }
    }
    let _ = std::fs::remove_dir_all(&run_dir);
}
