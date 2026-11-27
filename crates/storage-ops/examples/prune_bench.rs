//! Local pruning benchmark (not part of the branch).
//!
//! Generates a ledger, state and native DB shaped like a full node's, then times
//! `Pruner::prune` for each DB on its own and for all of them together.
//!
//! Knobs (env): BLOCKS, TXS, KEYS, UPDATES, RUNS, BENCH_DIR, ONLY (ledger|state|native|all).
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::time::{Duration, Instant};

use citrea_common::{NodeType, PruningConfig};
use citrea_storage_ops::pruning::Pruner;
use jmt::storage::TreeWriter;
use jmt::KeyHash;
use sov_db::ledger_db::{LedgerDB, SharedLedgerOps};
use sov_db::native_db::NativeDB;
use sov_db::rocks_db_config::RocksdbConfig;
use sov_db::schema::tables::L2BlockByNumber;
use sov_db::schema::types::l2_block::{StoredL2Block, StoredTransaction};
use sov_db::schema::types::L2BlockNumber;
use sov_db::state_db::StateDB;
use sov_schema_db::SchemaBatch;

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn bytes32(&mut self) -> [u8; 32] {
        let mut out = [0; 32];
        for chunk in out.chunks_mut(8) {
            chunk.copy_from_slice(&self.next().to_le_bytes());
        }
        out
    }
}

fn env(name: &str, default: u64) -> u64 {
    std::env::var(name)
        .ok()
        .map(|v| v.parse().expect(name))
        .unwrap_or(default)
}

struct Params {
    blocks: u64,
    txs: u64,
    keys: u64,
    updates: u64,
}

fn build_state(path: &Path, p: &Params) {
    let db = Arc::new(StateDB::setup_schema_db(&RocksdbConfig::new(path, None, None)).unwrap());
    let mut rng = Rng(0x5eed);
    let key_hashes: Vec<KeyHash> = (0..p.keys).map(|_| KeyHash(rng.bytes32())).collect();
    let preimages: Vec<Vec<u8>> = (0..p.keys)
        .map(|i| format!("E/a/{i:016}").into_bytes())
        .collect();
    let state = StateDB::new(db.clone());
    state
        .put_preimages(
            key_hashes
                .iter()
                .copied()
                .zip(preimages.iter().map(|k| &k[..])),
        )
        .unwrap();
    db.write_schemas(state.freeze().unwrap()).unwrap();

    let write = |version: u64, keys: &mut dyn Iterator<Item = KeyHash>, rng: &mut Rng| {
        let state = StateDB::new(db.clone());
        let tree = jmt::Sha256Jmt::new(&state);
        let mut value = vec![0u8; 64];
        let updates: Vec<_> = keys
            .map(|key| {
                value[..8].copy_from_slice(&rng.next().to_le_bytes());
                (key, Some(value.clone()))
            })
            .collect();
        let (_, update) = tree.put_value_set(updates, version).unwrap();
        state.write_node_batch(&update.node_batch).unwrap();
        state
            .set_stale_nodes(&update.stale_node_index_batch)
            .unwrap();
        db.write_schemas(state.freeze().unwrap()).unwrap();
    };

    write(0, &mut std::iter::empty(), &mut rng);
    write(1, &mut key_hashes.iter().copied(), &mut rng);
    // Block n is written at version n + 1. A few hot keys change every block, like the
    // block hash ring buffer and the coinbase, and the rest at random.
    let hot = 8.min(p.keys);
    for block in 1..=p.blocks {
        let mut picks: Vec<KeyHash> = key_hashes[..hot as usize].to_vec();
        for _ in 0..p.updates {
            picks.push(key_hashes[(rng.next() % p.keys) as usize]);
        }
        picks.sort_by_key(|k| k.0);
        picks.dedup();
        write(block + 1, &mut picks.into_iter(), &mut rng);
    }
    db.flush().unwrap();
}

fn vec_key(prefix: &[u8], index: u64) -> Vec<u8> {
    let mut key = prefix.to_vec();
    key.extend_from_slice(&index.to_le_bytes());
    key
}

fn build_native(path: &Path, p: &Params) {
    let db = Arc::new(NativeDB::setup_schema_db(&RocksdbConfig::new(path, None, None)).unwrap());
    // NativeDB stages writes in a transaction; commit them like the node does.
    let commit = |writes: Vec<(Vec<u8>, Option<Vec<u8>>)>, version: u64| {
        let native = NativeDB::new(db.clone());
        native.set_values(writes, version).unwrap();
        db.write_schemas(native.freeze().unwrap()).unwrap();
    };
    let mut rng = Rng(0xa11ce);
    let mut tx_index = 0u64;
    // Genesis block and some contract code.
    let mut genesis = vec![
        (vec_key(b"E/blocks/e", 0), Some(vec![0xb0; 600])),
        (b"E/blocks/l".to_vec(), Some(1u64.to_le_bytes().to_vec())),
    ];
    let mut hash = b"E/block_hashes/".to_vec();
    hash.extend_from_slice(&rng.bytes32());
    genesis.push((hash, Some(0u64.to_le_bytes().to_vec())));
    for i in 0..50u64 {
        genesis.push((vec_key(b"E/c/", i), Some(vec![0xc0; 4000])));
    }
    commit(genesis, 1);

    for block in 1..=p.blocks {
        let mut writes = Vec::with_capacity(8 + 3 * p.txs as usize);
        writes.push((vec_key(b"E/blocks/e", block), Some(vec![0xb1; 600])));
        let mut hash = b"E/block_hashes/".to_vec();
        hash.extend_from_slice(&rng.bytes32());
        writes.push((hash, Some(block.to_le_bytes().to_vec())));
        writes.push((
            b"E/blocks/l".to_vec(),
            Some((block + 1).to_le_bytes().to_vec()),
        ));
        writes.push((b"E/pending_head".to_vec(), None));
        for _ in 0..p.txs {
            writes.push((
                vec_key(b"E/transactions/e", tx_index),
                Some(vec![0x70; 300]),
            ));
            writes.push((vec_key(b"E/receipts/e", tx_index), Some(vec![0x72; 250])));
            let mut hash = b"E/transaction_hashes/".to_vec();
            hash.extend_from_slice(&rng.bytes32());
            writes.push((hash, Some(tx_index.to_le_bytes().to_vec())));
            tx_index += 1;
        }
        writes.push((
            b"E/transactions/l".to_vec(),
            Some(tx_index.to_le_bytes().to_vec()),
        ));
        writes.push((
            b"E/receipts/l".to_vec(),
            Some(tx_index.to_le_bytes().to_vec()),
        ));
        commit(writes, block + 1);
    }
    db.flush().unwrap();
}

fn build_ledger(path: &Path, p: &Params) {
    let ledger = LedgerDB::with_config(&RocksdbConfig::new(path, None, None)).unwrap();
    let db = ledger.inner();
    let mut batch = SchemaBatch::new();
    for block in 0..=p.blocks {
        let txs = (0..p.txs)
            .map(|i| StoredTransaction {
                hash: [(block + i) as u8; 32],
                body: Some(vec![0x5a; 300]),
            })
            .collect();
        let stored = StoredL2Block {
            height: block,
            hash: [block as u8; 32],
            prev_hash: [block.wrapping_sub(1) as u8; 32],
            txs,
            state_root: [0; 32],
            signature: vec![0; 64],
            tx_merkle_root: [0; 32],
            l1_fee_rate: 0,
            timestamp: block,
        };
        batch
            .put::<L2BlockByNumber>(&L2BlockNumber(block), &stored)
            .unwrap();
        if block % 1000 == 0 {
            db.write_schemas(std::mem::take(&mut batch)).unwrap();
        }
    }
    db.write_schemas(batch).unwrap();
    db.flush().unwrap();
}

fn clone_dir(from: &Path, to: &Path) {
    // APFS clones the files, so a fresh copy per run is instant.
    let status = Command::new("cp")
        .arg("-cR")
        .arg(from)
        .arg(to)
        .status()
        .unwrap();
    assert!(status.success());
}

async fn run_once(
    base: &Path,
    empty: &Path,
    run_dir: &Path,
    only: &str,
    cutoff: u64,
    keys: u64,
) -> Duration {
    let _ = std::fs::remove_dir_all(run_dir);
    std::fs::create_dir_all(run_dir).unwrap();
    for suffix in [
        LedgerDB::DB_PATH_SUFFIX,
        StateDB::DB_PATH_SUFFIX,
        NativeDB::DB_PATH_SUFFIX,
    ] {
        let use_data = only == "all"
            || (only == "ledger" && suffix == LedgerDB::DB_PATH_SUFFIX)
            || (only == "state" && suffix == StateDB::DB_PATH_SUFFIX)
            || (only == "native" && suffix == NativeDB::DB_PATH_SUFFIX);
        let src = if use_data { base } else { empty };
        clone_dir(&src.join(suffix), &run_dir.join(suffix));
    }
    let config = RocksdbConfig::new(run_dir, None, None);
    let ledger = LedgerDB::with_config(&config).unwrap();
    let state = Arc::new(StateDB::setup_schema_db(&config).unwrap());
    let native = Arc::new(NativeDB::setup_schema_db(&config).unwrap());
    let pruner = Pruner::new(
        PruningConfig { distance: cutoff },
        ledger.inner(),
        state.clone(),
        native.clone(),
    );
    let (elapsed, cutoff_reached) = if std::env::var("SHUTDOWN").is_ok() {
        // Like the pruning service, which checks a real shutdown signal on every record.
        let task_manager = reth_tasks::TaskManager::current();
        let (tx, rx) = tokio::sync::oneshot::channel();
        task_manager
            .executor()
            .spawn_with_graceful_shutdown_signal(move |shutdown| async move {
                let start = Instant::now();
                let reached = pruner
                    .prune(NodeType::FullNode, cutoff, Some(shutdown))
                    .await
                    .unwrap();
                tx.send((start.elapsed(), reached)).unwrap();
            });
        rx.await.unwrap()
    } else {
        let start = Instant::now();
        let reached = pruner
            .prune(NodeType::FullNode, cutoff, None)
            .await
            .unwrap();
        (start.elapsed(), reached)
    };
    assert_eq!(cutoff_reached, cutoff);
    verify(&ledger, &state, &native, only, cutoff, keys);
    if std::env::var("COUNTS").is_ok() && only == "native" {
        use sov_db::schema::tables::ModuleAccessoryState;
        use sov_schema_db::Schema;
        let cf = native
            .get_cf_handle(ModuleAccessoryState::COLUMN_FAMILY_NAME)
            .unwrap();
        let mut hasher = std::collections::hash_map::DefaultHasher::new();
        let mut count = 0;
        for record in native.iter_cf(cf, None) {
            std::hash::Hash::hash(&record.unwrap().0, &mut hasher);
            count += 1;
        }
        eprintln!(
            "remaining native entries={count} keys-hash={:x}",
            std::hash::Hasher::finish(&hasher)
        );
    }
    if std::env::var("COUNTS").is_ok() && only == "state" {
        use sov_db::schema::tables::{JmtNodes, JmtValues, StaleNodes};
        let count = |cf: &str| {
            let cf = state.get_cf_handle(cf).unwrap();
            state.iter_cf(cf, None).count()
        };
        use sov_schema_db::Schema;
        eprintln!(
            "remaining: nodes={} stale={} values={}",
            count(JmtNodes::COLUMN_FAMILY_NAME),
            count(StaleNodes::COLUMN_FAMILY_NAME),
            count(JmtValues::COLUMN_FAMILY_NAME)
        );
    }
    elapsed
}

/// Checks that the run pruned what it should and kept what it should.
fn verify(
    ledger: &LedgerDB,
    state: &Arc<sov_schema_db::DB>,
    native: &Arc<sov_schema_db::DB>,
    only: &str,
    cutoff: u64,
    keys: u64,
) {
    use sov_db::schema::tables::{ModuleAccessoryState, StaleNodes};
    if only == "all" || only == "ledger" {
        let block = |n| {
            ledger
                .inner()
                .get::<L2BlockByNumber>(&L2BlockNumber(n))
                .unwrap()
                .unwrap()
        };
        assert!(block(cutoff).txs.iter().all(|tx| tx.body.is_none()));
        assert!(block(cutoff + 1).txs.iter().all(|tx| tx.body.is_some()));
    }
    if only == "all" || only == "native" {
        let get = |key: Vec<u8>, version: u64| {
            native.get::<ModuleAccessoryState>(&(key, version)).unwrap()
        };
        assert!(get(vec_key(b"E/blocks/e", cutoff), cutoff + 1).is_none());
        assert!(get(vec_key(b"E/blocks/e", cutoff + 1), cutoff + 2).is_some());
        assert!(get(vec_key(b"E/blocks/e", 0), 1).is_some());
        // The newest length at the cutoff version stays, older ones go.
        assert!(get(b"E/blocks/l".to_vec(), cutoff + 1).is_some());
        assert!(get(b"E/blocks/l".to_vec(), cutoff).is_none());
    }
    if only == "all" || only == "state" {
        let mut stale = state.iter::<StaleNodes>().unwrap();
        stale.seek_to_first();
        for index in stale {
            let index = index.unwrap().key;
            assert!(index.stale_since_version > cutoff + 1 || index.node_key.version() == 1);
            if index.stale_since_version > cutoff + 1 {
                break;
            }
        }
        let reader = StateDB::new(state.clone());
        let tree = jmt::Sha256Jmt::new(&reader);
        tree.get_root_hash(cutoff + 1).unwrap();
        // Every key was written at genesis and never deleted, so each must stay readable,
        // with a proof, at the oldest retained version.
        let mut rng = Rng(0x5eed);
        for _ in 0..keys.min(2_000) {
            let key = KeyHash(rng.bytes32());
            for version in [cutoff + 1, cutoff + 2] {
                assert!(tree.get_with_proof(key, version).unwrap().0.is_some());
            }
        }
    }
}

#[tokio::main(flavor = "multi_thread")]
async fn main() {
    let p = Params {
        blocks: env("BLOCKS", 20_000),
        txs: env("TXS", 5),
        keys: env("KEYS", 100_000),
        updates: env("UPDATES", 20),
    };
    let runs = env("RUNS", 5);
    let cutoff = p.blocks / 2;
    let root = PathBuf::from(
        std::env::var("BENCH_DIR").unwrap_or_else(|_| "/tmp/prune-bench".to_string()),
    );
    let tag = format!("b{}-t{}-k{}-u{}", p.blocks, p.txs, p.keys, p.updates);
    let base = root.join(format!("base-{tag}"));
    let empty = root.join("empty");

    if !base.join("done").exists() {
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        let start = Instant::now();
        build_ledger(&base, &p);
        build_native(&base, &p);
        build_state(&base, &p);
        std::fs::write(base.join("done"), b"").unwrap();
        eprintln!("generated {tag} in {:.1}s", start.elapsed().as_secs_f64());
    }
    if !empty.join("done").exists() {
        let _ = std::fs::remove_dir_all(&empty);
        let config = RocksdbConfig::new(&empty, None, None);
        drop(LedgerDB::with_config(&config).unwrap());
        drop(StateDB::setup_schema_db(&config).unwrap());
        drop(NativeDB::setup_schema_db(&config).unwrap());
        std::fs::write(empty.join("done"), b"").unwrap();
    }

    let only = std::env::var("ONLY").unwrap_or_else(|_| "ledger,state,native,all".to_string());
    for which in only.split(',') {
        let mut times: Vec<f64> = Vec::new();
        for run in 0..runs {
            let run_dir = root.join(format!("run-{which}-{run}"));
            let t = run_once(&base, &empty, &run_dir, which, cutoff, p.keys).await;
            times.push(t.as_secs_f64() * 1000.0);
            let _ = std::fs::remove_dir_all(&run_dir);
        }
        times.sort_by(f64::total_cmp);
        println!(
            "{tag} {which:>6}: median {:8.1} ms  min {:8.1} ms  max {:8.1} ms  ({runs} runs)",
            times[times.len() / 2],
            times[0],
            times[times.len() - 1]
        );
    }
}
