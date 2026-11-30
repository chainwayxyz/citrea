use std::sync::Arc;
use std::time::Duration;

use alloy_rpc_types::{Block, BlockNumHash, BlockNumberOrTag, Filter, FilteredParams, Log};
use alloy_serde::WithOtherFields;
use citrea_evm::Evm;
use jsonrpsee::{SubscriptionMessage, SubscriptionSink};
use reth_rpc_eth_types::logs_utils::log_matches_filter;
use sov_db::ledger_db::LedgerDB;
use sov_modules_api::WorkingSet;
use tokio::sync::broadcast;
use tokio::sync::broadcast::error::RecvError;
use tokio::task::JoinHandle;
use tracing::{debug, warn};

const SUBSCRIPTION_TIMEOUT: Duration = Duration::from_secs(1);

pub(crate) struct SubscriptionManager {
    l2_block_handle: JoinHandle<()>,
    heads_tx: broadcast::Sender<Arc<WithOtherFields<Block>>>,
    logs_tx: broadcast::Sender<Arc<Vec<Log>>>,
}

impl SubscriptionManager {
    pub(crate) fn new<C: sov_modules_api::Context>(
        storage: C::Storage,
        ledger_db: LedgerDB,
        l2_block_rx: broadcast::Receiver<u64>,
    ) -> Self {
        let (heads_tx, _) = broadcast::channel(256);
        let (logs_tx, _) = broadcast::channel(256);

        let l2_block_handle = tokio::spawn(l2_block_event_handler::<C>(
            storage,
            ledger_db,
            l2_block_rx,
            heads_tx.clone(),
            logs_tx.clone(),
        ));

        Self {
            l2_block_handle,
            heads_tx,
            logs_tx,
        }
    }

    pub fn register_new_heads_subscription(&self, subscription: SubscriptionSink) {
        let rx = self.heads_tx.subscribe();
        tokio::spawn(head_subscriber_task(rx, Arc::new(subscription)));
    }

    pub fn register_new_logs_subscription(
        &self,
        filter: Option<Filter>,
        subscription: SubscriptionSink,
    ) {
        let rx = self.logs_tx.subscribe();
        tokio::spawn(log_subscriber_task(rx, filter, Arc::new(subscription)));
    }
}

impl Drop for SubscriptionManager {
    fn drop(&mut self) {
        self.l2_block_handle.abort();
    }
}

async fn head_subscriber_task(
    mut rx: broadcast::Receiver<Arc<WithOtherFields<Block>>>,
    sink: Arc<SubscriptionSink>,
) {
    loop {
        tokio::select! {
            biased;
            _ = sink.closed() => {
                break;
            }
            maybe_block = rx.recv() => {
                match maybe_block {
                    Ok(block) => {
                        let msg = SubscriptionMessage::new(
                            sink.method_name(),
                            sink.subscription_id(),
                            block.as_ref(),
                        )
                        .unwrap();
                        if sink.send_timeout(msg, SUBSCRIPTION_TIMEOUT).await.is_err() {
                            break;
                        }
                    }
                    Err(RecvError::Lagged(n)) => {
                        warn!(target: "subscriptions", "head subscriber lagged by {} messages", n);
                        if sink.is_closed() {
                            break;
                        }
                    }
                    Err(RecvError::Closed) => break,
                }
            }
        }
    }
}

async fn log_subscriber_task(
    mut rx: broadcast::Receiver<Arc<Vec<Log>>>,
    filter: Option<Filter>,
    sink: Arc<SubscriptionSink>,
) {
    let filtered_params = FilteredParams::new(filter);
    loop {
        tokio::select! {
            biased;
            _ = sink.closed() => {
                break;
            }
            maybe_logs = rx.recv() => {
                match maybe_logs {
                    Ok(logs) => {
                        for log in logs.iter() {
                            let num_hash =
                                BlockNumHash::new(log.block_number.unwrap(), log.block_hash.unwrap());

                            if log_matches_filter(num_hash, &log.inner, &filtered_params) {
                                let msg = SubscriptionMessage::new(
                                    sink.method_name(),
                                    sink.subscription_id(),
                                    log,
                                )
                                .unwrap();
                                if sink.send_timeout(msg, SUBSCRIPTION_TIMEOUT).await.is_err() {
                                    break;
                                }
                            }
                        }
                    }
                    Err(RecvError::Lagged(n)) => {
                        warn!(target: "subscriptions", "log subscriber lagged by {} messages", n);
                        if sink.is_closed() {
                            break;
                        }
                    }
                    Err(RecvError::Closed) => break,
                }
            }
        }
    }
}

async fn l2_block_event_handler<C: sov_modules_api::Context>(
    storage: C::Storage,
    ledger_db: LedgerDB,
    mut l2_block_rx: broadcast::Receiver<u64>,
    heads_tx: broadcast::Sender<Arc<WithOtherFields<Block>>>,
    logs_tx: broadcast::Sender<Arc<Vec<Log>>>,
) {
    let evm = Evm::<C>::default();
    loop {
        let height = match l2_block_rx.recv().await {
            Err(RecvError::Lagged(n)) => {
                warn!(target: "subscriptions", "Lagged messages: {}", n);
                continue;
            }
            Err(RecvError::Closed) => {
                debug!(target: "subscriptions", "l2_block_rx is closed");
                break;
            }
            Ok(height) => height,
        };

        // A handler that falls behind can reach blocks that pruning removed since they were
        // announced. Skip them, since stopping the handler would end every subscription.
        let mut working_set = WorkingSet::new(storage.clone());
        let block = match evm.get_block_by_number(
            Some(BlockNumberOrTag::Number(height)),
            None,
            &mut working_set,
            &ledger_db,
        ) {
            Ok(Some(block)) => block,
            Ok(None) => {
                warn!(target: "subscriptions", "L2 block {} is not found", height);
                continue;
            }
            Err(e) => {
                warn!(target: "subscriptions", "Could not read L2 block {}: {}", height, e);
                continue;
            }
        };

        // Ignore send errors — just means no subscribers currently
        let _ = heads_tx.send(Arc::new(block));

        let mut working_set = WorkingSet::new(storage.clone());

        let logs = match evm.get_logs_in_block_range(
            &mut working_set,
            &Filter::default(),
            height,
            height,
            usize::MAX,
        ) {
            Ok(logs) => logs,
            Err(e) => {
                warn!(target: "subscriptions", "Could not read the logs of L2 block {}: {}", height, e);
                continue;
            }
        };

        let _ = logs_tx.send(Arc::new(logs));
    }
}

#[cfg(test)]
mod tests {
    use sov_db::native_db::NativeDB;
    use sov_db::rocks_db_config::RocksdbConfig;
    use sov_db::schema::tables::{LastPrunedL2Height, PruningHeightKey};
    use sov_db::state_db::StateDB;
    use sov_modules_api::default_context::DefaultContext;
    use sov_modules_api::Module;
    use sov_state::{ProverStorage, Storage};

    use super::*;

    /// Writes the changes of `working_set` to `storage`.
    fn commit(working_set: WorkingSet<ProverStorage>, storage: &ProverStorage) {
        let mut checkpoint = working_set.checkpoint();
        let (state_log, mut witness) = checkpoint.freeze();
        let (_, node_batch, _) = storage
            .compute_state_update(&state_log, &mut witness, true)
            .unwrap();
        let mut checkpoint = checkpoint.to_revertable().checkpoint();
        let accessory_log = checkpoint.freeze_non_provable();
        let (offchain_log, _) = checkpoint.freeze_offchain();
        storage.commit(&node_batch, &accessory_log, &offchain_log);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn test_l2_block_event_handler_skips_blocks_it_cannot_read() {
        let dir = tempfile::tempdir().unwrap();
        let config = RocksdbConfig::new(dir.path(), None, None);
        let native_db = Arc::new(NativeDB::setup_schema_db(&config).unwrap());
        let storage = ProverStorage::committable_latest_version(
            StateDB::new(Arc::new(StateDB::setup_schema_db(&config).unwrap())),
            NativeDB::new(native_db.clone()),
        );
        // A minimal genesis with an empty state (`EvmConfig::default` is test-only in citrea-evm).
        let genesis: citrea_evm::EvmConfig = serde_json::from_value(serde_json::json!({
            "data": [],
            "chain_id": 5655,
            "limit_contract_code_size": null,
            "coinbase": "0x0000000000000000000000000000000000000000",
            "starting_base_fee": 1_000_000_000u64,
            "block_gas_limit": 30_000_000u64,
            "base_fee_params": { "max_change_denominator": 8, "elasticity_multiplier": 2 },
            "timestamp": 0,
            "extra_data": "0x",
            "nonce": 0,
            "difficulty": "0x0",
        }))
        .unwrap();
        let evm = Evm::<DefaultContext>::default();
        let mut working_set = WorkingSet::new(storage.clone());
        evm.genesis(&genesis, &mut working_set);
        evm.finalize_hook(&[0; 32], &mut working_set.accessory_state());
        commit(working_set, &storage);
        native_db
            .put::<LastPrunedL2Height>(&PruningHeightKey::RpcCutoff, &5)
            .unwrap();

        let ledger_db = LedgerDB::with_config(&config).unwrap();
        let (l2_block_tx, l2_block_rx) = broadcast::channel(8);
        let (heads_tx, mut heads_rx) = broadcast::channel(8);
        let (logs_tx, mut logs_rx) = broadcast::channel(8);
        let handler = tokio::spawn(l2_block_event_handler::<DefaultContext>(
            storage,
            ledger_db,
            l2_block_rx,
            heads_tx,
            logs_tx,
        ));

        // Pruning removed block 3, and block 7 does not exist yet.
        for height in [3, 7, 0] {
            l2_block_tx.send(height).unwrap();
        }
        let timeout = Duration::from_secs(10);
        let head = tokio::time::timeout(timeout, heads_rx.recv())
            .await
            .unwrap()
            .expect("the handler should keep running after blocks it cannot read");
        assert_eq!(head.header.number, 0);
        let logs = tokio::time::timeout(timeout, logs_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert!(logs.is_empty());

        drop(l2_block_tx);
        handler.await.unwrap();
    }
}
