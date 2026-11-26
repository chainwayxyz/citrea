use std::sync::Arc;

use citrea_common::backup::BackupManager;
use citrea_common::NodeType;
use reth_tasks::shutdown::GracefulShutdown;
use tokio::select;
use tokio::sync::broadcast::error::RecvError;
use tokio::sync::broadcast::{self};
use tracing::{debug, error, instrument};

use super::Pruner;

pub struct PrunerService {
    pruner: Pruner,
    /// The persisted pruning cutoff.
    last_pruned_block: u64,
    pending_target: Option<u64>,
    backup_manager: Arc<BackupManager>,
    /// A channel receiver which gets notified of new L2 blocks.
    l2_receiver: broadcast::Receiver<u64>,
}

impl PrunerService {
    pub fn new(
        pruner: Pruner,
        last_pruned_block: u64,
        l2_receiver: broadcast::Receiver<u64>,
        backup_manager: Arc<BackupManager>,
    ) -> anyhow::Result<Self> {
        let pending_target = pruner.pending_target()?;
        Ok(Self {
            pruner,
            last_pruned_block,
            pending_target,
            l2_receiver,
            backup_manager,
        })
    }

    async fn prune_to(&mut self, node_type: NodeType, target: u64, shutdown: &GracefulShutdown) {
        let _permit = select! {
            biased;
            _ = shutdown.clone() => return,
            permit = self.backup_manager.start_pruning() => permit,
        };

        self.pending_target = Some(target);
        match self
            .pruner
            .prune(node_type, target, Some(shutdown.clone()))
            .await
        {
            Ok(cutoff) => {
                self.last_pruned_block = cutoff;
                self.pending_target = None;
            }
            Err(e) => error!("Failed to prune up to block {}: {:?}", target, e),
        }
    }

    #[instrument(name = "PrunerService", skip(self))]
    pub async fn run(mut self, node_type: NodeType, mut shutdown_signal: GracefulShutdown) {
        if let Some(target) = self.pending_target {
            self.prune_to(node_type, target, &shutdown_signal).await;
        }

        loop {
            let current_l2_block = select! {
                biased;
                _ = &mut shutdown_signal => return,
                result = self.l2_receiver.recv() => match result {
                    Ok(height) => height,
                    Err(RecvError::Lagged(_)) => continue,
                    Err(RecvError::Closed) => return,
                }
            };

            debug!("Pruner received L2 {}, checking criteria", current_l2_block);
            if let Some(target) = self.pending_target.or_else(|| {
                self.pruner
                    .should_prune(self.last_pruned_block, current_l2_block)
            }) {
                self.prune_to(node_type, target, &shutdown_signal).await;
            }
        }
    }
}
