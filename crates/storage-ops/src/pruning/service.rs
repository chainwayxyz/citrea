use std::sync::Arc;
use std::time::Duration;

use citrea_common::backup::BackupManager;
use citrea_common::utils::shutdown_requested;
use citrea_common::NodeType;
use reth_tasks::shutdown::GracefulShutdown;
use tokio::select;
use tokio::sync::broadcast::error::RecvError;
use tokio::sync::broadcast::{self};
use tokio::time::{sleep_until, Instant};
use tracing::{debug, error, info, instrument};

use super::Pruner;

/// How long to wait after the first failed pruning run. Each further failure doubles the wait.
const FIRST_RETRY_DELAY: Duration = Duration::from_secs(60);
/// The longest wait between pruning attempts.
const MAX_RETRY_DELAY: Duration = Duration::from_secs(60 * 60);

/// Spaces out retries of a failing pruning run. Each run scans whole databases while
/// holding the backup lock, so retrying on every new L2 block would only repeat the work.
#[derive(Debug)]
pub(crate) struct RetryBackoff {
    first_delay: Duration,
    failures: u32,
    retry_at: Option<Instant>,
}

impl Default for RetryBackoff {
    fn default() -> Self {
        Self::new(FIRST_RETRY_DELAY)
    }
}

impl RetryBackoff {
    pub(crate) fn new(first_delay: Duration) -> Self {
        Self {
            first_delay,
            failures: 0,
            retry_at: None,
        }
    }

    pub(crate) fn is_ready(&self, now: Instant) -> bool {
        self.retry_at.is_none_or(|retry_at| now >= retry_at)
    }

    /// When the next run may start, if a run failed.
    pub(crate) fn retry_at(&self) -> Option<Instant> {
        self.retry_at
    }

    /// Records a failed run and returns how long to wait before the next one.
    pub(crate) fn record_failure(&mut self, now: Instant) -> Duration {
        let delay = self
            .first_delay
            .saturating_mul(2u32.saturating_pow(self.failures))
            .min(MAX_RETRY_DELAY);
        self.failures = self.failures.saturating_add(1);
        self.retry_at = Some(now + delay);
        delay
    }

    pub(crate) fn failures(&self) -> u32 {
        self.failures
    }

    pub(crate) fn reset(&mut self) {
        self.failures = 0;
        self.retry_at = None;
    }
}

pub struct PrunerService {
    pruner: Pruner,
    /// The persisted pruning cutoff.
    last_pruned_block: u64,
    pending_target: Option<u64>,
    backoff: RetryBackoff,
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
            backoff: RetryBackoff::default(),
            l2_receiver,
            backup_manager,
        })
    }

    #[cfg(test)]
    pub(crate) fn with_first_retry_delay(mut self, delay: Duration) -> Self {
        self.backoff = RetryBackoff::new(delay);
        self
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
                self.backoff.reset();
            }
            Err(_) if shutdown_requested(shutdown) => {
                // The run resumes from its pending target on the next start.
                info!("Pruning up to block {} interrupted by shutdown", target);
            }
            Err(e) => {
                let delay = self.backoff.record_failure(Instant::now());
                error!(
                    "Failed to prune up to block {} ({} consecutive failures), retrying in {}s: {:?}",
                    target,
                    self.backoff.failures(),
                    delay.as_secs(),
                    e
                );
            }
        }
    }

    #[instrument(name = "PrunerService", skip(self))]
    pub async fn run(mut self, node_type: NodeType, mut shutdown_signal: GracefulShutdown) {
        if let Some(target) = self.pending_target {
            self.prune_to(node_type, target, &shutdown_signal).await;
        }

        loop {
            // Retry a failed run once its backoff ends, even if no new block arrives.
            let retry_at = self.pending_target.and_then(|_| self.backoff.retry_at());
            let target = select! {
                biased;
                _ = &mut shutdown_signal => return,
                _ = sleep_until(retry_at.unwrap_or_else(Instant::now)), if retry_at.is_some() => {
                    self.pending_target
                },
                result = self.l2_receiver.recv() => {
                    let height = match result {
                        Ok(height) => height,
                        Err(RecvError::Lagged(_)) => continue,
                        Err(RecvError::Closed) => return,
                    };
                    if !self.backoff.is_ready(Instant::now()) {
                        continue;
                    }

                    debug!("Pruner received L2 {}, checking criteria", height);
                    self.pending_target.or_else(|| {
                        self.pruner.should_prune(self.last_pruned_block, height)
                    })
                }
            };
            if let Some(target) = target {
                self.prune_to(node_type, target, &shutdown_signal).await;
            }
        }
    }
}
