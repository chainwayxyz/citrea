//! Prover module for batch proving operations
//! This module implements the `Prover` struct which handles batch proving operations
//! It manages proving jobs, partitions commitments, creates circuit inputs, and interacts with the DA service.

use std::collections::{BTreeMap, VecDeque};
use std::sync::Arc;
use std::time::Instant;

use anyhow::Context;
use citrea_common::utils::{get_tangerine_activation_height_non_zero, merge_state_diffs};
use citrea_common::{BatchProverConfig, ProverGuestRunConfig};
use citrea_primitives::compression::compress_blob;
use citrea_primitives::forks::fork_from_block_number;
use citrea_primitives::risc0_cutoff::{risc0_cutoff, Risc0Cutoff};
use citrea_primitives::{network_to_dev_mode, MAX_TX_BODY_SIZE, MAX_WITNESS_CACHE_SIZE};
use citrea_stf::runtime::{CitreaRuntime, DefaultContext};
use prover_services::{ParallelProverService, ProofData, ProofWithDuration};
use rand::Rng;
use reth_tasks::shutdown::GracefulShutdown;
use rs_merkle::algorithms::Sha256;
use rs_merkle::MerkleTree;
use short_header_proof_provider::SHORT_HEADER_PROOF_PROVIDER;
use sov_db::ledger_db::BatchProverLedgerOps;
use sov_db::schema::types::L2BlockNumber;
use sov_keys::default_signature::K256PublicKey;
use sov_modules_api::{L2Block, StateDiff, Zkvm};
use sov_modules_stf_blueprint::StfBlueprint;
use sov_prover_storage_manager::ProverStorageManager;
use sov_rollup_interface::da::SequencerCommitment;
use sov_rollup_interface::services::da::DaService;
use sov_rollup_interface::zk::batch_proof::input::v3::{BatchProofCircuitInputV3, PrevHashProof};
use sov_rollup_interface::zk::batch_proof::output::BatchProofCircuitOutput;
use sov_rollup_interface::zk::{Proof, ReceiptType, ZkvmHost};
use sov_rollup_interface::Network;
use sov_state::Witness;
use tokio::select;
use tokio::sync::{broadcast, mpsc, oneshot};
use tracing::level_filters::LevelFilter;
use tracing::{debug, error, info, instrument, warn};
use tracing_subscriber::layer::SubscriberExt;
use uuid::Uuid;

use crate::metrics::BATCH_PROVER_METRICS;
use crate::partition::{Partition, PartitionMode, PartitionReason, PartitionState};

/// Request types for the Prover service.
/// These requests can be sent from the RPC interface to control the proving process.
pub enum ProverRequest {
    /// Request to pause the proving process.
    Pause,
    /// Request to trigger try_proving with a specific partition mode.
    Prove(PartitionMode, oneshot::Sender<Vec<Uuid>>),
    /// Request to create circuit input for a specific partition mode, and specific sequencer commitments.
    CreateInput(
        PartitionMode,
        Vec<SequencerCommitment>,
        oneshot::Sender<Vec<Vec<u8>>>,
    ),
}

/// One in-flight batch proof, tracked until the prover returns it.
struct ProvingJob {
    /// Id recorded in the ledger for this job.
    id: Uuid,
    /// Last L2 height included in the partition being proved.
    last_l2_height: u64,
    /// Receives the proof and how long proving took.
    proof: oneshot::Receiver<ProofWithDuration>,
}

/// Handler for batch proving operations.
///
/// This component is responsible for:
/// - Tracking pending (not yet proven) commitments
/// - Partitioning commitments into provable chunks
/// - Creating circuit inputs for each partition
/// - Starting proving jobs and assigning each job its own unique job id.
/// - Tracking jobs with their job ids and update ledger db accordingly at each step.
/// - Verifies generated proofs and submits them to the DA.
/// - Listens to signals from L1 syncer, L2 syncer, and RPC requests to trigger proving operations.
pub struct Prover<Da, DB, Vm>
where
    Da: DaService,
    DB: BatchProverLedgerOps + Clone + 'static,
    Vm: ZkvmHost + 'static,
{
    /// Configuration for the batch prover
    prover_config: BatchProverConfig,
    /// Database for ledger operations
    ledger_db: DB,
    /// Manager for prover storage
    storage_manager: ProverStorageManager,
    /// Service for parallel proving operations
    prover_service: Arc<ParallelProverService<Da, Vm>>,
    /// Sequencer's public key used for verifying commitments
    sequencer_pub_key: K256PublicKey,
    /// ELF binaries for proving, keyed by the L2 height at which each guest activates.
    elfs_by_height: BTreeMap<u64, Vec<u8>>,
    /// Code commitments keyed by L2 activation height for verification before DA submission.
    code_commitments_by_height: BTreeMap<u64, <Vm as Zkvm>::CodeCommitment>,
    /// Signal receiver from L1 syncer to try proving
    l1_signal_rx: mpsc::Receiver<()>,
    /// Signal receiver from L2 syncer to try proving
    l2_block_rx: broadcast::Receiver<u64>,
    /// Channel for RPC requests to trigger manual proving operations
    request_rx: mpsc::Receiver<ProverRequest>,
    /// The L2 height of the first unsynced commitment
    sync_target_l2_height: Option<u64>,
    /// Flag to indicate if proving is paused, can be set by RPC request
    proving_paused: bool,
    /// Citrea network the batch prover is operating on
    network: Network,
    /// RISC0 cutoff of the network, the commitments up to P0 are proven by RISC0
    risc0_cutoff: Option<Risc0Cutoff>,
}

impl<Da, DB, Vm> Prover<Da, DB, Vm>
where
    Da: DaService,
    DB: BatchProverLedgerOps + Clone,
    Vm: ZkvmHost,
{
    /// Creates a new instance of the Prover
    ///
    /// # Arguments
    /// * `prover_config` - Configuration for the batch prover
    /// * `ledger_db` - Database for ledger operations
    /// * `storage_manager` - Manager for prover storage
    /// * `prover_service` - Service for parallel proving operations
    /// * `sequencer_pub_key` - Sequencer's public key used for verifying commitments
    /// * `elfs_by_height` - Proving binaries keyed by L2 activation height.
    /// * `code_commitments_by_height` - Verification commitments keyed by L2 activation height.
    /// * `l1_signal_rx` - Signal receiver from L1 syncer to try proving
    /// * `l2_block_rx` - Signal receiver from L2 syncer to try proving
    /// * `request_rx` - Channel for RPC requests to trigger manual proving operations
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        network: Network,
        prover_config: BatchProverConfig,
        ledger_db: DB,
        storage_manager: ProverStorageManager,
        prover_service: Arc<ParallelProverService<Da, Vm>>,
        sequencer_pub_key: Vec<u8>,
        elfs_by_height: BTreeMap<u64, Vec<u8>>,
        code_commitments_by_height: BTreeMap<u64, <Vm as Zkvm>::CodeCommitment>,
        l1_signal_rx: mpsc::Receiver<()>,
        l2_block_rx: broadcast::Receiver<u64>,
        request_rx: mpsc::Receiver<ProverRequest>,
    ) -> Self {
        Self {
            prover_config,
            ledger_db,
            storage_manager,
            prover_service,
            sequencer_pub_key: K256PublicKey::try_from(sequencer_pub_key.as_slice())
                .expect("Invalid sequencer public key"),
            elfs_by_height,
            code_commitments_by_height,
            l1_signal_rx,
            l2_block_rx,
            request_rx,
            sync_target_l2_height: None,
            proving_paused: false,
            network,
            risc0_cutoff: risc0_cutoff(network),
        }
    }

    /// Runs the prover service
    ///
    /// This method continuously listens for signals from L1 syncer, L2 syncer, and RPC requests to trigger proving operations.
    /// Signals from RPC requests can pause proving, trigger proving with specific parameters
    /// or return batch proof input created with specific partition mode and commitments.
    ///
    /// # Arguments
    /// * `shutdown_signal` - A signal to gracefully shut down the prover service
    #[instrument(name = "BatchProver", skip_all)]
    pub async fn run(mut self, mut shutdown_signal: GracefulShutdown) {
        // Re-queue jobs whose proving task was lost on restart (no proof was
        // generated). Their commitments go back to the pending queue so the
        // normal proving loop picks them up again. Safe to do here because no
        // proving task is running yet at startup.
        match self.ledger_db.reschedule_in_flight_proving_jobs() {
            Ok(0) => {}
            Ok(count) => info!("Rescheduled {} in-flight proving job(s)", count),
            Err(e) => error!("Failed to reschedule in-flight proving jobs: {:?}", e),
        }

        self.resubmit_pending_l1_proofs().await;

        'run_loop: loop {
            select! {
                biased;
                _ = &mut shutdown_signal => {
                    info!("Shutting down Prover");
                    return;
                }
                l1_signal = self.l1_signal_rx.recv() => {
                    l1_signal.expect("L1 signal sender channel closed abruptly");

                    debug!("Got L1 signal to try proving");
                    if let Err(e) = self.try_proving(PartitionMode::Normal, true).await {
                        error!("Failed to start proving: {:?}", e);
                    }
                },
                l2_signal = self.l2_block_rx.recv() => {
                    let l2_height = match l2_signal {
                        Ok(l2_height) => l2_height,
                        // prover will get the latest block number eventually
                        Err(broadcast::error::RecvError::Lagged(_)) => continue,
                        _ => panic!("L2 signal sender channel closed abruptly"),
                    };

                    let Some(sync_target_l2_height) = self.sync_target_l2_height else {
                        // there are no commitments that are waiting the L2 chain to be synced
                        continue;
                    };

                    if l2_height < sync_target_l2_height {
                        // there are commitments waiting the L2 chain to be synced to a point,
                        // but we haven't reached the next sync target yet
                        continue;
                    }

                    debug!("Got L2 signal to try proving");
                    if let Err(e) = self.try_proving(PartitionMode::Normal, true).await {
                        error!("Failed to start proving: {:?}", e);
                    }
                }
                request = self.request_rx.recv() => {
                    let request = request.expect("Rpc request channel closed abruptly");

                    match request {
                        ProverRequest::Pause => {
                            self.proving_paused = true;
                            warn!("Paused proving");
                        }
                        ProverRequest::Prove(mode, result_tx) => {
                            debug!("Got rpc request to try proving");
                            match self.try_proving(mode, false).await {
                                Ok(job_ids) => {
                                    let _ = result_tx.send(job_ids);
                                }
                                Err(e) => error!("Failed to handle prove request: {}", e),
                            }
                        }
                        ProverRequest::CreateInput(mode, mut commitments, result_tx) => {
                            let partitions = match self.create_partitions(&mut commitments, mode) {
                                Ok(partitions) => partitions,
                                Err(e) => {
                                    error!("Failed to create partitions based on rpc request: {}", e);
                                    continue;
                                }
                            };

                            let mut raw_inputs = Vec::with_capacity(partitions.len());
                            let job_id = Uuid::nil();
                            for partition in partitions {
                                match self.create_circuit_input(&partition, job_id) {
                                    Ok(input) => {
                                        let raw_input = borsh::to_vec(&input.into_v3_parts()).expect("Input serialization cannot fail");
                                        raw_inputs.push(raw_input);
                                    }
                                    Err(e) => {
                                        error!("Failed to create input from partition based on rpc request: {}", e);
                                        continue 'run_loop;
                                    }
                                }
                            }

                            let _ = result_tx.send(raw_inputs);
                        }
                    }
                }
            }
        }
    }

    /// This function will try to start proving process based on three checks:
    /// - Firstly checks if proving is paused, if so, it returns empty vector
    /// - Secondly checks if the prover should prove based on the configured sampling rate,
    /// - And lastly it tries to create partitions from pending commitments with given partition mode
    /// - If partitions are created, it will create inputs for each partition,
    ///   and then it starts proving jobs in the background and returns their job ids.
    /// - The background jobs will return a signal receiver which helps the monitoring task to continuously poll and check the status of the proving jobs.
    /// - The receiver then passed to the watch_proving_jobs method which will monitor the proving jobs and update the ledger db accordingly.
    /// # Arguments
    /// * `mode` - The partition mode to use for proving
    /// * `with_sampling` - Whether to apply sampling rate to the proving process
    ///
    /// # Returns
    /// A vector of job IDs for the started proving jobs, or an empty vector if no jobs were started.
    async fn try_proving(
        &mut self,
        mode: PartitionMode,
        with_sampling: bool,
    ) -> anyhow::Result<Vec<Uuid>> {
        if self.proving_paused {
            debug!("Proving is paused");
            return Ok(Vec::new());
        }

        if with_sampling && !self.should_prove() {
            debug!("Skipping proving due to sampling");
            return Ok(Vec::new());
        }

        let mut commitments = self.ledger_db.get_prover_pending_commitments()?;
        // Commitments up to P0 are proven by RISC0, they are only needed as previous commitments
        if let Some(p0) = &self.risc0_cutoff {
            let (proven_by_risc0, after_cutoff): (Vec<_>, Vec<_>) = commitments
                .into_iter()
                .partition(|c| c.index <= p0.last_sequencer_commitment_index);
            if !proven_by_risc0.is_empty() {
                info!(
                    "Dropping {} pending commitment(s) proven by RISC0",
                    proven_by_risc0.len()
                );
                self.ledger_db
                    .delete_prover_pending_commitments(
                        proven_by_risc0.iter().map(|c| c.index).collect(),
                    )
                    .context("Failed to delete pending commitments proven by RISC0")?;
            }
            commitments = after_cutoff;
        }
        if commitments.is_empty() {
            debug!("No pending commitments found");
            return Ok(Vec::new());
        }
        info!("Got {} pending commitment(s)", commitments.len());

        let partitions = self.create_partitions(&mut commitments, mode)?;
        if partitions.is_empty() {
            debug!("No provable commitments found");
            return Ok(vec![]);
        }

        let (proving_jobs_tx, proving_jobs_rx) = mpsc::unbounded_channel();

        // start watching the proving jobs to finish in the background
        let _watcher = self.watch_proving_jobs(proving_jobs_rx);

        let mut job_ids = Vec::with_capacity(partitions.len());
        for partition in partitions {
            let id = Uuid::now_v7();
            let input = self
                .create_circuit_input(&partition, id)
                .context("Failed to create circuit input")?;

            let last_l2_height = partition
                .commitments
                .last()
                .context("Empty batch proof partition")?
                .l2_end_block_number;
            let proof = self.start_proving(input, id, last_l2_height).await?;

            let commitment_indices = partition
                .commitments
                .iter()
                .map(|comm| comm.index)
                .collect::<Vec<_>>();

            // Register the job before the watcher can process its result.
            self.ledger_db
                .insert_new_proving_job(id, &commitment_indices)
                .context("Failed to insert prover job")?;
            self.ledger_db
                .delete_prover_pending_commitments(commitment_indices)
                .context("Failed to delete pending commitments")?;

            proving_jobs_tx
                .send(ProvingJob {
                    id,
                    last_l2_height,
                    proof,
                })
                .context("Failed to send proving job to watcher")?;
            job_ids.push(id);
        }

        assert!(!job_ids.is_empty(), "received empty jobs list");

        Ok(job_ids)
    }

    /// This function will try to create provable partitions from the pending commitments.
    /// It will initially filter out the commitments that are not synced to the L2 blocks yet,
    /// then it will filter out the commitments that don't have a known previous commitment,
    /// and finally it will partition the commitments into provable chunks based on the given partition mode.
    ///
    /// # Arguments
    /// * `commitments` - A mutable reference to the vector of pending commitments
    ///    This vector is mutable because it will be updated with the filtered commitments.
    /// * `mode` - The partition mode to use for partitioning the commitments
    ///
    /// # Returns
    /// A vector of partitions, each containing a slice of commitments and their start and end heights.
    fn create_partitions<'a>(
        &mut self,
        commitments: &'a mut Vec<SequencerCommitment>,
        mode: PartitionMode,
    ) -> anyhow::Result<Vec<Partition<'a>>> {
        let filtered_commitments = self.filter_unsynced_commitments(commitments.clone())?;
        if filtered_commitments.is_empty() {
            warn!("L2 blocks not synced up to any of the pending commitments yet");
            return Ok(Vec::new());
        }
        info!("Got {} synced commitment(s)", filtered_commitments.len());

        let filtered_commitments = self.filter_commitments_with_index_gap(filtered_commitments)?;
        if filtered_commitments.is_empty() {
            warn!("Previous commitment of pending commitment list is not known yet");
            return Ok(Vec::new());
        }
        info!("Got {} provable commitment(s)", filtered_commitments.len());

        *commitments = filtered_commitments;

        let partitions = self.partition_commitments(commitments, mode)?;
        info!("Partitioned commitments into {} parts", partitions.len());

        Ok(partitions)
    }

    /// Filters out the commitments that prover l2 blocks not synced to yet
    /// This function checks the head L2 block height in the ledger database
    /// and compares it with the L2 end block number of each commitment.
    /// If the L2 end block number is less than or equal to the head L2 height,
    /// it means the commitment is already synced and can be included.
    /// If the L2 end block number is greater than the head L2 height,
    /// it means the commitment is not synced yet and should be filtered out.
    /// (This function assumes that the commitments are sorted by L2 end block number in ascending order.)
    ///
    /// # Arguments
    /// * `commitments` - A vector of sequencer commitments to filter
    ///
    /// # Returns
    /// A vector of sequencer commitments that are synced to the L2 blocks.
    fn filter_unsynced_commitments(
        &mut self,
        mut commitments: Vec<SequencerCommitment>,
    ) -> anyhow::Result<Vec<SequencerCommitment>> {
        let head_l2_height = self.ledger_db.get_head_l2_block_height()?.unwrap_or(0);
        let l2_end_block_number = commitments
            .last()
            .expect("Commitments must not be empty")
            .l2_end_block_number;

        if l2_end_block_number <= head_l2_height {
            // short circuit for fully synced case
            self.sync_target_l2_height = None;
            return Ok(commitments);
        }

        // find first commitment position that is not synced
        let unsynced_pos = commitments
            .iter()
            .position(|comm| comm.l2_end_block_number > head_l2_height)
            .expect("Just ensured that at least one commitment is not synced");

        let sync_target_l2_height = commitments[unsynced_pos].l2_end_block_number;
        self.sync_target_l2_height = Some(sync_target_l2_height);

        let unsynced_count = commitments.drain(unsynced_pos..).count();

        warn!(
            "Only synced up to height {}, ignoring {} commitments, next sync target height is {}",
            head_l2_height, unsynced_count, sync_target_l2_height
        );

        Ok(commitments)
    }

    /// Filters out the commitments that has index gaps, hence, can't be proven. Expects commitments to be in ascending order by index.
    /// E.g. commitments = [3, 4, 5], and commitment 2 is not known yet, outputs []
    /// E.g. commitments = [3, 4, 6], and commitment 2 is known, outputs [3, 4]
    fn filter_commitments_with_index_gap(
        &self,
        commitments: Vec<SequencerCommitment>,
    ) -> anyhow::Result<Vec<SequencerCommitment>> {
        let first_index = commitments[0].index;
        let mut prev_index = if first_index == 1 {
            0
        } else {
            match self.ledger_db.get_commitment_by_index(first_index - 1)? {
                Some(_) => first_index - 1,
                // prev commitment not found
                None => return Ok(Vec::new()),
            }
        };

        let mut filtered_commitments = Vec::with_capacity(commitments.len());
        for comm in commitments {
            if comm.index != prev_index + 1 {
                // break immediately when an index gap is found
                break;
            }
            prev_index = comm.index;
            filtered_commitments.push(comm);
        }

        Ok(filtered_commitments)
    }

    /// Partition the commitments into provable chunks.
    /// If partition Mode is OneByOne, each commitment is treated as a separate partition.
    ///
    /// If PartitionMode is Normal:
    /// If there is only one commitment, it will be treated as a single partition.
    /// If there are more than one commitment, the commitments are iterated and following conditions are checked at each iteration:
    /// 0. The state diff is increased at each iteration with the current commitment state diff and reset after each partition to the current commitments state diff.
    /// 1. If other than the first commitment, the index of the current commitment and the previous commitment index is checked,
    ///    if they are not consecutive, a partition is formed with the IndexGap PartitionReason.
    /// 2. If the previous commitment l2 end block number and the current commitment l2 end block number are from different forks,
    ///    a partition is formed with the SpecChange PartitionReason.
    /// 3. If serialized and then compressed cumulative state diff of the (current commitment included) partition exceeds the MAX_TX_BODY_SIZE,
    ///    a partition is formed with the StateDiff PartitionReason.
    /// 4. If there is a remaining commitment after the loop, it is added as a last partition with the Finish PartitionReason.
    ///
    /// # Gotchas:
    /// This function expects contiguous known commitments, so, ensure filtering commitments
    /// with `filter_commitments_with_index_gaps` before calling this function.
    ///
    /// # Arguments
    /// * `commitments` - A slice of sequencer commitments to partition
    /// * `mode` - The partition mode to use for partitioning the commitments
    /// * `max_commitments_per_proof` - Optional maximum number of commitments per proof partition
    fn partition_commitments<'a>(
        &self,
        commitments: &'a [SequencerCommitment],
        mode: PartitionMode,
    ) -> anyhow::Result<Vec<Partition<'a>>> {
        let mut state = PartitionState::new(commitments, self.ledger_db.clone())?;

        if mode == PartitionMode::OneByOne {
            for i in 0..commitments.len() {
                state.add_partition(i, PartitionReason::OneByOne)?;
            }
            return Ok(state.into_inner());
        }

        // Normal partition mode

        let mut cumulative_state_diff = StateDiff::new();
        let mut commitment_start_height = state.next_partition_start_height();
        let mut commitments_in_current_partition = 0usize;

        for (i, commitment) in commitments.iter().enumerate() {
            let commitment_end_height = commitment.l2_end_block_number;

            let commitment_state_diff =
                self.get_state_diff(commitment_start_height, commitment_end_height)?;

            commitment_start_height = commitment_end_height + 1;

            // if first commitment, no need to check any condition
            if i == 0 {
                cumulative_state_diff = commitment_state_diff;
                commitments_in_current_partition = 1;
                continue;
            }

            assert_eq!(
                commitment.index,
                commitments[i - 1].index + 1,
                "Commitments with index gap must be filtered before calling partition"
            );

            // check commitment count limit, before adding the current commitment.
            if let Some(max_count) = self.prover_config.max_commitments_per_proof {
                if commitments_in_current_partition >= max_count {
                    cumulative_state_diff = commitment_state_diff;
                    state.add_partition(i - 1, PartitionReason::CommitmentCount)?;
                    commitments_in_current_partition = 1;
                    continue;
                }
            }

            // check spec change
            let current_spec = fork_from_block_number(commitment_end_height);
            if current_spec != fork_from_block_number(commitments[i - 1].l2_end_block_number) {
                cumulative_state_diff = commitment_state_diff;
                state.add_partition(i - 1, PartitionReason::SpecChange)?;
                commitments_in_current_partition = 1;
                continue;
            }

            cumulative_state_diff =
                merge_state_diffs(cumulative_state_diff, commitment_state_diff.clone());
            let serialized_diff =
                borsh::to_vec(&cumulative_state_diff).expect("Diff serialization cannot fail");
            let compressed_diff =
                compress_blob(&serialized_diff).expect("Diff compression cannot fail");

            // check state diff threshold
            if compressed_diff.len() > MAX_TX_BODY_SIZE {
                cumulative_state_diff = commitment_state_diff;
                state.add_partition(i - 1, PartitionReason::StateDiff)?;
                commitments_in_current_partition = 1;
                continue;
            }

            commitments_in_current_partition += 1;
        }

        // Add all remaining commitments as last partition
        state.add_partition(commitments.len() - 1, PartitionReason::Finish)?;

        Ok(state.into_inner())
    }

    /// This function creates the input for the batch proof circuit
    ///
    /// # Arguments
    /// * `partition` - The partition to create the input for
    ///
    /// # Returns
    /// A `BatchProofCircuitInputV3` containing the necessary data for the circuit input.
    #[instrument(skip_all, fields(job_id = _job_id.to_string()))]
    fn create_circuit_input(
        &self,
        partition: &Partition<'_>,
        _job_id: Uuid,
    ) -> anyhow::Result<BatchProofCircuitInputV3> {
        let first_commitment = &partition.commitments[0];
        if let Some(p0) = &self.risc0_cutoff {
            if first_commitment.index <= p0.last_sequencer_commitment_index {
                error!("Batch prover started from too low L1 height! V3 only supports after risc0 cutoff");
                anyhow::bail!(
                    "Commitment {} is proven by RISC0, V3 only proves commitments after {}",
                    first_commitment.index,
                    p0.last_sequencer_commitment_index
                );
            }
        }

        let input_preparation_start = std::time::Instant::now();
        let initial_state_root = self
            .ledger_db
            .get_l2_state_root(partition.start_height - 1)
            .context("Failed to get initial state root")?
            .expect("Start l2 height must have state root");
        let final_state_root = self
            .ledger_db
            .get_l2_state_root(partition.end_height)
            .context("Failed to get final state root")?
            .expect("End l2 height must have state root");

        let CommitmentStateTransitionData {
            short_header_proofs,
            state_transition_witnesses,
            cache_prune_l2_heights,
            committed_l2_blocks,
            last_l1_hash_witness,
        } = get_batch_proof_circuit_input_from_commitments::<Da, _>(
            partition.start_height,
            partition.commitments,
            &self.ledger_db,
            &self.storage_manager,
            &self.sequencer_pub_key,
        )
        .context("Failed to get circuit input from commitments")?;

        let previous_sequencer_commitment = (first_commitment.index != 1).then(|| {
            self.ledger_db
                .get_commitment_by_index(first_commitment.index - 1)
                .expect("Should get commitment")
                .expect("Commitment should exist")
        });

        let prev_hash_proof = previous_sequencer_commitment
            .as_ref()
            .map(|c| get_prev_hash_proof(c, &self.ledger_db));

        let sequencer_commitments = partition.commitments.to_vec();

        BATCH_PROVER_METRICS.total_input_preparation_time.record(
            Instant::now()
                .saturating_duration_since(input_preparation_start)
                .as_secs_f64(),
        );

        Ok(BatchProofCircuitInputV3 {
            initial_state_root,
            final_state_root,
            l2_blocks: committed_l2_blocks,
            state_transition_witnesses,
            short_header_proofs,
            sequencer_commitments,
            cache_prune_l2_heights,
            last_l1_hash_witness,
            previous_sequencer_commitment,
            prev_hash_proof,
        })
    }

    /// Starts a batch proving job with the guest active at the last L2 block in the job.
    /// Uses the latest activation at or before that block to select the ELF and code commitment,
    /// then sends them and the serialized input to the prover service.
    ///
    /// # Arguments
    /// * `input` - The input for the batch proof circuit
    /// * `job_id` - The unique identifier for the proving job
    /// * `last_l2_height` - Last L2 height covered by the job
    ///
    /// # Returns
    /// A `oneshot::Receiver<Proof>` that will resolve once the proving job is completed.
    #[instrument(skip_all, fields(job_id = job_id.to_string()))]
    async fn start_proving(
        &self,
        input: BatchProofCircuitInputV3,
        job_id: Uuid,
        last_l2_height: u64,
    ) -> anyhow::Result<oneshot::Receiver<ProofWithDuration>> {
        let (activation_height, code_commitment) = self
            .code_commitments_by_height
            .range(..=last_l2_height)
            .next_back()
            .context("No batch proof guest for the job's last L2 height")?;
        let elf = self
            .elfs_by_height
            .get(activation_height)
            .context("Active batch proof guest has no ELF")?
            .clone();
        let program = code_commitment.clone().into();

        info!(activation_height, last_l2_height, "Starting batch proof");

        let input = borsh::to_vec(&input.into_v3_parts()).expect("Input serialization cannot fail");

        let proof_data = ProofData {
            input,
            assumptions: vec![],
            elf,
            program,
        };

        self.prover_service
            .start_proving(proof_data, ReceiptType::Groth16, job_id)
            .await
    }

    /// This function watches the proving jobs and updates the ledger database accordingly.
    /// This is called after the proving jobs are started in the background.
    /// The signal receiver for each job is passed to this function,
    /// which will resolve once the proving job is completed.
    /// This function creates an unordered stream of proving jobs,
    /// and continuously polls for the completion of each job.
    /// Once a job is completed, it extracts the proof output, verifies the proof,
    /// stores the proof in the ledger database, and submits the proof to the DA service.
    /// After successful submission, it updates the ledger database with the transaction ID of the submitted proof
    /// and removes job from pending da submission.
    ///
    /// # Arguments
    /// * `proving_jobs` - Receives jobs with their final L2 height and proof receiver.
    #[instrument(skip_all)]
    fn watch_proving_jobs(
        &self,
        mut proving_jobs: mpsc::UnboundedReceiver<ProvingJob>,
    ) -> tokio::task::JoinHandle<()> {
        let ledger_db = self.ledger_db.clone();
        let prover_service = self.prover_service.clone();
        let code_commitments_by_height = self.code_commitments_by_height.clone();
        let network = self.network;

        // start watching the proving jobs to finish in the background
        tokio::spawn(async move {
            while let Some(ProvingJob {
                id: job_id,
                last_l2_height,
                proof: rx,
            }) = proving_jobs.recv().await
            {
                let Ok(ProofWithDuration {
                    proof,
                    duration,
                    info,
                }) = rx.await
                else {
                    error!(
                        "Proving job {} failed; retry it through RPC or restart the prover",
                        job_id
                    );
                    continue;
                };
                info!(
                    "Proving job finished {}, took {:?} seconds",
                    job_id, duration
                );

                let output = extract_proof_output::<Vm>(
                    &job_id,
                    &proof,
                    last_l2_height,
                    &code_commitments_by_height,
                    network,
                );

                // stores proof and marks job as waiting for da
                ledger_db
                    .put_proof_by_job_id(job_id, proof.clone(), output.into(), info)
                    .expect("Should put proof to db");

                // Record the proving time metric
                BATCH_PROVER_METRICS.proving_time.record(duration);

                let prover_service = prover_service.clone();
                let ledger_db = ledger_db.clone();

                // submit the proof to the DA service in the background
                tokio::spawn(async move {
                    let tx_id = prover_service
                        .submit_proof(proof, job_id)
                        .await
                        .expect("Failed to submit proof");

                    info!("Job {} proof sent to DA", job_id);

                    // stores tx id and removes job from pending da submission
                    ledger_db
                        .finalize_proving_job(job_id, tx_id.into())
                        .expect("Should update proving job tx id");
                });
            }
        })
    }

    /// Resubmits proofs for jobs that finished proving but did not get submitted to DA before
    /// the node was restarted.
    #[instrument(name = "resubmit_pending_l1_proofs", skip_all)]
    async fn resubmit_pending_l1_proofs(&self) {
        let job_ids = self
            .ledger_db
            .get_pending_l1_submission_jobs()
            .expect("Should get pending l1 jobs");

        for job_id in job_ids {
            let stored_proof = self
                .ledger_db
                .get_proof_by_job_id(job_id)
                .expect("Should get proof by job id")
                .expect("Proof of job must exist");
            assert_eq!(
                stored_proof.l1_tx_id, None,
                "Got pending l1 submission job which contains l1 tx id"
            );

            let prover_service = self.prover_service.clone();
            let ledger_db = self.ledger_db.clone();
            info!("Submitting recovered proof for job {}", job_id);
            tokio::spawn(async move {
                let tx_id = prover_service
                    .submit_proof(stored_proof.proof, job_id)
                    .await
                    .expect("Failed to submit transaction");
                info!("Recovered Job {} proof sent to DA", job_id);

                ledger_db
                    .finalize_proving_job(job_id, tx_id.into())
                    .expect("Should update proving job tx id");
                info!("Finalized recovered proving job: {}", job_id);
            });
        }
    }

    /// Given a range of l2 blocks, this function retrieves the state diff for each block in the range
    /// and merges them into a single state diff.
    ///
    /// # Arguments
    /// * `start_height` - The starting L2 block height for the range
    /// * `end_height` - The ending L2 block height for the range
    ///
    /// # Returns
    /// A `StateDiff` that represents the merged state diff for the given range of L2 blocks.
    fn get_state_diff(&self, start_height: u64, end_height: u64) -> anyhow::Result<StateDiff> {
        let mut commitment_state_diff = StateDiff::new();
        for l2_height in start_height..=end_height {
            let state_diff = self
                .ledger_db
                .get_l2_state_diff(L2BlockNumber(l2_height))?
                .expect("L2 state diff must exist");
            commitment_state_diff = merge_state_diffs(commitment_state_diff, state_diff);
        }

        Ok(commitment_state_diff)
    }

    /// Determines whether the prover should attempt to prove based on the configured proving mode and sampling rate.
    /// This function checks the `proving_mode` in the `prover_config` and applies the sampling rate if applicable.
    ///
    /// # Returns
    /// A boolean indicating whether the prover should proceed with proving.
    fn should_prove(&self) -> bool {
        match self.prover_config.proving_mode {
            // Unconditionally call prove
            ProverGuestRunConfig::ProveWithFakeProofs => true,
            // Call prove with a probability
            _ => {
                self.prover_config.proof_sampling_number == 0
                    || rand::thread_rng().gen_range(0..self.prover_config.proof_sampling_number)
                        == 0
            }
        }
    }
}

/// Represents the data required to create a batch proof circuit input from sequencer commitments
/// This structure contains the short header proofs, state transition witnesses,
/// cache prune L2 heights, committed L2 blocks, and the last L1 hash witness.
pub(crate) struct CommitmentStateTransitionData {
    /// The short header proofs for verifying the SetBlockInfo system transactions
    short_header_proofs: VecDeque<Vec<u8>>,
    /// Corresponding witness for the l2 blocks.
    state_transition_witnesses: VecDeque<Vec<(Witness, Witness)>>,
    /// L2 heights in which the guest should prune the log caches to avoid OOM.
    cache_prune_l2_heights: Vec<u64>,
    /// The L2 blocks that are inside the sequencer commitments.
    committed_l2_blocks: VecDeque<Vec<L2Block>>,
    /// Witness needed to get the last Bitcoin hash on Bitcoin Light Client contract
    last_l1_hash_witness: Witness,
}

/// This function retrieves the batch proof circuit input from the sequencer commitments
/// It processes the sequencer commitments, retrieves the corresponding L2 blocks,
/// generates the cumulative witnesses, and returns the necessary data for the batch proof circuit input.
/// Also verifies the commitment merkle root by calculating the merkle root from the L2 blocks
///
/// # Arguments
/// * `first_l2_height_of_commitments` - The first L2 block height of the commitments, needed to determine the range of L2 blocks to retrieve.
/// * `sequencer_commitments` - A slice of sequencer commitments to process.
/// * `ledger_db` - A reference to the ledger database to retrieve L2 blocks and state roots.
/// * `storage_manager` - A reference to the prover storage manager to create storage for L2 heights for applying them to state and getting the necessary witness data.
/// * `sequencer_pub_key` - The public key of the sequencer, used for applying L2 blocks and generating witnesses.
///
/// # Returns
/// A `CommitmentStateTransitionData` containing the short header proofs, state transition witnesses,
/// cache prune L2 heights, committed L2 blocks, and the last L1 hash witness.
pub(crate) fn get_batch_proof_circuit_input_from_commitments<
    Da: DaService,
    DB: BatchProverLedgerOps,
>(
    first_l2_height_of_commitments: u64,
    sequencer_commitments: &[SequencerCommitment],
    ledger_db: &DB,
    storage_manager: &ProverStorageManager,
    sequencer_pub_key: &K256PublicKey,
) -> Result<CommitmentStateTransitionData, anyhow::Error> {
    let mut committed_l2_blocks = VecDeque::with_capacity(sequencer_commitments.len());

    for (idx, sequencer_commitment) in sequencer_commitments.iter().enumerate() {
        // get the l2 height ranges of each seq_commitments

        let start_l2 = if idx == 0 {
            first_l2_height_of_commitments
        } else {
            sequencer_commitments[idx - 1].l2_end_block_number + 1
        };
        let end_l2 = sequencer_commitment.l2_end_block_number;

        let l2_blocks_in_commitment = ledger_db
            .get_l2_block_range(&(L2BlockNumber(start_l2)..=L2BlockNumber(end_l2)))
            .context("Failed to get l2 blocks")?;
        assert_eq!(
            l2_blocks_in_commitment
                .last()
                .expect("at least one must exist")
                .height,
            end_l2,
            "Should not try to create circuit input without ensuring the prover is synced"
        );

        let merkle_root = MerkleTree::<Sha256>::from_leaves(
            l2_blocks_in_commitment
                .iter()
                .map(|block| block.hash)
                .collect::<Vec<_>>()
                .as_slice(),
        )
        .root()
        .expect("Must have at least one l2 block");
        assert_eq!(
            merkle_root, sequencer_commitment.merkle_root,
            "Commitment merkle root mismatch"
        );

        let mut l2_blocks = Vec::with_capacity(l2_blocks_in_commitment.len());

        for l2_block in l2_blocks_in_commitment {
            let l2_block: L2Block = l2_block
                .try_into()
                .context("Failed to parse transactions")?;

            l2_blocks.push(l2_block);
        }
        committed_l2_blocks.push_back(l2_blocks);
    }

    let start_generate_cumulative_witness = std::time::Instant::now();
    // Replay transactions in the commitment blocks and collect cumulative witnesses
    let (
        state_transition_witnesses,
        cache_prune_l2_heights,
        short_header_proofs,
        last_l1_hash_witness,
    ) = generate_cumulative_witness::<Da, _>(
        &committed_l2_blocks,
        ledger_db,
        storage_manager,
        sequencer_pub_key,
    )?;

    BATCH_PROVER_METRICS
        .cumulative_witness_generation_time
        .record(
            std::time::Instant::now()
                .saturating_duration_since(start_generate_cumulative_witness)
                .as_secs_f64(),
        );

    Ok(CommitmentStateTransitionData {
        short_header_proofs,
        state_transition_witnesses,
        cache_prune_l2_heights,
        committed_l2_blocks,
        last_l1_hash_witness,
    })
}

/// This function will basically re-apply all the L2 blocks in the given
/// `committed_l2_blocks` to the prover storage manager and generate the cumulative witnesses.
/// This function will iterate over each commitment in the `committed_l2_blocks`
/// and apply each L2 block in the commitment to the prover storage manager.
/// It will also collect the short header proofs that are needed to verify the SetBlockInfo system transactions.
/// After applying each l2 block, it will check if the cache size exceeds the maximum allowed size,
/// and if so, it will prune the state and offchain logs to avoid OOM errors and push the l2 height where this should happen to the cache prune l2 heights.
///
/// # Arguments
/// * `committed_l2_blocks` - A reference to a deque of vectors of L2 blocks that are committed.
/// * `ledger_db` - A reference to the ledger database to retrieve L2 state roots and short header proofs.
/// * `storage_manager` - A reference to the prover storage manager to create storage for L2 heights for applying them to state and getting the necessary witness data.
/// * `sequencer_pub_key` - The public key of the sequencer, used for applying L2 blocks and generating witnesses.
///
/// # Returns
/// A tuple containing:
/// - A deque of vectors of tuples containing the state transition witness and offchain witness for each L2 block.
/// - A vector of L2 heights where the cache should be pruned to avoid OOM errors.
/// - A deque of vectors of serialized short header proofs.
/// - A witness for the last L1 hash, which is needed to get the last Bitcoin hash on the Bitcoin Light Client contract.
#[allow(clippy::type_complexity)]
fn generate_cumulative_witness<Da: DaService, DB: BatchProverLedgerOps>(
    committed_l2_blocks: &VecDeque<Vec<L2Block>>,
    ledger_db: &DB,
    storage_manager: &ProverStorageManager,
    sequencer_pub_key: &K256PublicKey,
) -> anyhow::Result<(
    VecDeque<Vec<(Witness, Witness)>>,
    Vec<u64>,
    VecDeque<Vec<u8>>,
    Witness, // last hash witness
)> {
    let mut short_header_proofs: VecDeque<Vec<u8>> = VecDeque::new();

    let mut state_transition_witnesses = VecDeque::with_capacity(committed_l2_blocks.len());

    let mut init_state_root = ledger_db
        .get_l2_state_root(committed_l2_blocks[0][0].height() - 1)?
        .expect("L2 state root must exist");

    let mut cumulative_state_log = None;
    let mut cumulative_offchain_log = None;
    let mut cache_prune_l2_heights = vec![];

    let mut stf =
        StfBlueprint::<DefaultContext, Da::Spec, CitreaRuntime<DefaultContext, Da::Spec>>::new();

    let last_l2_height = committed_l2_blocks
        .back()
        .expect("must have at least one commitment")
        .last()
        .expect("must have at least one l2 block")
        .height();

    for l2_blocks_in_commitment in committed_l2_blocks {
        let mut witnesses = Vec::with_capacity(l2_blocks_in_commitment.len());

        SHORT_HEADER_PROOF_PROVIDER
            .get()
            .unwrap()
            .clear_queried_hashes();

        for l2_block in l2_blocks_in_commitment {
            let l2_height = l2_block.height();

            let pre_state = storage_manager.create_storage_for_l2_height(l2_height);
            let current_spec = fork_from_block_number(l2_height).spec_id;

            let silent_subscriber = tracing_subscriber::registry().with(LevelFilter::OFF);
            let l2_block_result = tracing::subscriber::with_default(silent_subscriber, || {
                stf.apply_l2_block(
                    current_spec,
                    sequencer_pub_key,
                    &init_state_root,
                    pre_state,
                    cumulative_state_log.take(),
                    cumulative_offchain_log.take(),
                    Default::default(),
                    Default::default(),
                    l2_block,
                )
            })?;

            assert_eq!(
                l2_block.state_root(),
                l2_block_result.state_root_transition.final_root,
                "State root mismatch when regenerating witnesses"
            );

            init_state_root = l2_block_result.state_root_transition.final_root;

            let mut state_log = l2_block_result.state_log;
            let mut offchain_log = l2_block_result.offchain_log;

            // If cache grew too large, zkvm will error with OOM, hence, we pass
            // when to prune as hint
            if state_log.estimated_cache_size() + offchain_log.estimated_cache_size()
                > MAX_WITNESS_CACHE_SIZE
            {
                state_log.prune_half();
                offchain_log.prune_half();
                cache_prune_l2_heights.push(l2_height);
            }

            let state_log_cache_size = state_log.estimated_cache_size();
            let offchain_log_cache_size = offchain_log.estimated_cache_size();

            BATCH_PROVER_METRICS
                .state_log_cache_size
                .record(state_log_cache_size as f64);
            BATCH_PROVER_METRICS
                .offchain_log_cache_size
                .record(offchain_log_cache_size as f64);

            cumulative_state_log = Some(state_log);
            cumulative_offchain_log = Some(offchain_log);

            witnesses.push((l2_block_result.witness, l2_block_result.offchain_witness));
        }

        let new_hashes = SHORT_HEADER_PROOF_PROVIDER
            .get()
            .unwrap()
            .take_queried_hashes(
                l2_blocks_in_commitment[0].height()
                    ..=l2_blocks_in_commitment
                        .last()
                        .expect("must have at least one")
                        .height(),
            )?;

        for hash in new_hashes {
            let serialized_shp = ledger_db
                .get_short_header_proof_by_l1_hash(&hash)?
                .expect("Should exist");

            short_header_proofs.push_back(serialized_shp);
        }

        state_transition_witnesses.push_back(witnesses);
    }

    let mut last_l1_hash_witness = Witness::default();
    // if post tangerine we always need to read the last L1 hash on Bitcoin Light Client contract
    // if the provider have some hashes, circuit will use that.
    if short_header_proofs.is_empty() {
        let cumulative_state_log = cumulative_state_log.unwrap();
        let prover_storage = storage_manager.create_storage_for_l2_height(last_l2_height + 1);

        // we don't care about the return here
        // we only care about the last hash witness getting filled (or not)
        let _ = citrea_stf::verifier::get_last_l1_hash_on_contract::<DefaultContext>(
            cumulative_state_log,
            prover_storage,
            &mut last_l1_hash_witness,
            [0u8; 32], // final state root is only needed for JMT proof verification
        );
    }

    Ok((
        state_transition_witnesses,
        cache_prune_l2_heights,
        short_header_proofs,
        last_l1_hash_witness,
    ))
}

/// Given a previous sequencer commitment, this function will generate a `PrevHashProof`.
/// This proof will be used inside the circuit to verify the `prev_hash` field of the first
/// L2 block that will be run in the batch proof circuit for the given commitments.
fn get_prev_hash_proof<DB: BatchProverLedgerOps>(
    previous_commitment: &SequencerCommitment,
    ledger_db: &DB,
) -> PrevHashProof {
    let prev_commitment_start_height = if previous_commitment.index == 1 {
        get_tangerine_activation_height_non_zero()
    } else {
        ledger_db
            .get_commitment_by_index(previous_commitment.index - 1)
            .expect("Should get previous commitment")
            .expect("Previous commitment should exist")
            .l2_end_block_number
            + 1
    };

    let blocks = ledger_db
        .get_l2_block_range(
            &(L2BlockNumber(prev_commitment_start_height)
                ..=L2BlockNumber(previous_commitment.l2_end_block_number)),
        )
        .unwrap();

    let tree = MerkleTree::<Sha256>::from_leaves(
        blocks
            .iter()
            .map(|block| block.hash)
            .collect::<Vec<_>>()
            .as_slice(),
    );

    let merkle_proof = tree.proof(&[blocks.len() - 1]);

    let last_block: L2Block = blocks
        .into_iter()
        .last()
        .expect("Blocks must not be empty")
        .try_into()
        .unwrap();

    PrevHashProof {
        last_header: last_block.header.inner,
        merkle_proof_bytes: merkle_proof.to_bytes(),
        prev_sequencer_commitment_start: prev_commitment_start_height,
    }
}

/// Extracts the batch proof output and verifies the proof against the code commitment
/// active at the last L2 block in the job. Checks that the proof reports that same height.
///
/// If proof verification fails, the function panics with the job ID.
///
/// # Arguments
/// * `job_id` - The unique identifier for the proving job.
/// * `proof` - The proof to extract the output from.
/// * `last_l2_height` - Last L2 height the job was asked to prove.
/// * `code_commitments_by_height` - Code commitments keyed by L2 activation height.
///
/// # Returns
/// A `BatchProofCircuitOutput` that contains the extracted output from the proof.
fn extract_proof_output<Vm: ZkvmHost>(
    job_id: &Uuid,
    proof: &Proof,
    last_l2_height: u64,
    code_commitments_by_height: &BTreeMap<u64, Vm::CodeCommitment>,
    network: Network,
) -> BatchProofCircuitOutput {
    let output = Vm::extract_output::<BatchProofCircuitOutput>(proof)
        .expect("Failed to extract batch proof output");

    let code_commitment = code_commitments_by_height
        .range(..=last_l2_height)
        .next_back()
        .map(|(_, commitment)| commitment)
        .expect("No batch proof guest for the job's last L2 height");

    info!(
        "Verifying proof with job_id={} using image ID: {:?}",
        job_id, code_commitment
    );

    Vm::verify(
        proof.as_slice(),
        code_commitment,
        network_to_dev_mode(network),
    )
    .unwrap_or_else(|_| panic!("Failed to verify proof with job_id={job_id}"));

    assert_eq!(
        output.last_l2_height(),
        last_l2_height,
        "Unexpected proof output height for job_id={job_id}"
    );
    debug!("circuit output: {:?}", output);
    output
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use citrea_common::BatchProverConfig;
    use citrea_primitives::forks::FORKS;
    use citrea_primitives::MAX_TX_BODY_SIZE;
    use prover_services::{ParallelProverService, ProofGenMode};
    use sov_db::ledger_db::{BatchProverLedgerOps, LedgerDB, SharedLedgerOps};
    use sov_db::rocks_db_config::RocksdbConfig;
    use sov_db::schema::tables::BATCH_PROVER_LEDGER_TABLES;
    use sov_db::schema::types::L2BlockNumber;
    use sov_mock_da::{MockAddress, MockDaService};
    use sov_mock_zkvm::MockZkvm;
    use sov_modules_api::fork::Fork;
    use sov_modules_api::{L2Block, SpecId};
    use sov_prover_storage_manager::ProverStorageManager;
    use sov_rollup_interface::block::{L2Header, SignedL2Header};
    use sov_rollup_interface::da::{LatestDaState, SequencerCommitment};
    use tempfile::TempDir;
    use tokio::sync::{broadcast, mpsc};

    use super::{Prover, ProverRequest, ProvingJob, Risc0Cutoff};
    use crate::partition::{Partition, PartitionMode};

    // This might be a bit problematic if another unit test in this crate wants
    // to use different set of forks for any reason.
    const TEST_FORKS: &[Fork] = &[
        Fork::new(SpecId::Tangerine, 0),
        Fork::new(SpecId::Tangelo, 10),
    ];

    struct MockProverData {
        prover: Prover<MockDaService, LedgerDB, MockZkvm>,
        _l1_signal_tx: mpsc::Sender<()>,
        _l2_block_tx: broadcast::Sender<u64>,
        _request_tx: mpsc::Sender<ProverRequest>,
    }

    fn create_mock_prover() -> MockProverData {
        let _ = FORKS.set(TEST_FORKS);

        let tmpdir = TempDir::new().unwrap();
        let ledger_db = LedgerDB::with_config(&RocksdbConfig::new(
            tmpdir.path(),
            None,
            Some(
                BATCH_PROVER_LEDGER_TABLES
                    .iter()
                    .map(ToString::to_string)
                    .collect(),
            ),
        ))
        .unwrap();
        let storage_manager = ProverStorageManager::new(sov_state::Config {
            path: tmpdir.path().to_path_buf(),
            db_max_open_files: None,
        })
        .unwrap();
        let da_service = Arc::new(MockDaService::new(
            MockAddress::from([2; 32]),
            tmpdir.path(),
        ));
        let vm = MockZkvm::new();
        let prover_service =
            Arc::new(ParallelProverService::new(da_service, vm, ProofGenMode::Execute, 1).unwrap());

        let (l1_signal_tx, l1_signal_rx) = mpsc::channel(1);
        let (l2_block_tx, l2_block_rx) = broadcast::channel(4);
        let (request_tx, request_rx) = mpsc::channel(4);

        let prover = Prover::new(
            sov_rollup_interface::Network::Nightly,
            BatchProverConfig::default(),
            ledger_db,
            storage_manager,
            prover_service,
            vec![2; 33],
            Default::default(),
            Default::default(),
            l1_signal_rx,
            l2_block_rx,
            request_rx,
        );

        MockProverData {
            prover,
            _l1_signal_tx: l1_signal_tx,
            _l2_block_tx: l2_block_tx,
            _request_tx: request_tx,
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn watcher_survives_failed_proofs() {
        let data = create_mock_prover();
        let (jobs_tx, jobs_rx) = mpsc::unbounded_channel();
        let watcher = data.prover.watch_proving_jobs(jobs_rx);
        for _ in 0..2 {
            let (tx, rx) = tokio::sync::oneshot::channel();
            jobs_tx
                .send(ProvingJob {
                    id: uuid::Uuid::new_v4(),
                    last_l2_height: 0,
                    proof: rx,
                })
                .unwrap();
            drop(tx);
        }
        drop(jobs_tx);

        tokio::time::timeout(std::time::Duration::from_secs(5), watcher)
            .await
            .expect("watcher should drain the queue")
            .expect("failed proofs must not panic the watcher");
    }

    fn put_l2_blocks(ledger_db: &LedgerDB, l2_block_data: Vec<(u64, usize)>) {
        for (l2_height, diff_size) in l2_block_data {
            let l2_block = L2Block::new(
                SignedL2Header::new(
                    L2Header::new(l2_height, [0; 32], [0; 32], 0, [0; 32], 0),
                    [0; 32],
                    vec![],
                ),
                vec![],
            );
            ledger_db.commit_l2_block(l2_block, vec![], None).unwrap();
            // random key to ensures that with each block state size grows consistently
            let state_key = Arc::from(rand::random::<u64>().to_le_bytes());
            // random value ensures that the borsh can not compress properly
            let state_value = Some(Arc::from_iter(
                vec![0; diff_size].into_iter().map(|_| rand::random::<u8>()),
            ));
            let state_diff = vec![(state_key, state_value)];
            ledger_db
                .set_l2_state_diff(L2BlockNumber(l2_height), state_diff)
                .unwrap();
        }
    }

    fn put_commitments(ledger_db: &LedgerDB, commitments: &[SequencerCommitment]) {
        for commitment in commitments {
            ledger_db.put_commitment_by_index(commitment).unwrap();
        }
    }

    /// Synthetic cutoff: RISC0 proved up to commitment 3, which ends at L2 height 3.
    const RISC0_CUTOFF: Risc0Cutoff = Risc0Cutoff {
        // Only the light client prover uses P0's DA state
        da_state: LatestDaState {
            block_hash: [0; 32],
            block_height: 100,
            total_work: [0; 32],
            current_target_bits: 0,
            epoch_start_time: 0,
            prev_11_timestamps: [0; 11],
        },
        l2_state_root: [3; 32],
        last_l2_height: 3,
        last_sequencer_commitment_index: 3,
        lc_state_root: [4; 32],
    };

    /// Commitment `index` ends at L2 height `index`.
    fn cutoff_commitments(indices: std::ops::RangeInclusive<u32>) -> Vec<SequencerCommitment> {
        indices
            .map(|index| SequencerCommitment {
                merkle_root: [index as u8; 32],
                index,
                l2_end_block_number: index.into(),
            })
            .collect()
    }

    /// The pending commitments up to P0 are dropped and remain known as previous commitments.
    /// The ones after it stay pending until their L2 blocks are synced, then they are
    /// partitioned starting after P0.
    #[tokio::test(flavor = "multi_thread")]
    async fn try_proving_drops_commitments_proven_by_risc0() {
        for mode in [PartitionMode::OneByOne, PartitionMode::Normal] {
            let MockProverData { mut prover, .. } = create_mock_prover();
            prover.risc0_cutoff = Some(RISC0_CUTOFF);
            put_l2_blocks(&prover.ledger_db, (1..=3).map(|h| (h, 0)).collect());
            let commitments = cutoff_commitments(1..=5);
            put_commitments(&prover.ledger_db, &commitments);
            for commitment in &commitments {
                prover
                    .ledger_db
                    .put_prover_pending_commitment(commitment.index)
                    .unwrap();
            }

            assert!(prover.try_proving(mode, false).await.unwrap().is_empty());
            let mut pending = prover.ledger_db.get_prover_pending_commitments().unwrap();
            assert_eq!(pending, commitments[3..], "{mode:?}");
            for commitment in &commitments[..3] {
                let index = commitment.index;
                assert!(prover
                    .ledger_db
                    .get_job_id_by_commitment_index(index)
                    .unwrap()
                    .is_none());
                assert_eq!(
                    prover.ledger_db.get_commitment_by_index(index).unwrap(),
                    Some(commitment.clone())
                );
            }

            put_l2_blocks(&prover.ledger_db, (4..=5).map(|h| (h, 0)).collect());
            let partitions = prover.create_partitions(&mut pending, mode).unwrap();
            assert_eq!(partitions[0].start_height, 4, "{mode:?}");
            let partitioned: Vec<_> = partitions
                .iter()
                .flat_map(|partition| partition.commitments.iter().map(|c| c.index))
                .collect();
            assert_eq!(partitioned, [4, 5], "{mode:?}");
        }
    }

    /// Partitions whose first commitment is up to P0 are rejected before their input is
    /// created. Commitment 3 ends exactly at `P0.last_l2_height`, the spec's L2 height check
    /// `end_l2_height < P0.last_l2_height` would accept it.
    #[tokio::test(flavor = "multi_thread")]
    async fn create_circuit_input_rejects_partitions_starting_up_to_risc0_cutoff() {
        let MockProverData { mut prover, .. } = create_mock_prover();
        prover.risc0_cutoff = Some(RISC0_CUTOFF);
        put_l2_blocks(&prover.ledger_db, (1..=5).map(|h| (h, 0)).collect());
        let commitments = cutoff_commitments(1..=5);
        put_commitments(&prover.ledger_db, &commitments);

        for range in [0..1, 2..3, 1..3, 2..4, 2..5] {
            let partition = Partition {
                commitments: &commitments[range.clone()],
                start_height: range.start as u64 + 1,
                end_height: range.end as u64,
            };
            let error = prover
                .create_circuit_input(&partition, uuid::Uuid::nil())
                .err()
                .unwrap_or_else(|| panic!("{range:?} must be rejected"));
            assert!(
                error.to_string().contains("is proven by RISC0"),
                "{range:?}: {error}"
            );
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn simple_commitment_partition() {
        let MockProverData { mut prover, .. } = create_mock_prover();
        // put 3 l2 blocks with 0 diff size
        put_l2_blocks(&prover.ledger_db, vec![(1, 0), (2, 0), (3, 0)]);

        // 1 small commitment should produce 1 partition
        {
            let mut commitments = vec![SequencerCommitment {
                merkle_root: [0; 32],
                index: 1,
                l2_end_block_number: 3,
            }];
            put_commitments(&prover.ledger_db, &commitments);

            let partitions = prover
                .create_partitions(&mut commitments, PartitionMode::Normal)
                .unwrap();
            assert_eq!(partitions.len(), 1);
            let partition = &partitions[0];
            assert_eq!(partition.start_height, 1);
            assert_eq!(partition.end_height, 3);
            assert_eq!(partition.commitments.len(), 1);
        }

        // override previous commitment index 1 here as well
        let mut commitments = vec![
            SequencerCommitment {
                merkle_root: [0; 32],
                index: 1,
                l2_end_block_number: 2,
            },
            SequencerCommitment {
                merkle_root: [0; 32],
                index: 2,
                l2_end_block_number: 3,
            },
        ];
        put_commitments(&prover.ledger_db, &commitments);

        // 2 consecutive small commitments should produce 1 partition
        {
            let partitions = prover
                .create_partitions(&mut commitments, PartitionMode::Normal)
                .unwrap();
            assert_eq!(partitions.len(), 1);
            let partition = &partitions[0];
            assert_eq!(partition.start_height, 1);
            assert_eq!(partition.end_height, 3);
            assert_eq!(partition.commitments.len(), 2);
        }

        // test OneByOne partition mode
        {
            let partitions = prover
                .create_partitions(&mut commitments, PartitionMode::OneByOne)
                .unwrap();
            assert_eq!(partitions.len(), 2);

            let partition_1 = &partitions[0];
            assert_eq!(partition_1.start_height, 1);
            assert_eq!(partition_1.end_height, 2);
            assert_eq!(partition_1.commitments.len(), 1);

            let partition_2 = &partitions[1];
            assert_eq!(partition_2.start_height, 3);
            assert_eq!(partition_2.end_height, 3);
            assert_eq!(partition_2.commitments.len(), 1);
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn commitment_partition_with_state_diff() {
        let MockProverData { mut prover, .. } = create_mock_prover();
        // put 3 l2 blocks with total state diff of 1.33 * maxsize
        put_l2_blocks(
            &prover.ledger_db,
            vec![
                (1, 0),
                (2, MAX_TX_BODY_SIZE * 2 / 3),
                (3, MAX_TX_BODY_SIZE * 2 / 3),
            ],
        );

        // commitments with big state diff will create partitions (block 2 and 3)
        let mut commitments = vec![
            SequencerCommitment {
                merkle_root: [0; 32],
                index: 1,
                l2_end_block_number: 1,
            },
            SequencerCommitment {
                merkle_root: [0; 32],
                index: 2,
                l2_end_block_number: 2,
            },
            SequencerCommitment {
                merkle_root: [0; 32],
                index: 3,
                l2_end_block_number: 3,
            },
        ];
        put_commitments(&prover.ledger_db, &commitments);

        let partitions = prover
            .create_partitions(&mut commitments, PartitionMode::Normal)
            .unwrap();
        assert_eq!(partitions.len(), 2);
        let partition_1 = &partitions[0];
        assert_eq!(partition_1.start_height, 1);
        assert_eq!(partition_1.end_height, 2);
        assert_eq!(partition_1.commitments.len(), 2);

        let partition_2 = &partitions[1];
        assert_eq!(partition_2.start_height, 3);
        assert_eq!(partition_2.end_height, 3);
        assert_eq!(partition_2.commitments.len(), 1);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn commitment_partition_with_spec_change() {
        let MockProverData { mut prover, .. } = create_mock_prover();
        // put 4 l2 blocks where l2 blocks are switching to a new fork
        put_l2_blocks(
            &prover.ledger_db,
            vec![
                (1, 0),
                (2, 0),
                (3, 0),
                (4, 0),
                (5, 0),
                (6, 0),
                (7, 0),
                (8, 0),
                (9, 0),
                (10, 0),
                (11, 0),
            ],
        );

        let mut commitments = vec![
            SequencerCommitment {
                merkle_root: [0; 32],
                index: 1,
                l2_end_block_number: 8,
            },
            SequencerCommitment {
                merkle_root: [0; 32],
                index: 2,
                l2_end_block_number: 10,
            },
            SequencerCommitment {
                merkle_root: [0; 32],
                index: 3,
                l2_end_block_number: 11,
            },
        ];
        put_commitments(&prover.ledger_db, &commitments);

        let partitions = prover
            .create_partitions(&mut commitments, PartitionMode::Normal)
            .unwrap();
        assert_eq!(partitions.len(), 2);
        // first partition is commitment index 1
        let partition_1 = &partitions[0];
        assert_eq!(partition_1.start_height, 1);
        assert_eq!(partition_1.end_height, 8);
        assert_eq!(partition_1.commitments.len(), 1);

        // second partitions is commitment indices 2 and 3
        let partition_2 = &partitions[1];
        assert_eq!(partition_2.start_height, 9);
        assert_eq!(partition_2.end_height, 11);
        assert_eq!(partition_2.commitments.len(), 2);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn commitment_count_max_one() {
        // max_commitments_per_proof = 1
        let MockProverData { mut prover, .. } = create_mock_prover();
        prover.prover_config.max_commitments_per_proof = Some(1);

        put_l2_blocks(
            &prover.ledger_db,
            vec![(1, 100), (2, 100), (3, 100), (4, 100)],
        );

        let mut commitments = vec![
            SequencerCommitment {
                merkle_root: [0; 32],
                index: 1,
                l2_end_block_number: 1,
            },
            SequencerCommitment {
                merkle_root: [0; 32],
                index: 2,
                l2_end_block_number: 2,
            },
            SequencerCommitment {
                merkle_root: [0; 32],
                index: 3,
                l2_end_block_number: 3,
            },
            SequencerCommitment {
                merkle_root: [0; 32],
                index: 4,
                l2_end_block_number: 4,
            },
        ];
        put_commitments(&prover.ledger_db, &commitments);

        let partitions = prover
            .create_partitions(&mut commitments, PartitionMode::Normal)
            .unwrap();

        assert_eq!(partitions.len(), 4);
        assert_eq!(partitions[0].commitments.len(), 1);
        assert_eq!(partitions[0].commitments[0].index, 1);
        assert_eq!(partitions[0].start_height, 1);
        assert_eq!(partitions[0].end_height, 1);

        assert_eq!(partitions[1].commitments.len(), 1);
        assert_eq!(partitions[1].commitments[0].index, 2);
        assert_eq!(partitions[1].start_height, 2);
        assert_eq!(partitions[1].end_height, 2);

        assert_eq!(partitions[2].commitments.len(), 1);
        assert_eq!(partitions[2].commitments[0].index, 3);
        assert_eq!(partitions[2].start_height, 3);
        assert_eq!(partitions[2].end_height, 3);

        assert_eq!(partitions[3].commitments.len(), 1);
        assert_eq!(partitions[3].commitments[0].index, 4);
        assert_eq!(partitions[3].start_height, 4);
        assert_eq!(partitions[3].end_height, 4);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn commitment_count_max_two() {
        // max_commitments_per_proof = 2
        let MockProverData { mut prover, .. } = create_mock_prover();
        prover.prover_config.max_commitments_per_proof = Some(2);

        put_l2_blocks(
            &prover.ledger_db,
            vec![(1, 100), (2, 100), (3, 100), (4, 100), (5, 100), (6, 100)],
        );

        let mut commitments = vec![
            SequencerCommitment {
                merkle_root: [0; 32],
                index: 1,
                l2_end_block_number: 1,
            },
            SequencerCommitment {
                merkle_root: [0; 32],
                index: 2,
                l2_end_block_number: 2,
            },
            SequencerCommitment {
                merkle_root: [0; 32],
                index: 3,
                l2_end_block_number: 3,
            },
            SequencerCommitment {
                merkle_root: [0; 32],
                index: 4,
                l2_end_block_number: 4,
            },
            SequencerCommitment {
                merkle_root: [0; 32],
                index: 5,
                l2_end_block_number: 5,
            },
            SequencerCommitment {
                merkle_root: [0; 32],
                index: 6,
                l2_end_block_number: 6,
            },
        ];
        put_commitments(&prover.ledger_db, &commitments);

        let partitions = prover
            .create_partitions(&mut commitments, PartitionMode::Normal)
            .unwrap();

        assert_eq!(partitions.len(), 3,);

        // Partition 1: commitments 1 and 2
        assert_eq!(partitions[0].commitments.len(), 2);
        assert_eq!(partitions[0].commitments[0].index, 1);
        assert_eq!(partitions[0].commitments[1].index, 2);
        assert_eq!(partitions[0].start_height, 1);
        assert_eq!(partitions[0].end_height, 2);

        // Partition 2: commitments 3 and 4
        assert_eq!(partitions[1].commitments.len(), 2);
        assert_eq!(partitions[1].commitments[0].index, 3);
        assert_eq!(partitions[1].commitments[1].index, 4);
        assert_eq!(partitions[1].start_height, 3);
        assert_eq!(partitions[1].end_height, 4);

        // Partition 3: commitments 5 and 6
        assert_eq!(partitions[2].commitments.len(), 2);
        assert_eq!(partitions[2].commitments[0].index, 5);
        assert_eq!(partitions[2].commitments[1].index, 6);
        assert_eq!(partitions[2].start_height, 5);
        assert_eq!(partitions[2].end_height, 6);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn commitment_count_max_three() {
        // max_commitments_per_proof = 3, 7 commitments
        let MockProverData { mut prover, .. } = create_mock_prover();
        prover.prover_config.max_commitments_per_proof = Some(3);

        put_l2_blocks(
            &prover.ledger_db,
            vec![
                (1, 100),
                (2, 100),
                (3, 100),
                (4, 100),
                (5, 100),
                (6, 100),
                (7, 100),
            ],
        );

        let mut commitments = vec![
            SequencerCommitment {
                merkle_root: [0; 32],
                index: 1,
                l2_end_block_number: 1,
            },
            SequencerCommitment {
                merkle_root: [0; 32],
                index: 2,
                l2_end_block_number: 2,
            },
            SequencerCommitment {
                merkle_root: [0; 32],
                index: 3,
                l2_end_block_number: 3,
            },
            SequencerCommitment {
                merkle_root: [0; 32],
                index: 4,
                l2_end_block_number: 4,
            },
            SequencerCommitment {
                merkle_root: [0; 32],
                index: 5,
                l2_end_block_number: 5,
            },
            SequencerCommitment {
                merkle_root: [0; 32],
                index: 6,
                l2_end_block_number: 6,
            },
            SequencerCommitment {
                merkle_root: [0; 32],
                index: 7,
                l2_end_block_number: 7,
            },
        ];
        put_commitments(&prover.ledger_db, &commitments);

        let partitions = prover
            .create_partitions(&mut commitments, PartitionMode::Normal)
            .unwrap();

        assert_eq!(partitions.len(), 3,);

        // Partition 1: commitments 1, 2, 3
        assert_eq!(partitions[0].commitments.len(), 3,);
        assert_eq!(partitions[0].commitments[0].index, 1);
        assert_eq!(partitions[0].commitments[1].index, 2);
        assert_eq!(partitions[0].commitments[2].index, 3);
        assert_eq!(partitions[0].start_height, 1);
        assert_eq!(partitions[0].end_height, 3);

        // Partition 2: commitments 4, 5, 6
        assert_eq!(partitions[1].commitments.len(), 3,);
        assert_eq!(partitions[1].commitments[0].index, 4);
        assert_eq!(partitions[1].commitments[1].index, 5);
        assert_eq!(partitions[1].commitments[2].index, 6);
        assert_eq!(partitions[1].start_height, 4);
        assert_eq!(partitions[1].end_height, 6);

        // Partition 3: commitment 7
        assert_eq!(partitions[2].commitments.len(), 1,);
        assert_eq!(partitions[2].commitments[0].index, 7);
        assert_eq!(partitions[2].start_height, 7);
        assert_eq!(partitions[2].end_height, 7);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn commitment_count_with_remainder() {
        // max=2, 3 commitments
        let MockProverData { mut prover, .. } = create_mock_prover();
        prover.prover_config.max_commitments_per_proof = Some(2);

        put_l2_blocks(&prover.ledger_db, vec![(1, 100), (2, 100), (3, 100)]);

        let mut commitments = vec![
            SequencerCommitment {
                merkle_root: [0; 32],
                index: 1,
                l2_end_block_number: 1,
            },
            SequencerCommitment {
                merkle_root: [0; 32],
                index: 2,
                l2_end_block_number: 2,
            },
            SequencerCommitment {
                merkle_root: [0; 32],
                index: 3,
                l2_end_block_number: 3,
            },
        ];
        put_commitments(&prover.ledger_db, &commitments);

        let partitions = prover
            .create_partitions(&mut commitments, PartitionMode::Normal)
            .unwrap();

        assert_eq!(partitions.len(), 2);

        // First partition: commitments 1 and 2
        assert_eq!(partitions[0].commitments.len(), 2);
        assert_eq!(partitions[0].commitments[0].index, 1);
        assert_eq!(partitions[0].commitments[1].index, 2);

        // Second partition: commitment 3
        assert_eq!(partitions[1].commitments.len(), 1);
        assert_eq!(partitions[1].commitments[0].index, 3);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn commitment_count_no_limit() {
        // No limit set (None) - all commitments in one partition
        let MockProverData { mut prover, .. } = create_mock_prover();
        prover.prover_config.max_commitments_per_proof = None;

        put_l2_blocks(
            &prover.ledger_db,
            vec![(1, 100), (2, 100), (3, 100), (4, 100), (5, 100)],
        );

        let mut commitments = vec![
            SequencerCommitment {
                merkle_root: [0; 32],
                index: 1,
                l2_end_block_number: 1,
            },
            SequencerCommitment {
                merkle_root: [0; 32],
                index: 2,
                l2_end_block_number: 2,
            },
            SequencerCommitment {
                merkle_root: [0; 32],
                index: 3,
                l2_end_block_number: 3,
            },
            SequencerCommitment {
                merkle_root: [0; 32],
                index: 4,
                l2_end_block_number: 4,
            },
            SequencerCommitment {
                merkle_root: [0; 32],
                index: 5,
                l2_end_block_number: 5,
            },
        ];
        put_commitments(&prover.ledger_db, &commitments);

        let partitions = prover
            .create_partitions(&mut commitments, PartitionMode::Normal)
            .unwrap();

        assert_eq!(partitions.len(), 1);
        assert_eq!(partitions[0].commitments.len(), 5);
    }
}
