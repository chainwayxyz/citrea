//! Charges tracer responses built after execution to the request's memory budget.
//!
//! Covers prestate responses and `traceAddress` entries from standalone flat-call traces.

use alloy_primitives::{Address, B256, KECCAK256_EMPTY};
use alloy_rpc_types_trace::geth::mux::MuxConfig;
use alloy_rpc_types_trace::geth::{
    AccountState, GethDebugBuiltInTracerType, GethDebugTracerType, PreStateConfig, PreStateFrame,
    PreStateMode,
};
use evm2::evm::{DynDatabase, PendingState};
use evm2_inspectors::tracing::types::CallTraceNode;
use evm2_inspectors::tracing::TracingInspectorConfig;
use reth_rpc_eth_types::error::{EthApiError, EthResult};

use super::trace_limit::TraceMemoryUsage;

/// Estimated memory overhead per `BTreeMap` entry for child pointers and unused slots.
/// The estimate excludes the key and value, which callers count separately.
const BTREE_ENTRY_OVERHEAD: usize = 2 * core::mem::size_of::<usize>();
const STORAGE_ENTRY_SIZE: usize = 2 * core::mem::size_of::<B256>() + BTREE_ENTRY_OVERHEAD;

/// Estimates the memory a prestate frame retains for an [`AccountState`], including its
/// address key, map entry overhead, account record, code, and storage slots. Code can account
/// for up to 24 KiB per account under EIP-170.
fn account_state_size(account: &AccountState) -> usize {
    core::mem::size_of::<Address>()
        + BTREE_ENTRY_OVERHEAD
        + core::mem::size_of::<AccountState>()
        + account.code.as_ref().map_or(0, |code| code.len())
        + account.storage.len() * STORAGE_ENTRY_SIZE
}

/// Builds the default prestate response, including entries for empty accounts.
/// Checks the memory budget for each account before allocating its storage map.
///
/// `state` holds every account and storage slot the transaction loaded, with their values from
/// before the transaction.
pub(crate) fn default_prestate(
    state: &PendingState,
    config: &PreStateConfig,
    db: &mut dyn DynDatabase,
    usage: &TraceMemoryUsage,
) -> EthResult<PreStateFrame> {
    let mut frame = PreStateMode::default();
    for changes in state.account_changes() {
        let (nonce, balance, code_hash, code) = changes
            .original
            .map_or((0, Default::default(), KECCAK256_EMPTY, None), |info| {
                (info.nonce, info.balance, info.code_hash, info.code.clone())
            });
        let code = if config.code_enabled() && code_hash != KECCAK256_EMPTY {
            code.or_else(|| db.get_code_by_hash(&code_hash).ok())
                .map(|code| code.original_bytes())
        } else {
            None
        };
        let mut entry = AccountState::from_account_info(nonce, balance, code);
        let storage_size = if config.storage_enabled() {
            changes.storage.slots.len() * STORAGE_ENTRY_SIZE
        } else {
            0
        };
        charge_response(account_state_size(&entry) + storage_size, usage)?;
        if config.storage_enabled() {
            entry.storage.extend(
                changes
                    .storage
                    .slots
                    .iter()
                    .map(|(&key, slot)| (B256::from(key), B256::from(slot.value.original))),
            );
        }
        frame.0.insert(changes.address, entry);
    }
    Ok(PreStateFrame::Default(frame))
}

/// Approximate bytes a prestate frame retains.
///
/// In diff mode, this counts only the entries that remain after pruning. The transaction's
/// gas bounds how much state the tracer can record before pruning.
pub(crate) fn prestate_frame_size(frame: &PreStateFrame) -> usize {
    match frame {
        PreStateFrame::Default(prestate) => prestate.0.values().map(account_state_size).sum(),
        PreStateFrame::Diff(diff) => diff
            .pre
            .values()
            .chain(diff.post.values())
            .map(account_state_size)
            .sum(),
    }
}

/// Counts the bytes needed for the flat-call `traceAddress` entries from `nodes`.
///
/// Each emitted trace has one `usize` per level of depth in its address. Count one address
/// per non-precompile call and an additional address for each `SELFDESTRUCT` trace.
/// Walking the recorded calls provides that size before the caller allocates the response,
/// so the caller can reject a response that exceeds the budget.
pub(crate) fn flat_call_retained_bytes(nodes: &[CallTraceNode]) -> usize {
    // Nodes are stored parent-before-child, so one forward pass resolves every depth.
    let mut depth = vec![0usize; nodes.len()];
    let mut total_len = 0usize;
    for (idx, node) in nodes.iter().enumerate() {
        if let Some(parent) = node.parent {
            depth[idx] = depth.get(parent).copied().unwrap_or(0).saturating_add(1);
        }
        if node.is_precompile() {
            // filtered out of the flat-call output
            continue;
        }
        total_len = total_len.saturating_add(depth[idx]);
        if node.is_selfdestruct() {
            // emits an additional trace whose address is this node's plus one element
            total_len = total_len.saturating_add(depth[idx].saturating_add(1));
        }
    }
    total_len.saturating_mul(core::mem::size_of::<usize>())
}

/// Merges the recording options of the tracers that share a tracing inspector in
/// [`MuxInspector`](evm2_inspectors::tracing::MuxInspector), the same way it merges them. Returns [`None`] when the
/// configuration requests only the four-byte tracer, which runs without a shared
/// tracing inspector.
///
/// `MuxInspector::try_from_config` validates the input but keeps the merged options private.
/// Call this helper after that validation succeeds.
pub(crate) fn mux_tracing_config(config: &MuxConfig) -> Option<TracingInspectorConfig> {
    let mut merged = TracingInspectorConfig::none();
    let mut has_tracing = false;
    for (tracer, tracer_config) in &config.0 {
        let GethDebugTracerType::BuiltInTracer(tracer) = tracer else {
            continue;
        };
        let tracer_config = tracer_config.clone().unwrap_or_default();
        match tracer {
            GethDebugBuiltInTracerType::FourByteTracer => continue,
            GethDebugBuiltInTracerType::CallTracer => {
                if let Ok(call_config) = tracer_config.into_call_config() {
                    merged.merge(TracingInspectorConfig::from_geth_call_config(&call_config));
                }
            }
            GethDebugBuiltInTracerType::PreStateTracer => {
                if let Ok(prestate_config) = tracer_config.into_pre_state_config() {
                    merged.merge(TracingInspectorConfig::from_geth_prestate_config(
                        &prestate_config,
                    ));
                }
            }
            GethDebugBuiltInTracerType::FlatCallTracer
                if tracer_config.into_flat_call_config().is_ok() =>
            {
                merged.merge(TracingInspectorConfig::default_parity());
            }
            _ => {}
        }
        has_tracing = true;
    }
    has_tracing.then_some(merged)
}

/// Charges response bytes against the shared request budget.
pub(crate) fn charge_response(size: usize, usage: &TraceMemoryUsage) -> EthResult<()> {
    if usage.remaining().is_some_and(|remaining| size > remaining) {
        return Err(EthApiError::EvmCustom(usage.response_too_large()));
    }
    usage.charge(size);
    Ok(())
}
