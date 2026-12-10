//! `debug_trace*` on Citrea's EVM.
//!
//! Tracers are built and formatted by evm2-inspectors' [`DebugInspector`], the way reth's debug
//! API does:
//! <https://github.com/paradigmxyz/reth/blob/v2.12.1/crates/rpc/rpc/src/debug.rs#L158-L230>.
//! On top of that, Citrea bounds the memory a request retains ([`TraceMemoryLimiter`]), builds the
//! default-mode prestate itself so it lists empty accounts, removes log indexes from call frames,
//! and rejects the tracers it does not serve.

use alloy_primitives::{TxHash, U256};
use alloy_rpc_types_trace::geth::mux::MuxConfig;
use alloy_rpc_types_trace::geth::{
    CallFrame, GethDebugBuiltInTracerType, GethDebugTracerConfig, GethDebugTracerType,
    GethDebugTracingOptions, GethTrace, NoopFrame, PreStateConfig,
};
use evm2::evm::Db;
use evm2_inspectors::tracing::{DebugInspector, TracingInspectorConfig, TransactionContext};
use reth_rpc_eth_types::error::{EthApiError, EthResult, RpcInvalidTransactionError};

use crate::evm::db::EvmDb;
use crate::evm::env::{BlockEnv, CfgEnv};
use crate::evm::executor::build_evm;
use crate::evm::l1_fee::L1FeeTracker;
pub(crate) use crate::evm::rpc_exec::{
    execute_with_citrea_handler, inspect_with_citrea_handler, to_eth_api_error, TxEnv, TxInfo,
};
use crate::evm::state_writes::StateWrites;
use crate::rpc_helpers::trace_limit::{
    trace_memory_limit_exceeded, TraceMemoryBudget, TraceMemoryLimiter, TraceMemoryUsage,
};
use crate::rpc_helpers::trace_response_size::{
    charge_response, default_prestate, flat_call_retained_bytes, mux_tracing_config,
    prestate_frame_size,
};

/// The state gas tracer requires Amsterdam's EIP-8037. Citrea runs Prague.
fn state_gas_tracer_unsupported() -> EthApiError {
    EthApiError::Unsupported("state gas tracer is not supported")
}

fn reject_state_gas_tracer(config: &MuxConfig) -> EthResult<()> {
    let state_gas = GethDebugTracerType::BuiltInTracer(GethDebugBuiltInTracerType::StateGasTracer);
    if config.0.contains_key(&state_gas) {
        return Err(state_gas_tracer_unsupported());
    }
    Ok(())
}

/// Removes log indexes from all call frames to preserve Citrea's RPC response format.
fn remove_call_log_indexes(frame: &mut CallFrame) {
    let mut frames = vec![frame];
    while let Some(frame) = frames.pop() {
        for log in &mut frame.logs {
            log.index = None;
        }
        frames.extend(&mut frame.calls);
    }
}

const PRESTATE_TRACER: GethDebugTracerType =
    GethDebugTracerType::BuiltInTracer(GethDebugBuiltInTracerType::PreStateTracer);
const FLAT_CALL_TRACER: GethDebugTracerType =
    GethDebugTracerType::BuiltInTracer(GethDebugBuiltInTracerType::FlatCallTracer);

fn mux_memory_budget<'a>(config: &MuxConfig, usage: &'a TraceMemoryUsage) -> TraceMemoryBudget<'a> {
    // Budget for what the shared inspector records, including call logs. A mux that runs
    // only the four-byte tracer uses the opaque budget because it retains no per-frame data.
    let budget = match mux_tracing_config(config) {
        Some(config) => TraceMemoryBudget::steps(usage, &config),
        None => TraceMemoryBudget::opaque(usage),
    };
    budget.with_flat_call_addresses(config.0.contains_key(&FLAT_CALL_TRACER))
}

/// Takes a default-mode prestate tracer out of a mux. Citrea builds that prestate itself.
fn take_default_prestate(config: &mut MuxConfig) -> Option<PreStateConfig> {
    let prestate = config
        .0
        .get(&PRESTATE_TRACER)?
        .clone()?
        .into_pre_state_config()
        .ok()?;
    if prestate.is_diff_mode() {
        return None;
    }
    config.0.remove(&PRESTATE_TRACER);
    Some(prestate)
}

/// How a request is traced, decided before execution.
struct TracePlan<'a> {
    opts: GethDebugTracingOptions,
    budget: TraceMemoryBudget<'a>,
    /// A default-mode prestate, built by Citrea rather than the inspector. Standalone unless
    /// `in_mux`.
    prestate: Option<PreStateConfig>,
    in_mux: bool,
}

/// Validates the tracer and picks its memory budget. Returns `Ok(None)` for the noop tracer.
fn plan(
    mut opts: GethDebugTracingOptions,
    usage: &TraceMemoryUsage,
) -> EthResult<Option<TracePlan<'_>>> {
    let invalid_config = |_| EthApiError::InvalidTracerConfig;
    let mut prestate = None;
    let mut in_mux = false;
    let budget = match &opts.tracer {
        None => TraceMemoryBudget::steps(
            usage,
            &TracingInspectorConfig::from_geth_config(&opts.config),
        ),
        Some(GethDebugTracerType::JsTracer(_)) => TraceMemoryBudget::opaque(usage),
        Some(GethDebugTracerType::BuiltInTracer(tracer)) => match tracer {
            GethDebugBuiltInTracerType::NoopTracer => return Ok(None),
            GethDebugBuiltInTracerType::FourByteTracer => TraceMemoryBudget::opaque(usage),
            GethDebugBuiltInTracerType::CallTracer => {
                let config = opts
                    .tracer_config
                    .clone()
                    .into_call_config()
                    .map_err(invalid_config)?;
                TraceMemoryBudget::steps(
                    usage,
                    &TracingInspectorConfig::from_geth_call_config(&config),
                )
            }
            GethDebugBuiltInTracerType::PreStateTracer => {
                let config = opts
                    .tracer_config
                    .clone()
                    .into_pre_state_config()
                    .map_err(invalid_config)?;
                let budget = TraceMemoryBudget::steps(
                    usage,
                    &TracingInspectorConfig::from_geth_prestate_config(&config),
                );
                if !config.is_diff_mode() {
                    prestate = Some(config);
                }
                budget
            }
            GethDebugBuiltInTracerType::FlatCallTracer => {
                opts.tracer_config
                    .clone()
                    .into_flat_call_config()
                    .map_err(invalid_config)?;
                TraceMemoryBudget::steps(usage, &TracingInspectorConfig::default_parity())
            }
            GethDebugBuiltInTracerType::MuxTracer => {
                let mut config = opts
                    .tracer_config
                    .clone()
                    .into_mux_config()
                    .map_err(invalid_config)?;
                reject_state_gas_tracer(&config)?;
                prestate = take_default_prestate(&mut config);
                in_mux = true;
                let budget = mux_memory_budget(&config, usage);
                opts.tracer_config = GethDebugTracerConfig(
                    serde_json::to_value(config).map_err(|_| EthApiError::InvalidTracerConfig)?,
                );
                budget
            }
            GethDebugBuiltInTracerType::Erc7562Tracer => {
                return Err(EthApiError::Unsupported("ERC-7562 tracer is not supported"))
            }
            GethDebugBuiltInTracerType::StateGasTracer => {
                return Err(state_gas_tracer_unsupported())
            }
            #[allow(unreachable_patterns)]
            _ => return Err(EthApiError::Unsupported("unsupported tracer")),
        },
    };
    Ok(Some(TracePlan {
        opts,
        budget,
        prestate,
        in_mux,
    }))
}

pub(crate) fn trace_call<C: sov_modules_api::Context>(
    tracing_options: GethDebugTracingOptions,
    config_env: CfgEnv,
    block_env: BlockEnv,
    tx_env: TxEnv,
    db: &mut EvmDb<'_, C>,
    l1_fee_rate: u128,
    usage: &TraceMemoryUsage,
) -> EthResult<GethTrace> {
    let Some(plan) = plan(tracing_options, usage)? else {
        return Ok(NoopFrame::default().into());
    };
    trace(
        plan,
        config_env,
        block_env,
        tx_env,
        None,
        db,
        l1_fee_rate,
        usage,
    )
    .map(|(trace, _)| trace)
}

/// Traces a transaction of a block and returns its trace and the state it writes.
#[allow(clippy::too_many_arguments)]
pub(crate) fn trace_transaction<C: sov_modules_api::Context>(
    opts: GethDebugTracingOptions,
    config_env: CfgEnv,
    block_env: BlockEnv,
    tx_env: TxEnv,
    tx_hash: &TxHash,
    db: &mut EvmDb<'_, C>,
    l1_fee_rate: u128,
    usage: &TraceMemoryUsage,
) -> EthResult<(GethTrace, StateWrites)> {
    let Some(plan) = plan(opts, usage)? else {
        // The noop tracer records nothing, but the transactions after this one in the block run
        // against the state it writes.
        let (result, _) = execute_with_citrea_handler(
            EvmDb::new(db.evm, db.working_set, db.citrea_spec),
            config_env,
            block_env,
            tx_env,
            l1_fee_rate,
        )
        .map_err(to_eth_api_error)?;
        return Ok((NoopFrame::default().into(), result.state));
    };
    let context = TransactionContext {
        block_hash: None,
        tx_hash: Some(*tx_hash),
        tx_index: None,
    };
    trace(
        plan,
        config_env,
        block_env,
        tx_env,
        Some(context),
        db,
        l1_fee_rate,
        usage,
    )
}

#[allow(clippy::too_many_arguments)]
fn trace<C: sov_modules_api::Context>(
    plan: TracePlan<'_>,
    config_env: CfgEnv,
    block_env: BlockEnv,
    tx_env: TxEnv,
    tx_context: Option<TransactionContext>,
    db: &mut EvmDb<'_, C>,
    l1_fee_rate: u128,
    usage: &TraceMemoryUsage,
) -> EthResult<(GethTrace, StateWrites)> {
    let TracePlan {
        opts,
        budget,
        prestate,
        in_mux,
    } = plan;
    let is_call_tracer = matches!(
        opts.tracer,
        Some(GethDebugTracerType::BuiltInTracer(
            GethDebugBuiltInTracerType::CallTracer
        ))
    );
    let mut inspector = DebugInspector::new(opts).map_err(EthApiError::from)?;

    let tx = tx_env.to_evm_tx().map_err(to_eth_api_error)?;
    let citrea_spec = db.citrea_spec;
    let mut evm = build_evm(
        Db::new(&mut *db),
        &block_env,
        &config_env,
        l1_fee_rate,
        citrea_spec,
    );

    let executed = {
        let mut limiter = TraceMemoryLimiter::new(&mut inspector, budget);
        // The L1 fee tracker must observe every execution; the tracer runs after it.
        let mut inspectors = (L1FeeTracker, &mut limiter);
        evm.transact_with_inspector(&tx, &mut inspectors)
            .map(evm2::evm::ExecutedTx::detach)
    };
    // The limiter aborts execution once the budget is exhausted. A charge recorded after the
    // last step - the root frame's retained output - cannot abort, so check again here, before
    // the trace is built and retained.
    if let Some(limit) = budget.exceeded() {
        return Err(EthApiError::EvmCustom(trace_memory_limit_exceeded(limit)));
    }
    let res = executed.map_err(to_eth_api_error)?;
    let writes = res.result.ext.writes.clone();

    let evm_block_env = *evm.block();
    let db: &mut dyn evm2::evm::DynDatabase = evm.overlay_db_mut();

    if let (Some(config), false) = (&prestate, in_mux) {
        let frame = default_prestate(&res.pending_state, config, db, usage)?;
        return Ok((frame.into(), writes));
    }

    if let DebugInspector::FlatCallTracer(flat, _) = &inspector {
        // Reject an oversized `traceAddress` payload before building it.
        charge_response(flat_call_retained_bytes(flat.traces().nodes()), usage)?;
    }

    let mut trace = inspector
        .get_result(tx_context, &tx, &evm_block_env, &res, db)
        .map_err(EthApiError::from)?;

    match &mut trace {
        GethTrace::CallTracer(frame) if is_call_tracer => remove_call_log_indexes(frame),
        GethTrace::PreStateTracer(frame) => charge_response(prestate_frame_size(frame), usage)?,
        GethTrace::MuxTracer(mux) => {
            for trace in mux.0.values_mut() {
                if let GethTrace::CallTracer(call) = trace {
                    remove_call_log_indexes(call);
                }
            }
            if let Some(GethTrace::PreStateTracer(diff)) = mux.0.get(&PRESTATE_TRACER) {
                charge_response(prestate_frame_size(diff), usage)?;
            }
            if let Some(config) = &prestate {
                let frame = default_prestate(&res.pending_state, config, db, usage)?;
                mux.0.insert(PRESTATE_TRACER, frame.into());
            }
        }
        _ => {}
    }
    Ok((trace, writes))
}

/// https://github.com/paradigmxyz/reth/blob/332e412a0f8d34ff2bbb7e07921f8cacdcf69d64/crates/rpc/rpc/src/eth/revm_utils.rs#L403
/// Calculates the caller gas allowance.
///
/// `allowance = (account.balance - tx.value) / tx.gas_price`
///
/// Returns an error if the caller has insufficient funds.
/// Caution: This assumes non-zero `env.gas_price`. Otherwise, zero allowance will be returned.
pub(crate) fn caller_gas_allowance(balance: U256, value: U256, gas_price: U256) -> EthResult<U256> {
    Ok(balance
        // Subtract transferred value from the caller balance.
        .checked_sub(value)
        // Return error if the caller has insufficient funds.
        .ok_or_else(|| RpcInvalidTransactionError::InsufficientFunds {
            cost: value,
            balance,
        })?
        // Calculate the amount of gas the caller can afford with the specified gas price.
        .checked_div(gas_price)
        // This will be 0 if gas price is 0. It is fine, because we check it before.
        .unwrap_or_default())
}
