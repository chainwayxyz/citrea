use alloy_primitives::{TxHash, U256};
use alloy_rpc_types::TransactionInfo;
use alloy_rpc_types_trace::geth::call::FlatCallFrame;
use alloy_rpc_types_trace::geth::mux::MuxConfig;
use alloy_rpc_types_trace::geth::{
    CallFrame, FourByteFrame, GethDebugBuiltInTracerType, GethDebugTracerType,
    GethDebugTracingOptions, GethTrace, NoopFrame, PreStateConfig, PreStateFrame,
};
use reth_rpc_eth_api::FromEthApiError;
use reth_rpc_eth_types::error::{EthApiError, EthResult, RpcInvalidTransactionError};
use revm::context::result::{EVMError, ResultAndState};
use revm::context::{CfgEnv, JournalTr, Transaction, TxEnv};
use revm::{Context, DatabaseRef, ExecuteEvm, Inspector, Journal};
use revm_inspectors::tracing::js::JsInspector;
use revm_inspectors::tracing::{
    FourByteInspector, MuxInspector, TracingInspector, TracingInspectorConfig, TransactionContext,
};

use crate::db::{AccountExistsProvider, DBError};
use crate::evm::db::immutable::EvmDbRef;
use crate::evm::db::EvmDb;
use crate::handler::{CitreaBuilder, CitreaChain, CitreaChainExt, CitreaContext, TxInfo};
use crate::rpc_helpers::trace_limit::{
    trace_memory_limit_exceeded, TraceMemoryBudget, TraceMemoryLimiter, TraceMemoryUsage,
};
use crate::rpc_helpers::trace_response_size::{
    charge_response, default_prestate, flat_call_retained_bytes, mux_tracing_config,
    prestate_frame_size,
};
use crate::rpc_helpers::*;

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

fn build_prestate(
    inspector: TracingInspector,
    result: &ResultAndState,
    config: &PreStateConfig,
    db: &impl DatabaseRef<Error = DBError>,
    usage: &TraceMemoryUsage,
) -> EthResult<PreStateFrame> {
    if !config.is_diff_mode() {
        return default_prestate(&result.state, config, db, usage);
    }

    let frame = inspector
        .into_geth_builder()
        .geth_prestate_traces(result, config, db)
        .map_err(EthApiError::from_eth_err)?;
    charge_response(prestate_frame_size(&frame), usage)?;
    Ok(frame)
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

fn build_mux_frame(
    inspector: MuxInspector,
    result: &ResultAndState,
    db: &impl DatabaseRef<Error = DBError>,
    tx_info: TransactionInfo,
    prestate: Option<PreStateConfig>,
    usage: &TraceMemoryUsage,
) -> EthResult<GethTrace> {
    let prestate = prestate
        .map(|config| default_prestate(&result.state, &config, db, usage))
        .transpose()?;
    let mut frame = inspector
        .try_into_mux_frame(result, db, tx_info)
        .map_err(EthApiError::from_eth_err)?;
    for trace in frame.0.values_mut() {
        if let GethTrace::CallTracer(call) = trace {
            remove_call_log_indexes(call);
        }
    }
    if let Some(GethTrace::PreStateTracer(diff)) = frame.0.get(&PRESTATE_TRACER) {
        charge_response(prestate_frame_size(diff), usage)?;
    }
    if let Some(prestate) = prestate {
        frame.0.insert(PRESTATE_TRACER, prestate.into());
    }
    Ok(frame.into())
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
    let GethDebugTracingOptions {
        config,
        tracer,
        tracer_config,
        ..
    } = tracing_options;

    if let Some(tracer) = tracer {
        return match tracer {
            GethDebugTracerType::BuiltInTracer(tracer) => match tracer {
                GethDebugBuiltInTracerType::FourByteTracer => {
                    let mut inspector = FourByteInspector::default();
                    let _ = trace_citrea(
                        db,
                        config_env,
                        block_env,
                        tx_env,
                        None,
                        l1_fee_rate,
                        &mut inspector,
                        TraceMemoryBudget::opaque(usage),
                    )?;
                    return Ok(FourByteFrame::from(inspector).into());
                }
                GethDebugBuiltInTracerType::CallTracer => {
                    let call_config = tracer_config
                        .into_call_config()
                        .map_err(|_| EthApiError::InvalidTracerConfig)?;

                    let inspector_config =
                        TracingInspectorConfig::from_geth_call_config(&call_config);
                    let mut inspector = TracingInspector::new(inspector_config);

                    let mut db_ref = EvmDbRef::new(db);
                    let res = trace_citrea(
                        &mut db_ref,
                        config_env.clone(),
                        block_env.clone(),
                        tx_env.clone(),
                        None,
                        l1_fee_rate,
                        &mut inspector,
                        TraceMemoryBudget::steps(usage, &inspector_config),
                    )?;
                    let mut frame = inspector
                        .into_geth_builder()
                        .geth_call_traces(call_config, res.result.tx_gas_used());
                    remove_call_log_indexes(&mut frame);
                    Ok(frame.into())
                }
                GethDebugBuiltInTracerType::PreStateTracer => {
                    let prestate_config = tracer_config
                        .into_pre_state_config()
                        .map_err(|_| EthApiError::InvalidTracerConfig)?;
                    let inspector_config =
                        TracingInspectorConfig::from_geth_prestate_config(&prestate_config);
                    let mut inspector = TracingInspector::new(inspector_config);

                    let mut db_ref = EvmDbRef::new(db);
                    let res = trace_citrea(
                        &mut db_ref,
                        config_env,
                        block_env,
                        tx_env.clone(),
                        None,
                        l1_fee_rate,
                        &mut inspector,
                        TraceMemoryBudget::steps(usage, &inspector_config),
                    )?;
                    let frame = build_prestate(inspector, &res, &prestate_config, &db_ref, usage)?;

                    Ok(frame.into())
                }
                GethDebugBuiltInTracerType::FlatCallTracer => {
                    let flat_call_config = tracer_config
                        .into_flat_call_config()
                        .map_err(|_| EthApiError::InvalidTracerConfig)?;

                    let inspector_config =
                        TracingInspectorConfig::from_flat_call_config(&flat_call_config);
                    let mut inspector = TracingInspector::new(inspector_config);

                    let mut db_ref = EvmDbRef::new(db);
                    let _res = trace_citrea(
                        &mut db_ref,
                        config_env,
                        block_env,
                        tx_env.clone(),
                        None,
                        l1_fee_rate,
                        &mut inspector,
                        TraceMemoryBudget::steps(usage, &inspector_config),
                    )?;
                    let tx_info = TransactionInfo::default();
                    let inspector = inspector.with_transaction_gas_limit(tx_env.gas_limit());
                    // Reject an oversized `traceAddress` payload before building it.
                    charge_response(flat_call_retained_bytes(inspector.traces().nodes()), usage)?;
                    let frame: FlatCallFrame = inspector
                        .into_parity_builder()
                        .into_localized_transaction_traces(tx_info);
                    Ok(frame.into())
                }
                GethDebugBuiltInTracerType::MuxTracer => {
                    let mut mux_config = tracer_config
                        .into_mux_config()
                        .map_err(|_| EthApiError::InvalidTracerConfig)?;

                    reject_state_gas_tracer(&mux_config)?;
                    let prestate = take_default_prestate(&mut mux_config);
                    let budget = mux_memory_budget(&mux_config, usage);
                    let mut inspector = MuxInspector::try_from_config(mux_config)
                        .map_err(EthApiError::from_eth_err)?;

                    let mut db_ref = EvmDbRef::new(db);
                    let res = trace_citrea(
                        &mut db_ref,
                        config_env,
                        block_env.clone(),
                        tx_env.clone(),
                        None,
                        l1_fee_rate,
                        &mut inspector,
                        budget,
                    )?;
                    let tx_info = TransactionInfo {
                        block_number: Some(block_number_to_u64(block_env.number)?),
                        block_timestamp: Some(block_env.timestamp.to::<u64>()),
                        base_fee: Some(block_env.basefee),
                        hash: None,
                        block_hash: None,
                        index: None,
                    };

                    let frame =
                        build_mux_frame(inspector, &res, &db_ref, tx_info, prestate, usage)?;
                    Ok(frame)
                }
                GethDebugBuiltInTracerType::Erc7562Tracer => {
                    Err(EthApiError::Unsupported("ERC-7562 tracer is not supported"))
                }
                GethDebugBuiltInTracerType::StateGasTracer => Err(state_gas_tracer_unsupported()),
                GethDebugBuiltInTracerType::NoopTracer => Ok(NoopFrame::default().into()),
            },
            GethDebugTracerType::JsTracer(code) => {
                let config = tracer_config.into_json();
                let mut inspector = JsInspector::new(code, config)
                    .map_err(|e| EthApiError::InternalJsTracerError(e.to_string()))?;

                let mut db_ref = EvmDbRef::new(db);
                let result_and_state = trace_citrea(
                    &mut db_ref,
                    config_env,
                    block_env.clone(),
                    tx_env.clone(),
                    None,
                    l1_fee_rate,
                    &mut inspector,
                    TraceMemoryBudget::opaque(usage),
                )?;

                let json_value = inspector
                    .json_result(result_and_state, &tx_env, &block_env, &db_ref)
                    .map_err(|e| EthApiError::InternalJsTracerError(e.to_string()))?;
                Ok(GethTrace::JS(json_value))
            }
        };
    }

    // default structlog tracer
    let inspector_config = TracingInspectorConfig::from_geth_config(&config);
    let mut inspector = TracingInspector::new(inspector_config);

    let res = trace_citrea(
        db,
        config_env,
        block_env,
        tx_env,
        None,
        l1_fee_rate,
        &mut inspector,
        TraceMemoryBudget::steps(usage, &inspector_config),
    )?;
    let gas_used = res.result.tx_gas_used();
    let return_value = res.result.into_output().unwrap_or_default();
    let frame = inspector
        .into_geth_builder()
        .geth_traces(gas_used, return_value, config);

    Ok(frame.into())
}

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
) -> EthResult<(GethTrace, revm::state::EvmState)> {
    let GethDebugTracingOptions {
        config,
        tracer,
        tracer_config,
        ..
    } = opts;

    if let Some(tracer) = tracer {
        return match tracer {
            GethDebugTracerType::BuiltInTracer(tracer) => match tracer {
                GethDebugBuiltInTracerType::FourByteTracer => {
                    let mut inspector = FourByteInspector::default();
                    let res = trace_citrea(
                        db,
                        config_env,
                        block_env,
                        tx_env,
                        Some(tx_hash),
                        l1_fee_rate,
                        &mut inspector,
                        TraceMemoryBudget::opaque(usage),
                    )?;
                    return Ok((FourByteFrame::from(inspector).into(), res.state));
                }
                GethDebugBuiltInTracerType::CallTracer => {
                    let call_config = tracer_config
                        .into_call_config()
                        .map_err(|_| EthApiError::InvalidTracerConfig)?;
                    // the call tracer only reads call frames, recording opcode level steps here
                    // would retain one `CallTraceStep` per executed opcode for nothing
                    let inspector_config =
                        TracingInspectorConfig::from_geth_call_config(&call_config);
                    let mut inspector = TracingInspector::new(inspector_config);
                    let res = trace_citrea(
                        db,
                        config_env,
                        block_env,
                        tx_env,
                        Some(tx_hash),
                        l1_fee_rate,
                        &mut inspector,
                        TraceMemoryBudget::steps(usage, &inspector_config),
                    )?;
                    let mut frame = inspector
                        .into_geth_builder()
                        .geth_call_traces(call_config, res.result.tx_gas_used());
                    remove_call_log_indexes(&mut frame);
                    Ok((frame.into(), res.state))
                }
                GethDebugBuiltInTracerType::PreStateTracer => {
                    let prestate_config = tracer_config
                        .into_pre_state_config()
                        .map_err(|_| EthApiError::InvalidTracerConfig)?;
                    let inspector_config =
                        TracingInspectorConfig::from_geth_prestate_config(&prestate_config);
                    let mut inspector = TracingInspector::new(inspector_config);
                    let mut db_ref = EvmDbRef::new(db);
                    let res = trace_citrea(
                        &mut db_ref,
                        config_env,
                        block_env,
                        tx_env.clone(),
                        Some(tx_hash),
                        l1_fee_rate,
                        &mut inspector,
                        TraceMemoryBudget::steps(usage, &inspector_config),
                    )?;
                    let frame = build_prestate(inspector, &res, &prestate_config, &db_ref, usage)?;

                    Ok((frame.into(), res.state))
                }
                GethDebugBuiltInTracerType::FlatCallTracer => {
                    let flat_call_config = tracer_config
                        .into_flat_call_config()
                        .map_err(|_| EthApiError::InvalidTracerConfig)?;

                    let inspector_config =
                        TracingInspectorConfig::from_flat_call_config(&flat_call_config);
                    let mut inspector = TracingInspector::new(inspector_config);
                    let mut db_ref = EvmDbRef::new(db);
                    let res = trace_citrea(
                        &mut db_ref,
                        config_env,
                        block_env,
                        tx_env.clone(),
                        Some(tx_hash),
                        l1_fee_rate,
                        &mut inspector,
                        TraceMemoryBudget::steps(usage, &inspector_config),
                    )?;

                    let tx_info = TransactionInfo::default();
                    let inspector = inspector.with_transaction_gas_limit(tx_env.gas_limit());
                    // Reject an oversized `traceAddress` payload before building it.
                    charge_response(flat_call_retained_bytes(inspector.traces().nodes()), usage)?;
                    let frame: FlatCallFrame = inspector
                        .into_parity_builder()
                        .into_localized_transaction_traces(tx_info);
                    Ok((frame.into(), res.state))
                }
                GethDebugBuiltInTracerType::MuxTracer => {
                    let mut mux_config = tracer_config
                        .clone()
                        .into_mux_config()
                        .map_err(|_| EthApiError::InvalidTracerConfig)?;

                    reject_state_gas_tracer(&mux_config)?;
                    let prestate = take_default_prestate(&mut mux_config);
                    let budget = mux_memory_budget(&mux_config, usage);
                    let mut inspector = MuxInspector::try_from_config(mux_config)
                        .map_err(EthApiError::from_eth_err)?;

                    let mut db_ref = EvmDbRef::new(db);
                    let res = trace_citrea(
                        &mut db_ref,
                        config_env,
                        block_env.clone(),
                        tx_env.clone(),
                        Some(tx_hash),
                        l1_fee_rate,
                        &mut inspector,
                        budget,
                    )?;
                    let tx_info = TransactionInfo {
                        block_number: Some(block_number_to_u64(block_env.number)?),
                        block_timestamp: Some(block_env.timestamp.to::<u64>()),
                        base_fee: Some(block_env.basefee),
                        hash: None,
                        block_hash: None,
                        index: None,
                    };
                    let frame =
                        build_mux_frame(inspector, &res, &db_ref, tx_info, prestate, usage)?;
                    return Ok((frame, res.state));
                }
                GethDebugBuiltInTracerType::Erc7562Tracer => {
                    Err(EthApiError::Unsupported("ERC-7562 tracer is not supported"))
                }
                GethDebugBuiltInTracerType::StateGasTracer => Err(state_gas_tracer_unsupported()),
                GethDebugBuiltInTracerType::NoopTracer => {
                    Ok((NoopFrame::default().into(), Default::default()))
                }
            },
            GethDebugTracerType::JsTracer(code) => {
                let config = tracer_config.into_json();
                let transaction_context = TransactionContext {
                    block_hash: None,
                    tx_hash: Some(*tx_hash),
                    tx_index: None,
                };
                let mut inspector =
                    JsInspector::with_transaction_context(code, config, transaction_context)
                        .map_err(|e| EthApiError::InternalJsTracerError(e.to_string()))?;

                let mut db_ref = EvmDbRef::new(db);
                let result_and_state = trace_citrea(
                    &mut db_ref,
                    config_env.clone(),
                    block_env.clone(),
                    tx_env.clone(),
                    Some(tx_hash),
                    l1_fee_rate,
                    &mut inspector,
                    TraceMemoryBudget::opaque(usage),
                )?;
                let state = result_and_state.state.clone();

                let json_value = inspector
                    .json_result(result_and_state, &tx_env, &block_env, &db_ref)
                    .map_err(|e| EthApiError::InternalJsTracerError(e.to_string()))?;
                Ok((GethTrace::JS(json_value), state))
            }
        };
    }

    // default structlog tracer
    let inspector_config = TracingInspectorConfig::from_geth_config(&config);
    let mut inspector = TracingInspector::new(inspector_config);

    let res = trace_citrea(
        db,
        config_env,
        block_env,
        tx_env,
        Some(tx_hash),
        l1_fee_rate,
        &mut inspector,
        TraceMemoryBudget::steps(usage, &inspector_config),
    )?;
    let gas_used = res.result.tx_gas_used();
    let return_value = res.result.into_output().unwrap_or_default();
    let frame = inspector
        .into_geth_builder()
        .geth_traces(gas_used, return_value, config);

    Ok((frame.into(), res.state))
}

fn block_number_to_u64(block_number: U256) -> EthResult<u64> {
    if block_number > U256::from(u64::MAX) {
        return Err(EthApiError::InvalidParams(
            "block number exceeds u64::MAX".to_string(),
        ));
    }
    Ok(block_number.to::<u64>())
}

/// Executes the [Env] against the given [Database] without committing state changes.
///
/// The trace is aborted with [`EVMError::Custom`] if the inspector retains more than `budget`
/// allows, see [`TraceMemoryLimiter`].
#[allow(clippy::too_many_arguments)]
fn trace_citrea<DB, I>(
    db: DB,
    config_env: CfgEnv,
    block_env: BlockEnv,
    tx_env: TxEnv,
    tx_hash: Option<&TxHash>,
    l1_fee_rate: u128,
    inspector: I,
    budget: TraceMemoryBudget<'_>,
) -> Result<ResultAndState, EVMError<<DB as revm::Database>::Error>>
where
    DB: Database + AccountExistsProvider,
    I: for<'c> Inspector<CitreaContext<'c, DB>>,
{
    let inspector = TraceMemoryLimiter::new(inspector, budget);
    let mut ext = CitreaChain::new(l1_fee_rate);

    let tx_hash = tx_hash.unwrap_or_else(|| b"hash_of_an_ephemeral_transaction".into());

    ext.set_current_tx_hash(tx_hash);

    let mut journal = Journal::new(db);
    journal.set_spec_id(*config_env.spec());
    let mut evm = Context {
        block: block_env,
        cfg: config_env,
        chain: &mut ext,
        local: Default::default(),
        tx: tx_env,
        error: Ok(()),
        journaled_state: journal,
    }
    .build_citrea_with_inspector(inspector);

    let result = evm.inspect_replay()?;
    // `step` is the only hook that can abort, so a charge recorded after the last step - the root
    // frame's retained output, charged in `call_end` with no parent step to follow it - escapes the
    // in-flight check. Re-check the budget here, before the trace is handed back and retained.
    if let Some(limit) = budget.exceeded() {
        return Err(EVMError::Custom(trace_memory_limit_exceeded(limit)));
    }
    Ok(result)
}

pub(crate) fn inspect_with_citrea_handler<'a, C, I>(
    db: EvmDb<'a, C>,
    config_env: CfgEnv,
    block_env: BlockEnv,
    tx_env: TxEnv,
    l1_fee_rate: u128,
    inspector: I,
) -> Result<(ResultAndState, TxInfo), EVMError<DBError>>
where
    C: sov_modules_api::Context,
    I: for<'c> Inspector<CitreaContext<'c, EvmDb<'a, C>>>,
{
    let mut ext = CitreaChain::new(l1_fee_rate);
    let tmp_hash: TxHash = b"hash_of_an_ephemeral_transaction".into();

    ext.set_current_tx_hash(&tmp_hash);

    let mut journal = Journal::new(db);
    journal.set_spec_id(*config_env.spec());
    let mut evm = Context {
        block: block_env,
        cfg: config_env,
        chain: &mut ext,
        local: Default::default(),
        tx: tx_env,
        error: Ok(()),
        journaled_state: journal,
    }
    .build_citrea_with_inspector(inspector);

    let result_and_state = evm.inspect_replay()?;
    let tx_info = ext.get_tx_info(&tmp_hash).unwrap_or_default(); // default 0 in case tx was unsuccessful;

    Ok((result_and_state, tx_info))
}

/// Like [`inspect_with_citrea_handler`], but uses the non-inspecting [`ExecuteEvm::replay`] path.
pub(crate) fn execute_with_citrea_handler<'a, C>(
    db: EvmDb<'a, C>,
    config_env: CfgEnv,
    block_env: BlockEnv,
    tx_env: TxEnv,
    l1_fee_rate: u128,
) -> Result<(ResultAndState, TxInfo), EVMError<DBError>>
where
    C: sov_modules_api::Context,
{
    let mut ext = CitreaChain::new(l1_fee_rate);
    let tmp_hash: TxHash = b"hash_of_an_ephemeral_transaction".into();

    ext.set_current_tx_hash(&tmp_hash);

    let mut journal = Journal::new(db);
    journal.set_spec_id(*config_env.spec());
    let mut evm = Context {
        block: block_env,
        cfg: config_env,
        chain: &mut ext,
        local: Default::default(),
        tx: tx_env,
        error: Ok(()),
        journaled_state: journal,
    }
    .build_citrea();

    let result_and_state = evm.replay()?;
    let tx_info = ext.get_tx_info(&tmp_hash).unwrap_or_default(); // default 0 in case tx was unsuccessful;

    Ok((result_and_state, tx_info))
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

#[cfg(test)]
mod tests {
    use alloy_primitives::map::AddressMap;
    use alloy_primitives::TxKind;
    use revm::bytecode::opcode::{CALL, GAS, POP, PUSH0, PUSH20, SELFDESTRUCT};
    use revm::primitives::hardfork::SpecId;
    use revm_inspectors::tracing::types::CallTraceNode;
    use sov_modules_api::default_context::DefaultContext;
    use sov_modules_api::SpecId as CitreaSpecId;
    use sov_prover_storage_manager::new_orphan_storage;

    use super::*;
    use crate::call::get_cfg_env;

    #[test]
    fn mux_reserves_flat_call_addresses_before_formatting() {
        let tmpdir = tempfile::tempdir().unwrap();
        let mut working_set = WorkingSet::new(new_orphan_storage(tmpdir.path()).unwrap());
        let evm = Evm::<DefaultContext>::default();
        let mut db = evm.get_db(&mut working_set, CitreaSpecId::Pomelo);
        let caller = Address::repeat_byte(0x99);
        let contract = Address::repeat_byte(0xaa);
        let callee = Address::repeat_byte(0xbb);
        let beneficiary = Address::repeat_byte(0xcc);

        let mut code = vec![PUSH0, PUSH0, PUSH0, PUSH0, PUSH0, PUSH20];
        code.extend_from_slice(callee.as_slice());
        code.extend_from_slice(&[GAS, CALL, POP, PUSH20]);
        code.extend_from_slice(beneficiary.as_slice());
        code.push(SELFDESTRUCT);
        let overrides = AddressMap::from_iter([
            (
                caller,
                AccountOverride {
                    balance: Some(U256::from(10u128.pow(20))),
                    ..Default::default()
                },
            ),
            (
                contract,
                AccountOverride {
                    code: Some(code.into()),
                    balance: Some(U256::from(1)),
                    ..Default::default()
                },
            ),
        ]);
        apply_state_overrides(overrides, &mut db).unwrap();
        let tx = TxEnv {
            caller,
            kind: TxKind::Call(contract),
            gas_limit: 100_000,
            ..Default::default()
        };
        let config: MuxConfig =
            serde_json::from_value(serde_json::json!({"flatCallTracer": {}})).unwrap();
        let trace_bytes =
            2 * std::mem::size_of::<CallTraceNode>() + 2 * std::mem::size_of::<usize>();
        let limit = mb_to_bytes(1);

        for available in [trace_bytes, trace_bytes - 1] {
            let usage = TraceMemoryUsage::new(1);
            usage.charge(limit - available);
            let budget = mux_memory_budget(&config, &usage);
            let mut inspector = MuxInspector::try_from_config(config.clone()).unwrap();
            let mut db = EvmDbRef::new(&mut db);
            let result = trace_citrea(
                &mut db,
                get_cfg_env(Default::default(), SpecId::PRAGUE),
                BlockEnv::default(),
                tx.clone(),
                None,
                0,
                &mut inspector,
                budget,
            );
            if available < trace_bytes {
                assert!(matches!(result, Err(EVMError::Custom(message))
                    if message == trace_memory_limit_exceeded(limit)));
                continue;
            }

            let frame = build_mux_frame(
                inspector,
                &result.unwrap(),
                &db,
                TransactionInfo::default(),
                None,
                &usage,
            )
            .unwrap();
            assert_eq!(usage.remaining(), Some(0));
            let frame = serde_json::to_value(frame).unwrap();
            let addresses: Vec<_> = frame["flatCallTracer"]
                .as_array()
                .unwrap()
                .iter()
                .map(|trace| trace["traceAddress"].clone())
                .collect();
            assert_eq!(
                serde_json::json!(addresses),
                serde_json::json!([[], [0], [1]])
            );
        }
    }
}
