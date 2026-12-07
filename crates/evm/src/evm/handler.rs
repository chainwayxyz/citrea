//! Citrea's EVM on evm2: the type family, transaction handlers, fee settlement and precompiles.
//!
//! Citrea differs from Ethereum in four ways, all implemented here:
//!
//! - **System transactions.** Transactions signed by [`SYSTEM_SIGNER`] pay no fees and need no
//!   balance. Their nonce is checked and bumped like any sender's.
//! - **Base fee.** The base fee is not burned; it goes to [`BASE_FEE_VAULT`]. The priority fee
//!   goes to the block's beneficiary, as on Ethereum.
//! - **L1 data fee.** After execution, the sender pays for the state diff the transaction writes
//!   to the DA layer ([`super::l1_fee`]); the fee goes to [`L1_FEE_VAULT`]. A sender that cannot
//!   pay it makes the transaction, and the block, invalid.
//! - **Precompiles.** Berlin's set for every spec (no KZG, no BLS12-381), plus `P256VERIFY` and
//!   `SCHNORRVERIFY` from Prague.
//!
//! The state a transaction writes is captured at settlement, in the form Citrea commits it
//! ([`StateWrites`]), and evm2's own copy is discarded.

use std::sync::OnceLock;

use alloy_consensus::{Transaction, TxEip1559, TxEip2930, TxLegacy};
use alloy_primitives::{Address, U256};
use evm2::env::TxEnvExt;
use evm2::ethereum::{self, LazyTxEip7702, PreparedTx, TxEnvelope};
use evm2::handler::{GasSettlement, TxHandlerHooks};
use evm2::interpreter::GasTracker;
use evm2::precompiles::{PrecompileHalt, PrecompileMap, Precompiles, P256VERIFY};
use evm2::registry::{handler, HandlerError, HandlerResult, TxRegistry, TxRequest};
use evm2::{BaseEvmConfigSelector, Evm, EvmTypesHost, SpecId, TxResult};
use sov_modules_api::SpecId as CitreaSpecId;

use super::l1_fee::{calc_diff_size, l1_diff_size, L1DiffEvents};
use super::state_writes::StateWrites;
use crate::precompiles::schnorr::SCHNORRVERIFY;
use crate::system_events::SYSTEM_SIGNER;
use crate::{BASE_FEE_VAULT, L1_FEE_VAULT};

/// Citrea's evm2 type family.
#[derive(Clone, Copy, Debug)]
pub struct CitreaTypes(());

impl EvmTypesHost for CitreaTypes {
    type ConfigSelector = BaseEvmConfigSelector;
    type SpecId = SpecId;
    type Tx = TxEnvelope;
    type EvmExt = CitreaEvmExt;
    type MessageExt = ();
    type MessageResultExt = ();
    type TxEnvExt = ();
    type TxResultExt = CitreaTxOutcome;
    type BlockEnvExt = ();
    type Host<'a> = Evm<'a, Self>;
}

/// Per-EVM state Citrea adds to evm2.
#[derive(Clone, Debug, Default)]
pub struct CitreaEvmExt {
    /// L1 fee per byte of state diff.
    pub(crate) l1_fee_rate: u128,
    /// Citrea spec of the L2 block.
    pub(crate) citrea_spec: CitreaSpecId,
    /// Events of the running transaction for the L1 data fee.
    pub(crate) l1_events: L1DiffEvents,
}

/// What Citrea adds to a transaction's result.
#[derive(Clone, Debug, Default)]
pub struct CitreaTxOutcome {
    /// Estimated compressed state diff size the L1 fee was computed from.
    pub l1_diff_size: u64,
    /// L1 data fee. Charged to the sender unless it is a system transaction.
    #[allow(unused)]
    pub l1_fee: U256,
    /// The state the transaction writes.
    pub writes: StateWrites,
}

/// Error for a sender that cannot pay the L1 data fee.
#[derive(Clone, Debug, thiserror::Error)]
#[error("Not enough funds for L1 fee: {0}")]
pub struct NotEnoughFundsForL1Fee(pub U256);

/// Error for a system transaction of a type Citrea never produces.
#[derive(Clone, Copy, Debug, thiserror::Error)]
#[error("system transaction of type 0x{0:02x} is not supported")]
pub struct UnsupportedSystemTx(pub u8);

/// Returns Citrea's transaction registry for `spec`.
pub(crate) fn citrea_tx_registry(spec: SpecId) -> TxRegistry<CitreaTypes, TxResult<CitreaTypes>> {
    let mut registry = TxRegistry::new()
        .with_handler(
            0,
            TxEnvelope::as_legacy,
            handler(prepare::<TxLegacy>, execute::<TxLegacy>),
        )
        .with_handler(
            1,
            TxEnvelope::as_eip2930,
            handler(prepare::<TxEip2930>, execute::<TxEip2930>),
        )
        .with_handler(
            2,
            TxEnvelope::as_eip1559,
            handler(prepare::<TxEip1559>, execute::<TxEip1559>),
        );
    // EIP-4844 transactions are rejected before execution.
    if spec.enables(SpecId::PRAGUE) {
        registry.register(
            4,
            TxEnvelope::as_eip7702,
            handler(prepare::<LazyTxEip7702>, execute::<LazyTxEip7702>),
        );
    }
    registry
}

/// A transaction type with evm2's standard Ethereum handler.
trait EthereumTx: Transaction + Sized + 'static {
    /// Type byte, for errors.
    const TYPE: u8;

    fn prepare_user(req: &mut TxRequest<'_, '_, CitreaTypes, Self>) -> HandlerResult<PreparedTx>;

    fn execute_user(
        req: TxRequest<'_, '_, CitreaTypes, Self>,
        prepared: PreparedTx,
    ) -> HandlerResult<TxResult<CitreaTypes>>;
}

macro_rules! ethereum_tx {
    ($tx:ty, $module:ident, $type:literal) => {
        impl EthereumTx for $tx {
            const TYPE: u8 = $type;

            fn prepare_user(
                req: &mut TxRequest<'_, '_, CitreaTypes, Self>,
            ) -> HandlerResult<PreparedTx> {
                ethereum::$module::prepare_with_hooks::<CitreaTypes, CitreaHooks>(req)
            }

            fn execute_user(
                req: TxRequest<'_, '_, CitreaTypes, Self>,
                prepared: PreparedTx,
            ) -> HandlerResult<TxResult<CitreaTypes>> {
                ethereum::$module::execute_prepared::<CitreaTypes, CitreaHooks>(req, prepared)
            }
        }
    };
}

ethereum_tx!(TxLegacy, legacy, 0);
ethereum_tx!(TxEip2930, eip2930, 1);
ethereum_tx!(TxEip1559, eip1559, 2);
ethereum_tx!(LazyTxEip7702, eip7702, 4);

/// The result of validating a transaction and applying its pre-execution changes.
enum CitreaPrepared {
    User(PreparedTx),
    System(SystemPrepared),
}

fn prepare<Tx: EthereumTx>(
    req: &mut TxRequest<'_, '_, CitreaTypes, Tx>,
) -> HandlerResult<CitreaPrepared> {
    req.host.ext_mut().l1_events.clear();
    if req.tx.signer() == SYSTEM_SIGNER {
        if Tx::TYPE == 4 {
            return Err(HandlerError::external(UnsupportedSystemTx(Tx::TYPE)));
        }
        return prepare_system(req).map(CitreaPrepared::System);
    }
    Tx::prepare_user(req).map(CitreaPrepared::User)
}

fn execute<Tx: EthereumTx>(
    req: TxRequest<'_, '_, CitreaTypes, Tx>,
    prepared: CitreaPrepared,
) -> HandlerResult<TxResult<CitreaTypes>> {
    match prepared {
        CitreaPrepared::User(prepared) => Tx::execute_user(req, prepared),
        CitreaPrepared::System(prepared) => execute_system(req, prepared),
    }
}

/// Fee and L1 data fee rules for user transactions.
struct CitreaHooks;

impl TxHandlerHooks<CitreaTypes> for CitreaHooks {
    fn before_execution(
        host: &mut Evm<'_, CitreaTypes>,
        envelope: &TxEnvelope,
        caller: Address,
        upfront_fee: U256,
    ) -> HandlerResult<()> {
        load_access_list_like_revm21(host, envelope)?;
        ethereum::charge_upfront(host, caller, upfront_fee)
    }

    fn settle_transaction(
        host: &mut Evm<'_, CitreaTypes>,
        envelope: &TxEnvelope,
        gas: GasSettlement<CitreaTypes>,
    ) -> HandlerResult<TxResult<CitreaTypes>> {
        let caller = gas.caller;
        // Refunds unused gas and pays the priority fee to the beneficiary.
        let mut result = ethereum::default_settle_gas(host, gas)?;
        // The base fee goes to the base fee vault instead of being burned.
        if host.spec_id().enables(SpecId::LONDON) {
            let base_fee = host.block().basefee * U256::from(result.tx_gas_used());
            host.state_mut()
                .account(&BASE_FEE_VAULT)?
                .add_balance(base_fee);
        }
        settle_l1_fee(host, envelope, caller, &mut result, false)?;
        Ok(result)
    }
}

/// Before Pomelo, Citrea committed every storage slot a transaction loaded. revm 21, which
/// executed those blocks, loaded the storage slots of a transaction's access list before
/// execution, so those slots were committed too. evm2 only marks them warm, so they are loaded
/// here.
fn load_access_list_like_revm21(
    host: &mut Evm<'_, CitreaTypes>,
    envelope: &TxEnvelope,
) -> HandlerResult<()> {
    if host.ext().citrea_spec >= CitreaSpecId::Pomelo {
        return Ok(());
    }
    let Some(access_list) = envelope.access_list() else {
        return Ok(());
    };
    for item in access_list.iter() {
        let state = host.state_mut();
        state.account(&item.address)?;
        for key in &item.storage_keys {
            state.storage_slot(&item.address, U256::from_be_bytes(key.0))?;
        }
    }
    Ok(())
}

/// Charges the L1 data fee and records the transaction's outcome.
fn settle_l1_fee(
    host: &mut Evm<'_, CitreaTypes>,
    envelope: &TxEnvelope,
    caller: Address,
    result: &mut TxResult<CitreaTypes>,
    is_system: bool,
) -> HandlerResult<()> {
    let authorizations: Vec<(Address, Address)> = match envelope {
        TxEnvelope::Eip7702(tx) => tx
            .authorizations()
            .filter_map(|auth| Some((auth.authority()?, *auth.address())))
            .collect(),
        _ => Vec::new(),
    };
    let uncompressed_size = calc_diff_size(host, caller, &authorizations)?;
    let diff_size = l1_diff_size(uncompressed_size);
    let l1_fee = U256::from(host.ext().l1_fee_rate) * U256::from(diff_size);

    // System transactions don't pay the L1 fee.
    if !is_system {
        {
            let mut account = host.state_mut().account(&caller)?;
            let balance = account.balance();
            let Some(balance) = balance.checked_sub(l1_fee) else {
                return Err(HandlerError::external(NotEnoughFundsForL1Fee(l1_fee)));
            };
            account.set_balance(balance);
        }
        host.state_mut().account(&L1_FEE_VAULT)?.add_balance(l1_fee);
    }

    result.ext = CitreaTxOutcome {
        l1_diff_size: diff_size,
        l1_fee,
        writes: StateWrites::collect(host.state_mut())?,
    };
    Ok(())
}

/// A validated system transaction.
struct SystemPrepared {
    gas_price: U256,
    intrinsic: u64,
    floor_gas: u64,
    sender_nonce: u64,
}

/// Validates a system transaction like a user transaction, except that the sender needs no
/// balance and pays nothing.
fn prepare_system<Tx: Transaction>(
    req: &mut TxRequest<'_, '_, CitreaTypes, Tx>,
) -> HandlerResult<SystemPrepared> {
    let caller = req.tx.signer();
    let tx: &Tx = req.tx.inner();
    let basefee = req.host.block().basefee;
    let version = req.host.version();

    let max_fee_per_gas = U256::from(tx.max_fee_per_gas());
    let gas_price = match tx.max_priority_fee_per_gas() {
        Some(max_priority_fee_per_gas) => {
            let max_priority_fee_per_gas = U256::from(max_priority_fee_per_gas);
            ethereum::validate_priority_fee(version, max_fee_per_gas, max_priority_fee_per_gas)?;
            ethereum::effective_gas_price(max_fee_per_gas, max_priority_fee_per_gas, basefee)
        }
        None => max_fee_per_gas,
    };
    ethereum::validate_gas_price(version, gas_price, basefee)?;
    ethereum::validate_chain_id(version, tx.chain_id(), tx.ty() == 0)?;
    ethereum::validate_tx_gas_limit_cap(version, tx.gas_limit())?;
    ethereum::validate_block_gas_limit(version, tx.gas_limit(), req.host.block().gas_limit)?;
    ethereum::validate_create_initcode(version, tx.kind(), tx.input())?;
    ethereum::validate_nonce_not_overflow(tx.nonce())?;
    let (access_list_accounts, access_list_storage_keys) = tx
        .access_list()
        .map_or((0, 0), ethereum::access_list_counts);
    let (intrinsic, floor_gas) = ethereum::intrinsic_and_floor_gas(
        version,
        caller,
        tx.kind(),
        tx.input(),
        access_list_accounts,
        access_list_storage_keys,
        tx.value(),
    );
    ethereum::validate_intrinsic_gas(tx.gas_limit(), intrinsic, 0)?;
    ethereum::validate_floor_gas(tx.gas_limit(), floor_gas)?;
    ethereum::validate_execution_gas_limit_cap(version, tx.gas_limit(), intrinsic, floor_gas)?;

    let sender_nonce = {
        let mut sender = req.host.state_mut().account(&caller)?;
        let nonce = sender.nonce();
        if tx.nonce() != nonce {
            return Err(HandlerError::InvalidNonce {
                expected: nonce,
                got: tx.nonce(),
            });
        }
        sender.warm();
        sender.bump_nonce();
        nonce
    };

    ethereum::warm_base_accounts(req.host, tx.kind());
    if let Some(access_list) = tx.access_list() {
        ethereum::warm_access_list(req.host, access_list);
    }
    load_access_list_like_revm21(req.host, req.envelope)?;

    Ok(SystemPrepared {
        gas_price,
        intrinsic,
        floor_gas,
        sender_nonce,
    })
}

/// Executes a system transaction. Like a user transaction, except that no gas is refunded or
/// paid to the vaults and no L1 fee is charged.
fn execute_system<Tx: Transaction>(
    req: TxRequest<'_, '_, CitreaTypes, Tx>,
    prepared: SystemPrepared,
) -> HandlerResult<TxResult<CitreaTypes>> {
    let SystemPrepared {
        gas_price,
        intrinsic,
        floor_gas,
        sender_nonce,
    } = prepared;
    let caller = req.tx.signer();
    let tx: &Tx = req.tx.inner();

    let (execution_gas_limit, reservoir) =
        ethereum::initial_gas_and_reservoir(req.host.version(), tx.gas_limit(), intrinsic, 0);
    *req.host.tx_env_mut() = TxEnvExt {
        origin: caller,
        gas_price,
        chain_id: U256::from(req.host.version().chain_id),
        ..TxEnvExt::default()
    };
    let mut tx_gas =
        GasTracker::new_with_execution_gas_and_reservoir(execution_gas_limit, reservoir);
    let frame = ethereum::prepare_initial_frame(
        req.host,
        caller,
        sender_nonce,
        tx.kind(),
        tx.input(),
        tx.value(),
        &mut tx_gas,
    )?;
    let result = ethereum::execute_initial_frame(
        req.host,
        frame,
        &mut tx_gas,
        execution_gas_limit,
        reservoir,
    )?;
    let mut result = ethereum::finalize_gas(
        req.host,
        GasSettlement {
            caller,
            gas_price,
            gas_limit: tx.gas_limit(),
            floor_gas,
            initial_state_gas: 0,
            state_refund: 0,
            result,
        },
    )?;
    settle_l1_fee(req.host, req.envelope, caller, &mut result, true)?;
    Ok(result)
}

/// Returns Citrea's precompiles for `spec`.
pub(crate) fn citrea_precompiles(spec: SpecId) -> Precompiles<CitreaTypes> {
    static CANCUN: OnceLock<PrecompileMap<CitreaTypes>> = OnceLock::new();
    static PRAGUE: OnceLock<PrecompileMap<CitreaTypes>> = OnceLock::new();

    let berlin = || {
        Precompiles::<CitreaTypes>::base(SpecId::BERLIN)
            .as_map()
            .clone()
    };
    let map = if spec.enables(SpecId::PRAGUE) {
        PRAGUE.get_or_init(|| {
            let mut map = berlin();
            // Citrea's own precompiles; KZG (Cancun) and BLS12-381 (EIP-2537) are not enabled.
            map.extend([P256VERIFY(), SCHNORRVERIFY()]);
            map
        })
    } else if spec.enables(SpecId::CANCUN) {
        // Berlin's set: the KZG point evaluation precompile (0x0A) is not enabled.
        CANCUN.get_or_init(berlin)
    } else {
        panic!("Citrea precompiles are not supported for this spec")
    };
    Precompiles::new(std::borrow::Cow::Borrowed(map))
}

/// Installs the crypto backend of evm2's `ECRECOVER` and `P256VERIFY`.
///
/// Both use the RustCrypto crates revm used, `k256` 0.13 and `p256` 0.13, natively and in the
/// circuit. The batch-proof guest patches those versions with SP1's accelerated curve
/// arithmetic; evm2's own `k256`/`p256` 0.14 have no SP1 patch and would cost over 20x the
/// cycles.
pub(crate) fn install_citrea_crypto() {
    // Fails only if a backend is already installed, which is then this one.
    let _ = evm2::install_crypto(CitreaCrypto);
}

#[derive(Debug)]
struct CitreaCrypto;

impl evm2::Crypto for CitreaCrypto {
    // Same as revm-precompile 43's k256 backend.
    fn secp256k1_ecrecover(
        &self,
        sig: &[u8; 64],
        mut recid: u8,
        msg: &[u8; 32],
    ) -> Result<[u8; 32], PrecompileHalt> {
        use k256::ecdsa::{RecoveryId, Signature, VerifyingKey};

        let failed = || PrecompileHalt::Secp256k1RecoverFailed;
        let mut sig = Signature::from_slice(sig).map_err(|_| failed())?;
        // Normalize the signature and flip the recovery id if needed.
        if let Some(sig_normalized) = sig.normalize_s() {
            sig = sig_normalized;
            recid ^= 1;
        }
        let recid = RecoveryId::from_byte(recid).ok_or_else(failed)?;
        let recovered_key =
            VerifyingKey::recover_from_prehash(msg, &sig, recid).map_err(|_| failed())?;
        let mut hash = alloy_primitives::keccak256(
            &recovered_key
                .to_encoded_point(/* compress = */ false)
                .as_bytes()[1..],
        );
        // Truncate to 20 bytes.
        hash[..12].fill(0);
        Ok(hash.0)
    }

    // Same as revm-precompile 43's p256 backend.
    fn secp256r1_verify_signature(&self, msg: &[u8; 32], sig: &[u8; 64], pk: &[u8; 64]) -> bool {
        use p256::ecdsa::signature::hazmat::PrehashVerifier;
        use p256::ecdsa::{Signature, VerifyingKey};
        use p256::EncodedPoint;

        let Ok(signature) = Signature::from_slice(sig) else {
            return false;
        };
        let encoded_point = EncodedPoint::from_untagged_bytes(&(*pk).into());
        let Ok(public_key) = VerifyingKey::from_encoded_point(&encoded_point) else {
            return false;
        };
        public_key.verify_prehash(msg, &signature).is_ok()
    }
}
