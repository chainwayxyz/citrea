//! Module storage definitions. Here is the high level dependency overview of the storage system:
//! - Highest level access to the storage is `WorkingSet`, which keeps track of `StateDelta`,
//!   `AccessoryDelta` and `OffchainDelta`.
//! - `WorkingSet` implements `StateReaderAndWriter` trait to delegate the calls to `StateDelta`,
//!   while `AccessoryWorkingSet` and `OffchainWorkingSet` delegate the calls to `AccessoryDelta`
//!   and `OffchainDelta` respectively.
//! - `XDelta` like types keeps track of the cache log, ordered reads, uncommitted writes and witness. Each write
//!   initially goes to the uncommitted writes, and on commit, it is moved to the cache log. Each read initially
//!   checks the uncommitted writes, cache log, and then the underlying storage. If storage is accessed,
//!   read is added to the ordered reads and cache log. Witness is updated on the underlying storage. Not all `Delta`
//!   types keeps tracks of these, but each subcomponent is handled in the same manner.
//! - After the operations are done, `Delta` types are first committed, and then frozen, returning back the
//!   `ReadWriteLog` and `Witness` to be submitted to the underlying `Storage::compute_state_update` method.
//!   So the in-memory changes in `Delta`s are first taken to the `Storage`, and by freezing the `Storage`,
//!   the changes are committed to the underlying database. In case of ZK, committing to underlying database
//!   is the verification of the witnesses generated when accessing the storage.

use alloc::vec::Vec;
use core::fmt;

#[cfg(feature = "sync")]
use borsh::{BorshDeserialize, BorshSerialize};
#[cfg(feature = "sync")]
use serde::Serialize;
use sov_rollup_interface::stf::{StateDiff, StateRootTransition};
use sov_rollup_interface::witness::Witness;
use sov_rollup_interface::zk::{SparseMerkleProofSha2, StorageRootHash};
use sov_rollup_interface::RefCount;

use crate::common::{Prefix, Version};
use crate::SmallData;

mod cache;
mod codec;
mod scratchpad;

pub use cache::*;
pub use codec::*;
pub use scratchpad::*;

/// The key type suitable for use in [`Storage::get`] and other getter methods of
/// [`Storage`]. Cheaply-cloneable.
#[derive(Clone, PartialEq, Eq, Debug)]
#[cfg_attr(feature = "sync", derive(Serialize, serde::Deserialize))]
pub struct StorageKey {
    key: SmallData,
}

#[cfg(feature = "sync")]
impl BorshSerialize for StorageKey {
    fn serialize<W: borsh::io::Write>(&self, writer: &mut W) -> borsh::io::Result<()> {
        BorshSerialize::serialize(self.key.as_slice(), writer)
    }
}

#[cfg(feature = "sync")]
impl BorshDeserialize for StorageKey {
    fn deserialize_reader<R: borsh::io::Read>(reader: &mut R) -> borsh::io::Result<Self> {
        let buf: Vec<u8> = BorshDeserialize::deserialize_reader(reader)?;
        let mut data = SmallData::default();
        data.extend_from_slice(&buf);
        Ok(Self { key: data })
    }
}

impl StorageKey {
    /// Converts this key into a [`CacheKey`] via cloning.
    pub fn to_cache_key_version(&self, version: Option<u64>) -> CacheKey {
        match version {
            None => CacheKey {
                key: RefCount::from(self.key.as_slice()),
            },
            Some(v) => {
                let mut bytes = v.to_be_bytes().to_vec();
                bytes.extend_from_slice(&self.key);
                CacheKey {
                    key: RefCount::from(bytes),
                }
            }
        }
    }
}

impl AsRef<[u8]> for StorageKey {
    fn as_ref(&self) -> &[u8] {
        &self.key
    }
}

impl fmt::Display for StorageKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:x?}", hex::encode(self.key.as_ref()))
    }
}

impl StorageKey {
    /// Creates a new [`StorageKey`] that combines a prefix and a key.
    pub fn new<K, Q, KC>(prefix: &Prefix, key: &Q, codec: &KC) -> Self
    where
        KC: EncodeKeyLike<Q, K>,
        Q: ?Sized,
    {
        let full_key = prefix.extended(&codec.encode_key_like(key));

        Self { key: full_key.data }
    }

    /// Treats a prefix as the key itself.
    pub fn singleton(prefix: &Prefix) -> Self {
        Self {
            key: prefix.data.clone(),
        }
    }

    /// Treats a prefix as the key itself.
    pub fn singleton_owned(prefix: Prefix) -> Self {
        Self { key: prefix.data }
    }
}

/// A serialized value suitable for storing. Internally uses an [`RefCount<Vec<u8>>`]
/// for cheap cloning.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
#[cfg_attr(
    feature = "sync",
    derive(Serialize, serde::Deserialize, BorshDeserialize, BorshSerialize)
)]
pub struct StorageValue {
    value: RefCount<[u8]>,
}

impl From<CacheValue> for StorageValue {
    fn from(cache_value: CacheValue) -> Self {
        Self {
            value: cache_value.value,
        }
    }
}

impl From<Vec<u8>> for StorageValue {
    fn from(value: Vec<u8>) -> Self {
        Self {
            value: RefCount::from(value),
        }
    }
}

impl From<StorageValue> for RefCount<[u8]> {
    fn from(value: StorageValue) -> Self {
        value.value
    }
}

impl StorageValue {
    /// Create a new storage value by serializing the input with the given codec.
    pub fn new<V, VC>(value: &V, codec: &VC) -> Self
    where
        VC: StateValueCodec<V>,
    {
        let encoded_value = codec.encode_value(value);
        Self {
            value: RefCount::from(encoded_value),
        }
    }

    /// Get the bytes of this value.
    pub fn value(&self) -> &[u8] {
        &self.value
    }

    /// Convert this value into a [`CacheValue`].
    pub fn into_cache_value(self) -> CacheValue {
        CacheValue { value: self.value }
    }
}

#[derive(Debug, Clone)]
#[cfg_attr(
    feature = "sync",
    derive(Serialize, serde::Deserialize, BorshDeserialize, BorshSerialize)
)]
/// A proof that a particular storage key has a particular value, or is absent.
pub struct StorageProof {
    /// The key which is proven
    pub key: StorageKey,
    /// The value, if any, which is proven
    pub value: Option<StorageValue>,
    /// The cryptographic proof
    pub proof: SparseMerkleProofSha2,
}

/// An interface for storing and retrieving values in the storage.
pub trait Storage: Clone {
    /// The runtime config for this storage instance.
    type RuntimeConfig;

    /// State update that will be committed to the database.
    type StateUpdate;

    /// Returns the value corresponding to the key or None if key is absent.
    fn get(&self, key: &StorageKey, witness: &mut Witness) -> Option<StorageValue>;

    /// Returns the value corresponding to the key or None if key is absent,
    /// proves the key existence in doing so.
    fn get_and_prove(
        &self,
        key: &StorageKey,
        witness: &mut Witness,
        state_root: StorageRootHash,
    ) -> Option<StorageValue>;

    /// Returns the value corresponding to the key or None if key is absent.
    ///
    /// # About accessory state
    /// This method is blanket-implemented to return [`None`]. **Only native
    /// execution environments** (i.e. outside of the zmVM) **SHOULD** override
    /// this method to return a value. This is because accessory state **MUST
    /// NOT** be readable from within the zmVM.
    fn get_accessory(&self, _key: &StorageKey) -> Option<StorageValue> {
        None
    }

    /// Returns the value corresponding to the key or None if key is absent.
    fn get_offchain(&self, _key: &StorageKey, _witness: &mut Witness) -> Option<StorageValue> {
        None
    }

    /// Calculates new state root but does not commit any changes to the database.
    #[allow(clippy::type_complexity)]
    fn compute_state_update(
        &self,
        state_log: &ReadWriteLog,
        witness: &mut Witness,
        accumulate_diff: bool,
    ) -> Result<
        (
            StateRootTransition,
            Self::StateUpdate,
            StateDiff, // computed in Zk mode
        ),
        anyhow::Error,
    >;

    /// Commits state changes to the underlying storage.
    fn commit(
        &self,
        node_batch: &Self::StateUpdate,
        accessory_writes: &OrderedWrites,
        offchain_log: &ReadWriteLog,
    );

    /// A version of [`Storage::validate_and_commit`] that allows for "accessory" non-JMT updates.
    fn validate_and_commit_with_accessory_update(
        &self,
        state_log: &ReadWriteLog,
        witness: &mut Witness,
        accessory_writes: &OrderedWrites,
        offchain_log: &ReadWriteLog,
    ) -> Result<StorageRootHash, anyhow::Error> {
        let (state_root_transition, node_batch, _) =
            self.compute_state_update(state_log, witness, true)?;
        self.commit(&node_batch, accessory_writes, offchain_log);

        Ok(state_root_transition.final_root)
    }

    /// Validate all of the storage accesses in a particular cache log,
    /// returning the new state root after applying all writes.
    /// This function is equivalent to calling:
    /// `self.compute_state_update & self.commit`
    fn validate_and_commit(
        &self,
        state_log: &ReadWriteLog,
        witness: &mut Witness,
    ) -> Result<StorageRootHash, anyhow::Error> {
        Self::validate_and_commit_with_accessory_update(
            self,
            state_log,
            witness,
            &Default::default(),
            &Default::default(),
        )
    }

    /// Indicates if storage is empty or not.
    /// Useful during initialization.
    fn is_empty(&self) -> bool;

    /// Clone self with the given version. This is useful to
    /// hard clone the storage to not overwrite the version of cloned
    /// storage.
    fn clone_with_version(&self, version: Version) -> Self;

    /// Get the last pruned l2 height. Blanket implemented to return [`Ok(None)`].
    fn get_last_pruned_l2_height(&self) -> Result<Option<u64>, anyhow::Error> {
        Ok(None)
    }
}

/// Used only in tests.
impl From<&str> for StorageKey {
    fn from(key: &str) -> Self {
        let mut data = SmallData::default();
        data.extend_from_slice(key.as_bytes());
        Self { key: data }
    }
}

/// Used only in tests.
impl From<&str> for StorageValue {
    fn from(value: &str) -> Self {
        Self {
            value: RefCount::from(value.as_bytes()),
        }
    }
}

/// A [`Storage`] that is suitable for use in native execution environments
/// (outside of the zkVM).
pub trait NativeStorage: Storage {
    /// Return current version (0 if empty).
    fn version(&self) -> u64;

    /// Return initialized version (0 if empty).
    fn init_version(&self) -> u64;

    /// Returns the value corresponding to the key or None if key is absent and a proof to
    /// get the value.
    fn get_with_proof(&self, key: StorageKey, version: Version) -> anyhow::Result<StorageProof>;

    /// Get the root hash of the tree at the requested version
    fn get_root_hash(&self, version: Version) -> Result<StorageRootHash, anyhow::Error>;
}
