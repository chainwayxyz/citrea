use std::collections::HashMap;
use std::sync::Arc;
use std::time::Instant;

use jmt::storage::{Nibble, NibblePath, Node, NodeKey, StaleNodeIndex};
use jmt::Version;
use reth_tasks::shutdown::GracefulShutdown;
use sov_db::schema::tables::{JmtNodes, JmtValues, StaleNodes};
use sov_schema_db::rocksdb::ReadOptions;
use sov_schema_db::SchemaIterator;
use tracing::{info, warn};

use super::{BoundedBatch, ShutdownCheck};

/// The JMT version of the genesis state. Its nodes and values are never pruned.
const GENESIS_VERSION: u64 = 1;

/// Prune state DB
pub(crate) fn prune_state_db(
    state_db: Arc<sov_schema_db::DB>,
    to_block: u64,
    shutdown_signal: Option<&GracefulShutdown>,
) -> anyhow::Result<()> {
    info!("Pruning state DB, up to L2 block {}", to_block);
    let start = Instant::now();

    let to_version = to_block + 1;

    let mut batch = BoundedBatch::new(&state_db);
    let nodes = prune_stale_nodes(&state_db, to_version, &mut batch, shutdown_signal)?;
    let values = prune_replaced_values(&state_db, to_version, &mut batch, shutdown_signal)?;
    batch
        .write()
        .map_err(|e| anyhow::anyhow!("Could not delete state data: {e:?}"))?;

    let duration = start.elapsed();
    info!(
        "State DB pruning completed, up_to_block={}, nodes={}, values={}, duration={}ms",
        to_block,
        nodes,
        values,
        duration.as_millis()
    );
    Ok(())
}

/// Deletes the nodes that went stale at or before `to_version`, and their indexes. Returns the
/// number of deleted nodes.
///
/// The trees at `to_version` and later do not use them. Each index is checked against the tree
/// at the version it names, see [`StaleVersionTree`], and a node that this tree still uses is
/// kept while its index goes.
fn prune_stale_nodes(
    state_db: &sov_schema_db::DB,
    to_version: u64,
    batch: &mut BoundedBatch<'_>,
    shutdown_signal: Option<&GracefulShutdown>,
) -> anyhow::Result<usize> {
    // Keys start with the big-endian stale-since version, so the bound keeps the scan to the
    // indexes stale at the cutoff. Releases before v2.2.0 stored stale indexes little-endian,
    // which orders them after every current key and does not decode. Without the bound, a scan
    // past every current index, such as right after an upgrade, would fail on them.
    let upper_bound = to_version.saturating_add(1).to_be_bytes();
    let mut opts = ReadOptions::default();
    opts.set_async_io(true);
    opts.set_iterate_upper_bound(upper_bound);
    let mut indices = state_db.iter_with_opts::<StaleNodes>(opts)?;
    indices.seek_to_first();

    // Node keys also start with the big-endian version, so the same bound applies to the nodes
    // written at the versions that the indexes name.
    let mut opts = ReadOptions::default();
    opts.set_async_io(true);
    opts.set_readahead_size(2 * 1024 * 1024);
    opts.set_iterate_upper_bound(upper_bound);
    let mut tree = StaleVersionTree::new(state_db, state_db.iter_with_opts::<JmtNodes>(opts)?);

    let mut deletions = 0;
    let mut kept = 0;
    let mut shutdown = ShutdownCheck::new(shutdown_signal);
    for index in indices {
        shutdown.check()?;

        let index = index?.key;
        if index.node_key.version() == GENESIS_VERSION {
            // Keep the nodes referenced by genesis.
            continue;
        }

        if tree.uses(&index)? {
            kept += 1;
        } else {
            batch.delete::<JmtNodes>(&index.node_key)?;
            deletions += 1;
        }
        batch.delete::<StaleNodes>(&index)?;
        // A stale node and its index are deleted together.
        batch.write_if_full()?;
    }

    if kept > 0 {
        warn!(
            "Kept {kept} JMT nodes that their stale indexes wrongly marked as stale. Rollbacks \
             of earlier releases left such indexes"
        );
    }
    Ok(deletions)
}

/// Checks stale indexes against the tree at the version since which they say their node is stale.
///
/// Releases before this one kept the stale indexes of the versions that a rollback discarded. Such
/// an index can name a node that the chain synced after the rollback still uses, so deleting the
/// node would break the retained trees.
///
/// A version writes a new copy of every node on the paths it changes, from its root down, so the
/// parent of a node that went stale at a version was copied at that version without it, or that
/// version removed the path above the node. A check therefore mostly needs the nodes written at
/// the version, which are stored next to each other and are read in one pass.
struct StaleVersionTree<'a> {
    db: &'a sov_schema_db::DB,
    /// Reads the nodes written at each checked version, in increasing order of versions.
    written: SchemaIterator<'a, JmtNodes>,
    /// The first node that `written` returned for a later version than `version`.
    next: Option<(NodeKey, Node)>,
    version: Version,
    /// The children of the nodes written at `version`, by path.
    nodes: HashMap<NibblePath, Children>,
}

impl<'a> StaleVersionTree<'a> {
    fn new(db: &'a sov_schema_db::DB, written: SchemaIterator<'a, JmtNodes>) -> Self {
        Self {
            db,
            written,
            next: None,
            version: 0,
            nodes: HashMap::new(),
        }
    }

    /// Returns whether the tree at the index's stale-since version still uses the index's node.
    /// Indexes must come in increasing order of their stale-since versions.
    fn uses(&mut self, index: &StaleNodeIndex) -> anyhow::Result<bool> {
        if index.stale_since_version != self.version {
            self.read_version(index.stale_since_version)?;
        }

        let node_key = &index.node_key;
        let path = node_key.nibble_path();
        let Some(nibble) = path.last() else {
            // Every version writes its own root, so a tree never uses the root of another one.
            return Ok(false);
        };
        let parent_path: NibblePath = path.nibbles().take(path.num_nibbles() - 1).collect();
        if let Some(parent) = self.nodes.get(&parent_path) {
            return Ok(parent
                .get(nibble)
                .is_some_and(|(version, _)| version == node_key.version()));
        }
        // The version did not copy the parent, so it removed the path above the node, or the index
        // is wrong and the tree uses the parent from an earlier version.
        self.reaches(node_key)
    }

    /// Returns whether the tree reaches the node down its path from the root.
    fn reaches(&self, node_key: &NodeKey) -> anyhow::Result<bool> {
        let path = node_key.nibble_path();
        let mut current = root_key(self.version);
        for (depth, nibble) in path.nibbles().enumerate() {
            let next = if current.version() == self.version {
                self.nodes
                    .get(current.nibble_path())
                    .map(|children| children.get(nibble))
            } else {
                self.db
                    .get::<JmtNodes>(&current)?
                    .map(|node| Children::of(&node).get(nibble))
            };
            let Some(next) = next else {
                // The tree cannot be read here, so it may still use the node.
                return Ok(true);
            };
            let Some((version, is_leaf)) = next else {
                // A leaf, an empty tree or a missing child ends the path above the node.
                return Ok(false);
            };
            if depth + 1 == path.num_nibbles() {
                return Ok(version == node_key.version());
            }
            if is_leaf {
                return Ok(false);
            }
            current = NodeKey::new(version, path.nibbles().take(depth + 1).collect());
        }
        // Only roots have an empty path, and `uses` checks them without reading the tree.
        Ok(false)
    }

    /// Reads the nodes written at `version`, which is later than the versions read before.
    fn read_version(&mut self, version: Version) -> anyhow::Result<()> {
        self.version = version;
        self.nodes.clear();
        let mut next = match self.next.take() {
            Some(next) if next.0.version() >= version => Some(next),
            _ => {
                self.written.seek(&root_key(version))?;
                self.written
                    .next()
                    .transpose()?
                    .map(|node| node.into_tuple())
            }
        };
        while let Some((node_key, node)) = next {
            if node_key.version() != version {
                self.next = Some((node_key, node));
                break;
            }
            self.nodes
                .insert(node_key.nibble_path().clone(), Children::of(&node));
            next = self
                .written
                .next()
                .transpose()?
                .map(|node| node.into_tuple());
        }
        Ok(())
    }
}

/// Returns the key of the root node of the tree at `version`, which orders first among the keys of
/// the nodes written at `version`.
fn root_key(version: Version) -> NodeKey {
    NodeKey::new(version, std::iter::empty::<Nibble>().collect())
}

/// The children of a node, as their nibble, their version and whether they are leaves. Leaves and
/// empty trees have none.
struct Children(Vec<(Nibble, Version, bool)>);

impl Children {
    fn of(node: &Node) -> Self {
        match node {
            Node::Internal(internal) => Self(
                internal
                    .children_unsorted()
                    .map(|(nibble, child)| (nibble, child.version, child.is_leaf()))
                    .collect(),
            ),
            Node::Leaf(_) | Node::Null => Self(Vec::new()),
        }
    }

    /// Returns the version of the child at `nibble` and whether it is a leaf, if there is one.
    fn get(&self, nibble: Nibble) -> Option<(Version, bool)> {
        self.0
            .iter()
            .find(|(child_nibble, _, _)| *child_nibble == nibble)
            .map(|&(_, version, is_leaf)| (version, is_leaf))
    }
}

/// Deletes the values that a newer value of the same key replaced at or before `to_version`.
/// Returns the number of deleted values.
///
/// A read at a version returns the newest value of the key written at or before it. Reads at
/// `to_version` and later therefore return the newest value at or before `to_version`, or a later
/// one, and never the values it replaced. Tombstones count as values. Genesis values stay, like the
/// genesis nodes, so that the genesis state stays readable.
fn prune_replaced_values(
    state_db: &sov_schema_db::DB,
    to_version: u64,
    batch: &mut BoundedBatch<'_>,
    shutdown_signal: Option<&GracefulShutdown>,
) -> anyhow::Result<usize> {
    // Values are ordered by key, then by version, so a key's values are adjacent, oldest first.
    // The scan reads a snapshot, so writing deletions does not affect it.
    let mut values = state_db.iter::<JmtValues>()?;
    values.seek_to_first();

    let mut deletions = 0;
    // The newest value at or before the cutoff seen so far, if it can be deleted once replaced.
    let mut replaceable: Option<(Vec<u8>, u64)> = None;
    let mut shutdown = ShutdownCheck::new(shutdown_signal);
    for value in values {
        shutdown.check()?;

        let (key, version) = value?.key;
        if version > to_version {
            continue;
        }
        if let Some(replaced) = replaceable.take_if(|(replaceable_key, _)| *replaceable_key == key)
        {
            batch.delete::<JmtValues>(&replaced)?;
            deletions += 1;
            batch.write_if_full()?;
        }
        replaceable = (version != GENESIS_VERSION).then_some((key, version));
    }
    Ok(deletions)
}
