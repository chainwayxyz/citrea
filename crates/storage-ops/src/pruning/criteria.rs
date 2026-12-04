/// This defines the interface of a pruning criteria.
pub(crate) trait Criteria {
    /// Decides whether pruning should be done or not.
    ///
    /// If None is returned, no pruning should happen.
    /// Otherwise, it will return the `up_to_block` value.
    fn should_prune(&self, last_pruned_block: u64, current_block_number: u64) -> Option<u64>;
}

/// This distance criteria prunes blocks up to `last_pruned_block + distance`.
/// However, to keep `distance` amount of blocks, we have to wait for at least twice
/// the `distance` value to prune up to that point.
pub(crate) struct DistanceCriteria {
    pub(crate) distance: u64,
}

impl Criteria for DistanceCriteria {
    fn should_prune(&self, last_pruned_block: u64, current_block_number: u64) -> Option<u64> {
        if self.distance == 0 {
            return None;
        }
        let trigger_block = last_pruned_block.checked_add(self.distance.checked_mul(2)?)?;
        if current_block_number >= trigger_block {
            return Some(last_pruned_block + self.distance);
        }
        None
    }
}
