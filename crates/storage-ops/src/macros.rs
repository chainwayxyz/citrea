#[macro_export]
macro_rules! log_result_or_error {
    ($tables_group:literal, $call:expr) => {{
        match $call {
            Ok(result) => {
                tracing::debug!("Deleted {} records from {} group", result, $tables_group);
            }
            Err(e) => {
                // The pruning service logs the error, at a lower level if it comes from a shutdown.
                return Err(e.context(format!(
                    "Failed to prune ledger's {} table group",
                    $tables_group
                )));
            }
        }
    }};
}

#[macro_export]
macro_rules! increment_table_counter {
    ($table: literal, $result:expr) => {
        $result
            .processed_tables
            .entry($table)
            .and_modify(|v| *v += 1)
            .or_insert(1);
    };
}
