use std::collections::BTreeMap;
use std::str::FromStr;

use alloy_primitives::{Address, B256, U256};
use alloy_rpc_types::{BlockId, BlockNumberOrTag};
use citrea_common::PruningConfig;
use jsonrpsee::core::client::{ClientT, Error};
use jsonrpsee::http_client::{HttpClient, HttpClientBuilder};
use jsonrpsee::rpc_params;
use serde_json::{json, Value};
use sov_mock_da::{MockAddress, MockDaService};

use super::{initialize_test, TestConfig};
use crate::common::helpers::{
    tempdir_with_children, wait_for_commitment, wait_for_l1_block, wait_for_l2_block,
    wait_for_prover_l1_height,
};

fn assert_rpc_error(result: Result<Value, Error>, message: &str) {
    match result {
        Err(Error::Call(error)) => assert!(
            error.message().contains(message)
                || error
                    .data()
                    .is_some_and(|data| data.get().contains(message)),
            "expected {message:?}, got {error}"
        ),
        other => panic!("expected a JSON-RPC error containing {message:?}, got {other:?}"),
    }
}

async fn assert_pruned_block_requests(client: &HttpClient, number: u64, hash: B256, tx: B256) {
    let message = format!("state at block #{number} is pruned");
    let number = BlockNumberOrTag::Number(number);
    assert_rpc_error(
        client
            .request("eth_getBlockByNumber", rpc_params![number, true])
            .await,
        &message,
    );
    assert_rpc_error(
        client
            .request("eth_getBlockReceipts", rpc_params![number])
            .await,
        &message,
    );

    for method in ["eth_getBlockByHash", "eth_getBlockReceipts"] {
        let params = if method == "eth_getBlockByHash" {
            rpc_params![hash, false]
        } else {
            rpc_params![BlockId::from(hash)]
        };
        assert_eq!(
            client.request::<Value, _>(method, params).await.unwrap(),
            Value::Null
        );
    }

    for method in [
        "eth_getTransactionByBlockHashAndIndex",
        "eth_getRawTransactionByBlockHashAndIndex",
    ] {
        assert_eq!(
            client
                .request::<Value, _>(method, rpc_params![hash, "0x0"])
                .await
                .unwrap(),
            Value::Null
        );
    }

    for method in [
        "eth_getTransactionByHash",
        "eth_getRawTransactionByHash",
        "eth_getTransactionReceipt",
    ] {
        assert_eq!(
            client
                .request::<Value, _>(method, rpc_params![tx])
                .await
                .unwrap(),
            Value::Null
        );
    }
    assert_rpc_error(
        client
            .request("debug_traceTransaction", rpc_params![tx])
            .await,
        "unknown block or tx index",
    );
    assert_rpc_error(
        client
            .request("eth_getLogs", rpc_params![json!({ "blockHash": hash })])
            .await,
        "block not found",
    );
}

/// Trigger pruning state DB data.
#[tokio::test(flavor = "multi_thread")]
async fn test_state_db_pruning() -> Result<(), anyhow::Error> {
    citrea::initialize_logging(tracing::Level::INFO);
    let storage_dir = tempdir_with_children(&["DA", "sequencer", "full-node"]);
    let da_db_dir = storage_dir.path().join("DA").to_path_buf();
    let sequencer_db_dir = storage_dir.path().join("sequencer").to_path_buf();
    let fullnode_db_dir = storage_dir.path().join("full-node").to_path_buf();

    let da_service = MockDaService::new(MockAddress::default(), &da_db_dir.clone());

    // start rollup on da block 3
    for _ in 0..3 {
        da_service.publish_test_block().await.unwrap();
    }
    wait_for_l1_block(&da_service, 3, None).await;

    let addr = Address::from_str("0xd39Fd6e51aad88F6F4ce6aB8827279cffFb92266").unwrap();

    let (seq_test_client, full_node_test_client, seq_task, full_node_task, _) =
        initialize_test(TestConfig {
            da_path: da_db_dir,
            sequencer_path: sequencer_db_dir,
            fullnode_path: fullnode_db_dir,
            pruning_config: Some(PruningConfig { distance: 20 }),
            ..Default::default()
        })
        .await;

    for i in 1..=50 {
        // send one ether to some address
        let _pending = seq_test_client
            .send_eth(addr, None, None, None, 1e18 as u128)
            .await
            .unwrap();

        seq_test_client.send_publish_batch_request().await;

        if i % 5 == 0 {
            wait_for_l2_block(&seq_test_client, i, None).await;
            da_service.publish_test_block().await.unwrap();
            wait_for_l1_block(&da_service, 3 + (i / 5), None).await;
        }
    }

    wait_for_l2_block(&full_node_test_client, 50, None).await;

    tokio::time::sleep(tokio::time::Duration::from_secs(10)).await;

    let rpc =
        HttpClientBuilder::default().build(format!("http://{}", full_node_test_client.rpc_addr))?;
    let hash = seq_test_client
        .eth_get_block_by_number(Some(BlockNumberOrTag::Number(5)))
        .await
        .header
        .hash;
    let block_id = BlockId::from(hash);
    for method in ["eth_getBalance", "eth_getTransactionCount", "eth_getCode"] {
        assert_rpc_error(
            rpc.request(method, rpc_params![addr, block_id]).await,
            "unknown block or tx index",
        );
    }
    assert_rpc_error(
        rpc.request("eth_getStorageAt", rpc_params![addr, "0x0", block_id])
            .await,
        "unknown block or tx index",
    );
    assert_rpc_error(
        rpc.request(
            "eth_getProof",
            rpc_params![addr, Vec::<String>::new(), block_id],
        )
        .await,
        "unknown block or tx index",
    );

    // Old blocks balance information should have been pruned
    let get_balance_result = full_node_test_client
        .eth_get_balance(addr, Some(BlockId::Number(BlockNumberOrTag::Number(2))))
        .await;
    assert!(get_balance_result.is_err());

    let get_balance_result = full_node_test_client
        .eth_get_balance(addr, Some(BlockId::Number(BlockNumberOrTag::Number(20))))
        .await;
    assert!(get_balance_result.is_err());

    // Non pruned block balances should be available
    let balance = full_node_test_client
        .eth_get_balance(addr, Some(BlockId::Number(BlockNumberOrTag::Number(21))))
        .await
        .unwrap();
    assert_eq!(balance, U256::from(21000000000000000000u128));

    let balance = full_node_test_client
        .eth_get_balance(addr, Some(BlockId::Number(BlockNumberOrTag::Number(50))))
        .await
        .unwrap();
    assert_eq!(balance, U256::from(50000000000000000000u128));

    // Continue block production
    for i in 51..=101 {
        // send one ether to some address
        let _pending = seq_test_client
            .send_eth(addr, None, None, None, 1e18 as u128)
            .await
            .unwrap();

        seq_test_client.send_publish_batch_request().await;

        if i % 5 == 0 {
            wait_for_l2_block(&seq_test_client, i, None).await;
            da_service.publish_test_block().await.unwrap();
            wait_for_l1_block(&da_service, 3 + (i / 5), None).await;
        }
    }
    wait_for_l2_block(&full_node_test_client, 101, None).await;

    tokio::time::sleep(tokio::time::Duration::from_secs(10)).await;

    // Old blocks balance information should have been pruned
    let get_balance_result = full_node_test_client
        .eth_get_balance(addr, Some(BlockId::Number(BlockNumberOrTag::Number(42))))
        .await;
    assert!(get_balance_result.is_err());

    let get_balance_result = full_node_test_client
        .eth_get_balance(addr, Some(BlockId::Number(BlockNumberOrTag::Number(60))))
        .await;
    assert!(get_balance_result.is_err());

    // Non pruned block balances should be available
    let balance = full_node_test_client
        .eth_get_balance(addr, Some(BlockId::Number(BlockNumberOrTag::Number(81))))
        .await
        .unwrap();
    assert_eq!(balance, U256::from(81000000000000000000u128));

    let balance = full_node_test_client
        .eth_get_balance(addr, Some(BlockId::Number(BlockNumberOrTag::Number(100))))
        .await
        .unwrap();
    assert_eq!(balance, U256::from(100000000000000000000u128));

    seq_task.graceful_shutdown();
    full_node_task.graceful_shutdown();

    Ok(())
}

/// Trigger pruning native DB data.
#[tokio::test(flavor = "multi_thread")]
async fn test_native_db_pruning() -> Result<(), anyhow::Error> {
    citrea::initialize_logging(tracing::Level::INFO);

    let storage_dir = tempdir_with_children(&["DA", "sequencer", "full-node"]);
    let da_db_dir = storage_dir.path().join("DA").to_path_buf();
    let sequencer_db_dir = storage_dir.path().join("sequencer").to_path_buf();
    let fullnode_db_dir = storage_dir.path().join("full-node").to_path_buf();

    let da_service = MockDaService::new(MockAddress::default(), &da_db_dir.clone());

    // start rollup on da block 3
    for _ in 0..3 {
        da_service.publish_test_block().await.unwrap();
    }
    wait_for_l1_block(&da_service, 3, None).await;

    let (seq_test_client, full_node_test_client, seq_task, full_node_task, _) =
        initialize_test(TestConfig {
            da_path: da_db_dir,
            sequencer_path: sequencer_db_dir,
            fullnode_path: fullnode_db_dir,
            pruning_config: Some(PruningConfig { distance: 20 }),
            ..Default::default()
        })
        .await;

    let addr = Address::from_str("0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92265").unwrap();
    let mut transactions = BTreeMap::new();
    let mut block_hashes = BTreeMap::new();
    let rpc =
        HttpClientBuilder::default().build(format!("http://{}", full_node_test_client.rpc_addr))?;

    for i in 1..=50 {
        // send one ether to some address
        let pending = seq_test_client
            .send_eth(addr, None, None, None, 1e18 as u128)
            .await
            .unwrap();

        seq_test_client.spam_publish_batch_request().await.unwrap();

        let tx_hash = pending.tx_hash();
        transactions.insert(i, *tx_hash);

        if i % 5 == 0 {
            wait_for_l2_block(&seq_test_client, i, None).await;

            // Get the hash of the latest block
            let block_hash = seq_test_client
                .eth_get_block_by_number(Some(BlockNumberOrTag::Number(i)))
                .await
                .header
                .hash;
            block_hashes.insert(i, block_hash);

            if i == 20 {
                wait_for_l2_block(&full_node_test_client, i, None).await;
                rpc.request::<Value, _>("eth_feeHistory", rpc_params!["0x1", "0x14"])
                    .await
                    .unwrap();
                rpc.request::<Value, _>(
                    "debug_traceBlockByNumber",
                    rpc_params!["0x14", json!({ "tracer": "noopTracer" })],
                )
                .await
                .unwrap();
            }

            da_service.publish_test_block().await.unwrap();

            wait_for_l1_block(&da_service, 3 + (i / 5), None).await;
        }
    }

    seq_test_client.send_publish_batch_request().await;
    wait_for_l2_block(&full_node_test_client, 51, None).await;

    // Wait for pruning to complete
    tokio::time::sleep(tokio::time::Duration::from_secs(5)).await;

    for number in [5, 20] {
        assert_pruned_block_requests(&rpc, number, block_hashes[&number], transactions[&number])
            .await;
    }

    for (count, end) in [("0x1", "0x14"), ("0x2", "0x15")] {
        assert_rpc_error(
            rpc.request("eth_feeHistory", rpc_params![count, end]).await,
            "state at block #20 is pruned",
        );
    }
    for number in ["0x14", "0x15"] {
        assert_rpc_error(
            rpc.request(
                "debug_traceBlockByNumber",
                rpc_params![number, json!({ "tracer": "noopTracer" })],
            )
            .await,
            "state at block #20 is pruned",
        );
    }

    let genesis = seq_test_client
        .eth_get_block_by_number(Some(BlockNumberOrTag::Earliest))
        .await;
    for tag in [BlockNumberOrTag::Earliest, BlockNumberOrTag::Number(0)] {
        assert_eq!(
            full_node_test_client
                .eth_get_block_by_number(Some(tag))
                .await
                .header
                .hash,
            genesis.header.hash
        );
    }
    assert_eq!(
        full_node_test_client
            .eth_get_block_by_hash(genesis.header.hash)
            .await
            .header
            .hash,
        genesis.header.hash
    );

    assert_rpc_error(
        rpc.request(
            "eth_getLogs",
            rpc_params![json!({ "fromBlock": "0x0", "toBlock": "0x15" })],
        )
        .await,
        "state at block #1 is pruned",
    );

    // ####################################
    // ROUND 3: Pass
    // ###################################
    // Should NOT panic as the data we're requesting here is correct
    full_node_test_client
        .eth_get_block_by_number_with_detail(Some(BlockNumberOrTag::Number(21)))
        .await;

    // Should NOT panic
    full_node_test_client
        .eth_get_block_by_hash(*block_hashes.get(&25).unwrap())
        .await;

    let receipts = full_node_test_client
        .eth_get_block_receipts(BlockId::Number(BlockNumberOrTag::Number(21)))
        .await;
    assert!(!receipts.is_empty());

    let tx = full_node_test_client
        .eth_get_transaction_by_hash(*transactions.get(&25).unwrap(), Some(false))
        .await;
    assert!(tx.is_some());

    for i in 52..=81 {
        // send one ether to some address
        let pending = seq_test_client
            .send_eth(addr, None, None, None, 1e18 as u128)
            .await
            .unwrap();

        seq_test_client.spam_publish_batch_request().await.unwrap();

        let tx_hash = pending.tx_hash();
        transactions.insert(i, *tx_hash);

        if i % 5 == 0 {
            wait_for_l2_block(&seq_test_client, i, None).await;

            // Get the hash of the latest block
            let block_hash = seq_test_client
                .eth_get_block_by_number(Some(BlockNumberOrTag::Number(i)))
                .await
                .header
                .hash;
            block_hashes.insert(i, block_hash);

            da_service.publish_test_block().await.unwrap();

            wait_for_l1_block(&da_service, 3 + (i / 5), None).await;
        }
    }

    seq_test_client.send_publish_batch_request().await;
    wait_for_l2_block(&full_node_test_client, 81, None).await;

    // Wait for pruning to complete
    tokio::time::sleep(tokio::time::Duration::from_secs(5)).await;

    for number in [40, 60] {
        assert_pruned_block_requests(&rpc, number, block_hashes[&number], transactions[&number])
            .await;
    }

    // ####################################
    // ROUND 3: Pass
    // ###################################
    // Should NOT panic as the data we're requesting here is correct
    full_node_test_client
        .eth_get_block_by_number_with_detail(Some(BlockNumberOrTag::Number(61)))
        .await;

    // Should NOT panic
    full_node_test_client
        .eth_get_block_by_hash(*block_hashes.get(&65).unwrap())
        .await;

    let receipts = full_node_test_client
        .eth_get_block_receipts(BlockId::Number(BlockNumberOrTag::Number(61)))
        .await;
    assert!(!receipts.is_empty());

    let tx = full_node_test_client
        .eth_get_transaction_by_hash(*transactions.get(&65).unwrap(), Some(false))
        .await;
    assert!(tx.is_some());

    seq_task.graceful_shutdown();
    full_node_task.graceful_shutdown();

    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn test_pending_rpc_with_pruning_distance_one() -> anyhow::Result<()> {
    citrea::initialize_logging(tracing::Level::INFO);
    let dir = tempdir_with_children(&["DA", "sequencer", "full-node"]);
    let da_path = dir.path().join("DA");
    let da_service = MockDaService::new(MockAddress::default(), &da_path);
    for _ in 0..3 {
        da_service.publish_test_block().await?;
    }

    let (sequencer, full_node, seq_task, full_node_task, _) = initialize_test(TestConfig {
        da_path,
        sequencer_path: dir.path().join("sequencer"),
        fullnode_path: dir.path().join("full-node"),
        pruning_config: Some(PruningConfig { distance: 1 }),
        ..Default::default()
    })
    .await;

    sequencer.send_publish_batch_request().await;
    sequencer.send_publish_batch_request().await;
    wait_for_l2_block(&full_node, 2, None).await;

    let parent_hash = sequencer
        .eth_get_block_by_number(Some(BlockNumberOrTag::Number(1)))
        .await
        .header
        .hash;
    let rpc = HttpClientBuilder::default().build(format!("http://{}", full_node.rpc_addr))?;
    tokio::time::timeout(tokio::time::Duration::from_secs(5), async {
        loop {
            let result = rpc
                .request::<Value, _>("eth_getBlockByHash", rpc_params![parent_hash, false])
                .await;
            match result {
                Ok(Value::Null) => break,
                Ok(_) | Err(Error::Call(_)) => {
                    tokio::time::sleep(tokio::time::Duration::from_millis(20)).await
                }
                Err(error) => panic!("could not query parent: {error}"),
            }
        }
    })
    .await?;

    let head = full_node
        .eth_get_block_by_number(Some(BlockNumberOrTag::Latest))
        .await;
    let pending = full_node
        .eth_get_block_by_number(Some(BlockNumberOrTag::Pending))
        .await;
    assert_eq!(pending.header.number, head.header.number + 1);
    assert_eq!(pending.header.timestamp, head.header.timestamp + 2);
    rpc.request::<U256, _>("eth_gasPrice", rpc_params![])
        .await?;

    seq_task.graceful_shutdown();
    full_node_task.graceful_shutdown();
    Ok(())
}

/// Test that delayed commitment verification works after pruning.
///
/// This ensures that pruning doesn't break commitment verification for blocks
/// that were created before pruning occurred but arrive for verification after.
#[tokio::test(flavor = "multi_thread")]
async fn test_commitment_verification_after_pruning() -> Result<(), anyhow::Error> {
    citrea::initialize_logging(tracing::Level::INFO);

    let storage_dir = tempdir_with_children(&["DA", "sequencer", "full-node"]);
    let da_db_dir = storage_dir.path().join("DA").to_path_buf();
    let sequencer_db_dir = storage_dir.path().join("sequencer").to_path_buf();
    let fullnode_db_dir = storage_dir.path().join("full-node").to_path_buf();

    let da_service = MockDaService::new(MockAddress::default(), &da_db_dir.clone());

    for _ in 0..3 {
        da_service.publish_test_block().await.unwrap();
    }
    wait_for_l1_block(&da_service, 3, None).await;

    let addr = Address::from_str("0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92265").unwrap();

    let (seq_test_client, full_node_test_client, seq_task, full_node_task, _) =
        initialize_test(TestConfig {
            da_path: da_db_dir.clone(),
            sequencer_path: sequencer_db_dir,
            fullnode_path: fullnode_db_dir,
            pruning_config: Some(PruningConfig { distance: 10 }),
            seq_max_l2_blocks: 5,
            ..Default::default()
        })
        .await;

    // Create blocks 1-25 with commitments every 5 blocks
    for i in 1..=25 {
        let _pending = seq_test_client
            .send_eth(addr, None, None, None, 1e18 as u128)
            .await
            .unwrap();

        seq_test_client.send_publish_batch_request().await;

        if i % 5 == 0 {
            wait_for_l2_block(&seq_test_client, i, None).await;
            let current_l1_height = 3 + (i / 5);
            wait_for_commitment(&da_service, current_l1_height, None).await;
        }
    }

    wait_for_l2_block(&full_node_test_client, 25, None).await;

    wait_for_prover_l1_height(&full_node_test_client, 8, None)
        .await
        .unwrap();

    let commitments = full_node_test_client
        .ledger_get_sequencer_commitments_on_slot_by_number(4)
        .await
        .unwrap();
    assert!(commitments.is_some());

    let rpc =
        HttpClientBuilder::default().build(format!("http://{}", full_node_test_client.rpc_addr))?;
    assert_rpc_error(
        rpc.request("eth_getBlockByNumber", rpc_params!["0xa", false])
            .await,
        "state at block #10 is pruned",
    );

    // Create blocks 26-50
    for i in 26..=50 {
        let _pending = seq_test_client
            .send_eth(addr, None, None, None, 1e18 as u128)
            .await
            .unwrap();

        seq_test_client.send_publish_batch_request().await;

        if i % 5 == 0 {
            wait_for_l2_block(&seq_test_client, i, None).await;
            let expected_l1_height = 3 + (i / 5);
            wait_for_commitment(&da_service, expected_l1_height, None).await;
        }
    }

    wait_for_l2_block(&full_node_test_client, 50, None).await;

    wait_for_prover_l1_height(&full_node_test_client, 13, None)
        .await
        .unwrap();

    // Verify delayed commitment processing works after pruning.
    let l1_height_15 = 3 + (15 / 5);
    let commitments = full_node_test_client
        .ledger_get_sequencer_commitments_on_slot_by_number(l1_height_15)
        .await
        .unwrap();

    assert!(commitments.is_some());

    let commitment_data = commitments.unwrap();
    assert_eq!(commitment_data.len(), 1);
    assert_eq!(commitment_data[0].l2_end_block_number.to::<u64>(), 15);

    // All commitments should remain after pruning
    for block_num in (5..=50).step_by(5) {
        let l1_height = 3 + (block_num / 5);
        let commitments = full_node_test_client
            .ledger_get_sequencer_commitments_on_slot_by_number(l1_height)
            .await
            .unwrap();

        assert!(commitments.is_some());

        let commitment_data = commitments.unwrap();
        assert_eq!(
            commitment_data[0].l2_end_block_number.to::<u64>(),
            block_num
        );
    }

    // Continue producing blocks to ensure everything still works
    for i in 51..=60 {
        let _pending = seq_test_client
            .send_eth(addr, None, None, None, 1e18 as u128)
            .await
            .unwrap();

        seq_test_client.send_publish_batch_request().await;

        if i % 5 == 0 {
            wait_for_l2_block(&seq_test_client, i, None).await;
            let expected_l1_height = 3 + (i / 5);
            wait_for_commitment(&da_service, expected_l1_height, None).await;
        }
    }

    wait_for_l2_block(&full_node_test_client, 60, None).await;

    let l1_height_60 = 3 + (60 / 5);
    wait_for_prover_l1_height(&full_node_test_client, l1_height_60, None)
        .await
        .unwrap();

    let final_commitments = full_node_test_client
        .ledger_get_sequencer_commitments_on_slot_by_number(l1_height_60)
        .await
        .unwrap()
        .unwrap();

    assert_eq!(final_commitments[0].l2_end_block_number.to::<u64>(), 60);

    // Verify full node stays synced with sequencer
    let seq_height = seq_test_client.eth_block_number().await;
    let full_node_height = full_node_test_client.eth_block_number().await;
    assert_eq!(seq_height, full_node_height);

    seq_task.graceful_shutdown();
    full_node_task.graceful_shutdown();

    Ok(())
}
