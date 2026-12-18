use std::path::PathBuf;
use std::str::FromStr;
use std::time::Duration;

use alloy::signers::local::PrivateKeySigner;
use alloy::signers::Signer;
use alloy_primitives::{Address, U256};
use alloy_rpc_types::BlockNumberOrTag;
use citrea_common::SequencerConfig;
use citrea_sequencer::SequencerRpcClient;
use citrea_stf::genesis_config::GenesisPaths;
use jsonrpsee::http_client::HttpClientBuilder;
use reth_tasks::TaskExecutor as TaskManager;
use sov_db::ledger_db::migrations::copy_db_dir_recursive;

use crate::common::client::{TestClient, MAX_FEE_PER_GAS, SEND_ETH_GAS};
use crate::common::helpers::{
    create_default_rollup_config, start_rollup, tempdir_with_children, wait_for_l2_block, NodeMode,
};
use crate::common::{make_test_client, TEST_DATA_GENESIS_PATH};

async fn initialize_test(
    sequencer_path: PathBuf,
    db_path: PathBuf,
) -> (TaskManager, Box<TestClient>) {
    let (seq_port_tx, seq_port_rx) = tokio::sync::oneshot::channel();

    let rollup_config = create_default_rollup_config(
        true,
        &sequencer_path,
        &db_path,
        NodeMode::SequencerNode,
        None,
    );
    let sequencer_config = SequencerConfig::default();

    let seq_task = start_rollup(
        seq_port_tx,
        GenesisPaths::from_dir(TEST_DATA_GENESIS_PATH),
        None,
        None,
        rollup_config,
        Some(sequencer_config),
        None,
        false,
    )
    .await;

    let seq_port = seq_port_rx.await.unwrap();
    let test_client = make_test_client(seq_port).await.unwrap();

    (seq_task, test_client)
}

/// Test that maintenance task removes published transactions from mempool automatically
///
/// This test verifies that Reth's mempool maintenance task is properly triggered by our
/// CanonStateNotification::Commit and removes published transactions.
#[tokio::test(flavor = "multi_thread")]
async fn test_maintenance_removes_published_transactions() {
    let db_dir = tempdir_with_children(&["DA", "sequencer", "full-node"]);
    let da_db_dir = db_dir.path().join("DA").to_path_buf();
    let sequencer_db_dir = db_dir.path().join("sequencer").to_path_buf();
    let (seq_task, test_client) = initialize_test(sequencer_db_dir, da_db_dir).await;

    let addr = Address::from_str("0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266").unwrap();

    let tx1 = test_client
        .send_eth(addr, None, None, Some(0), 1_000_000_000u128)
        .await
        .unwrap();
    let tx2 = test_client
        .send_eth(addr, None, None, Some(1), 2_000_000_000u128)
        .await
        .unwrap();
    let tx3 = test_client
        .send_eth(addr, None, None, Some(2), 3_000_000_000u128)
        .await
        .unwrap();

    let tx1_hash = *tx1.tx_hash();
    let tx2_hash = *tx2.tx_hash();
    let tx3_hash = *tx3.tx_hash();

    assert_eq!(
        test_client.get_mempool_transaction_count().await.unwrap(),
        3
    );
    assert!(test_client
        .is_transaction_in_mempool(tx1_hash)
        .await
        .unwrap());
    assert!(test_client
        .is_transaction_in_mempool(tx2_hash)
        .await
        .unwrap());
    assert!(test_client
        .is_transaction_in_mempool(tx3_hash)
        .await
        .unwrap());

    test_client.send_publish_batch_request().await;
    wait_for_l2_block(&test_client, 1, None).await;

    let block = test_client
        .eth_get_block_by_number(Some(BlockNumberOrTag::Latest))
        .await;
    let block_transactions = block.transactions.as_hashes().unwrap();

    // Wait for maintenance task to process
    tokio::time::sleep(Duration::from_millis(500)).await;

    // Check which transactions are still in mempool
    for tx_hash in block_transactions {
        let in_mempool = test_client
            .is_transaction_in_mempool(*tx_hash)
            .await
            .unwrap();
        assert!(
            !in_mempool,
            "Published transaction {tx_hash} should be removed from mempool"
        );
    }

    // Verify transactions are removed from mempool
    let mempool_count = test_client.get_mempool_transaction_count().await.unwrap();
    assert_eq!(
        mempool_count, 0,
        "Expected 0 transactions in mempool, but found {mempool_count}"
    );

    seq_task.graceful_shutdown();
}

/// Test that account state updates are properly reflected in mempool validation
///
/// This test makes sure that Reth's mempool maintenance properly updates account states
/// (nonces and balances) after transactions are sent, which allows subsequent transactions
/// with correct nonces to be accepted.
#[tokio::test(flavor = "multi_thread")]
async fn test_account_state_updates() {
    let db_dir = tempdir_with_children(&["DA", "sequencer", "full-node"]);
    let da_db_dir = db_dir.path().join("DA").to_path_buf();
    let sequencer_db_dir = db_dir.path().join("sequencer").to_path_buf();
    let (seq_task, test_client) = initialize_test(sequencer_db_dir, da_db_dir).await;

    let chain_id: u64 = 5655;
    let key = "0xdcf2cbdd171a21c480aa7f53d77f31bb102282b3ff099c78e3118b37348c72f7"
        .parse::<PrivateKeySigner>()
        .unwrap()
        .with_chain_id(Some(chain_id));
    let test_addr = key.address();

    let secondary_client = TestClient::new(chain_id, key, test_addr, test_client.rpc_addr)
        .await
        .unwrap();

    // Send funds
    let _funding_tx = test_client
        .send_eth(test_addr, None, None, None, 5_000_000_000_000_000_000u128)
        .await
        .unwrap();

    test_client.send_publish_batch_request().await;
    wait_for_l2_block(&test_client, 1, Some(Duration::from_secs(30))).await;
    tokio::time::sleep(Duration::from_millis(500)).await;

    // Send transactions from secondary account
    let tx1 = secondary_client
        .send_eth(
            test_client.from_addr,
            None,
            None,
            Some(0),
            1_000_000_000_000_000_000u128,
        )
        .await
        .unwrap();
    let tx2 = secondary_client
        .send_eth(
            test_client.from_addr,
            None,
            None,
            Some(1),
            1_000_000_000_000_000_000u128,
        )
        .await
        .unwrap();

    let tx1_hash = *tx1.tx_hash();
    let tx2_hash = *tx2.tx_hash();

    // Verify transactions are in mempool
    assert_eq!(
        test_client.get_mempool_transaction_count().await.unwrap(),
        2,
        "Should have 2 transactions (nonce 0 and 1) in mempool"
    );
    assert!(
        test_client
            .is_transaction_in_mempool(tx1_hash)
            .await
            .unwrap(),
        "TX with nonce 0 should be in mempool"
    );
    assert!(
        test_client
            .is_transaction_in_mempool(tx2_hash)
            .await
            .unwrap(),
        "TX with nonce 1 should be in mempool"
    );

    test_client.send_publish_batch_request().await;
    wait_for_l2_block(&test_client, 2, Some(Duration::from_secs(30))).await;

    let block = test_client
        .eth_get_block_by_number(Some(BlockNumberOrTag::Number(2)))
        .await;
    let block_transactions = block.transactions.as_hashes().unwrap();

    assert!(
        block_transactions.contains(&tx1_hash),
        "TX with nonce 0 should be published in block 2"
    );
    assert!(
        block_transactions.contains(&tx2_hash),
        "TX with nonce 1 should be published in block 2"
    );

    // Wait for maintenance task to update account states
    tokio::time::sleep(Duration::from_millis(500)).await;

    // Verify published transactions are removed from mempool
    assert!(
        !test_client
            .is_transaction_in_mempool(tx1_hash)
            .await
            .unwrap(),
        "Published TX with nonce 0 should be removed from mempool"
    );
    assert!(
        !test_client
            .is_transaction_in_mempool(tx2_hash)
            .await
            .unwrap(),
        "Published TX with nonce 1 should be removed from mempool"
    );

    // Mempool should be empty
    assert_eq!(
        test_client.get_mempool_transaction_count().await.unwrap(),
        0,
        "Mempool should be empty after publishing both transactions"
    );

    // Send new transaction with nonce 2
    let tx3 = secondary_client
        .send_eth(
            test_client.from_addr,
            None,
            None,
            Some(2),
            500_000_000_000_000_000u128,
        )
        .await
        .unwrap();

    let tx3_hash = *tx3.tx_hash();

    assert!(
        test_client.is_transaction_in_mempool(tx3_hash).await.unwrap(),
        "TX with nonce 2 should be accepted after nonces 0-1 were published (proves account state update)"
    );

    assert_eq!(
        test_client.get_mempool_transaction_count().await.unwrap(),
        1,
        "Mempool should have 1 transaction (nonce 2)"
    );

    // Send a transaction with nonce 4 (skip nonce 3)
    let future_nonce_tx = secondary_client
        .send_eth(
            test_client.from_addr,
            None,
            None,
            Some(4), // Future nonce - skipping 3
            100_000_000_000_000_000u128,
        )
        .await
        .unwrap();

    let future_tx_hash = *future_nonce_tx.tx_hash();

    assert!(
        test_client
            .is_transaction_in_mempool(future_tx_hash)
            .await
            .unwrap(),
        "Future nonce transaction should be in mempool"
    );

    // Now we should have 2 transactions in mempool (nonce 2 and nonce 4)
    assert_eq!(
        test_client.get_mempool_transaction_count().await.unwrap(),
        2,
        "Should have 2 transactions in mempool (nonce 2 and 4)"
    );

    // Try to publish a block - only nonce 2 should be published, not nonce 4
    test_client.send_publish_batch_request().await;
    wait_for_l2_block(&test_client, 3, None).await;
    tokio::time::sleep(Duration::from_millis(500)).await;

    // Check block 3 - should only have tx with nonce 2
    let block = test_client
        .eth_get_block_by_number(Some(BlockNumberOrTag::Number(3)))
        .await;

    let empty_vec = vec![];
    let block_txs = block.transactions.as_hashes().unwrap_or(&empty_vec);
    assert!(
        block_txs.contains(&tx3_hash),
        "Transaction with nonce 2 should be published"
    );
    assert!(
        !block_txs.contains(&future_tx_hash),
        "Transaction with nonce 4 should NOT be published (nonce gap)"
    );

    // After publishing, nonce 4 should still be in mempool waiting for nonce 3
    assert!(
        test_client
            .is_transaction_in_mempool(future_tx_hash)
            .await
            .unwrap(),
        "Transaction with nonce 4 should remain in mempool waiting for nonce 3"
    );

    // Mempool should have 1 transaction (the one with nonce 4)
    assert_eq!(
        test_client.get_mempool_transaction_count().await.unwrap(),
        1,
        "Mempool should have 1 transaction (nonce 4) after nonce 2 was published"
    );

    seq_task.graceful_shutdown();
}

/// Test that transactions with insufficient L1 fees are removed after failed inclusion
///
/// This test verifies that Citrea's mempool maintenance handles transactions
/// that fail during block production due to L1 fee validation or other execution errors.
#[tokio::test(flavor = "multi_thread")]
async fn test_l1_fee_failed_transactions() {
    let db_dir = tempdir_with_children(&["DA", "sequencer", "full-node"]);
    let da_db_dir = db_dir.path().join("DA").to_path_buf();
    let sequencer_db_dir = db_dir.path().join("sequencer").to_path_buf();
    let (seq_task, test_client) = initialize_test(sequencer_db_dir, da_db_dir).await;

    let addr = Address::from_str("0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266").unwrap();

    let normal_tx = test_client
        .send_eth(addr, None, None, Some(0), 10_000_000_000u128)
        .await
        .unwrap();

    // Send a transaction with very low gas price that should fail L1 fee validation
    let low_l1_fee_tx = test_client
        .send_eth(addr, Some(1), Some(10_000_000), Some(1), 1_000_000_000u128)
        .await
        .unwrap();

    let normal_tx_hash = *normal_tx.tx_hash();
    let low_fee_tx_hash = *low_l1_fee_tx.tx_hash();

    assert_eq!(
        test_client.get_mempool_transaction_count().await.unwrap(),
        2,
        "Should have 2 transactions in mempool"
    );
    assert!(
        test_client
            .is_transaction_in_mempool(normal_tx_hash)
            .await
            .unwrap(),
        "Normal fee transaction should be in mempool"
    );
    assert!(
        test_client
            .is_transaction_in_mempool(low_fee_tx_hash)
            .await
            .unwrap(),
        "Low fee transaction should be accepted into mempool initially"
    );

    test_client.send_publish_batch_request().await;
    wait_for_l2_block(&test_client, 1, None).await;

    // Wait for maintenance task to process
    tokio::time::sleep(Duration::from_millis(500)).await;

    let block = test_client
        .eth_get_block_by_number(Some(BlockNumberOrTag::Latest))
        .await;
    let block_transactions = block.transactions.as_hashes().unwrap();

    assert!(
        block_transactions.contains(&normal_tx_hash),
        "Normal fee transaction should be published"
    );

    // Low fee transaction should NOT be included due to insufficient L1 fees
    assert!(
        !block_transactions.contains(&low_fee_tx_hash),
        "Low L1 fee transaction should not be published"
    );

    assert!(
        !test_client
            .is_transaction_in_mempool(normal_tx_hash)
            .await
            .unwrap(),
        "Published normal transaction should be removed from mempool"
    );

    // Low fee transaction may stay in mempool for retry or be removed after multiple failures
    // Let's attempt a few more blocks to see if it gets removed
    for attempt in 1..=3 {
        test_client.send_publish_batch_request().await;
        tokio::time::sleep(Duration::from_millis(700)).await;

        // Check if it was eventually published (shouldn't be due to low L1 fees)
        let latest_block = test_client
            .eth_get_block_by_number(Some(BlockNumberOrTag::Latest))
            .await;
        let published = latest_block
            .transactions
            .as_hashes()
            .map(|hashes| hashes.contains(&low_fee_tx_hash))
            .unwrap_or(false);

        assert!(
            !published,
            "Low L1 fee transaction should never be published (attempt {attempt})"
        );
    }

    let final_block = test_client
        .eth_get_block_by_number(Some(BlockNumberOrTag::Latest))
        .await;
    assert!(
        !final_block
            .transactions
            .as_hashes()
            .map(|h| h.contains(&low_fee_tx_hash))
            .unwrap_or(false),
        "Low L1 fee transaction should never be published"
    );

    seq_task.graceful_shutdown();
}

/// Waits for asynchronous startup revalidation or pool maintenance to finish.
async fn wait_for_mempool_count(client: &TestClient, count: usize) {
    tokio::time::timeout(Duration::from_secs(5), async {
        while client.get_mempool_transaction_count().await.unwrap() != count {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("Timed out waiting for expected mempool contents");
}

/// Shutdown snapshots retain pending and queued transactions, including only the current
/// replacement. Mined and explicitly removed transactions must never reappear.
#[tokio::test(flavor = "multi_thread")]
async fn test_mempool_restored_after_restart() {
    let db_dir = tempdir_with_children(&["DA", "sequencer"]);
    let da_db_dir = db_dir.path().join("DA");
    let sequencer_db_dir = db_dir.path().join("sequencer");
    let addr = Address::from_str("0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266").unwrap();
    let (seq_task, client) = initialize_test(sequencer_db_dir.clone(), da_db_dir.clone()).await;

    let mined = *client
        .send_eth(addr, None, None, Some(0), 1)
        .await
        .unwrap()
        .tx_hash();
    client.send_publish_batch_request().await;
    wait_for_l2_block(&client, 1, None).await;
    wait_for_mempool_count(&client, 0).await;
    let pending = *client
        .send_eth(addr, None, None, Some(1), 1)
        .await
        .unwrap()
        .tx_hash();
    let removed = *client
        .send_eth(addr, None, None, Some(11), 1)
        .await
        .unwrap()
        .tx_hash();
    let rpc = HttpClientBuilder::default()
        .build(format!("http://{}", client.rpc_addr))
        .unwrap();
    assert_eq!(
        rpc.txpool_remove_txs_by_hash(vec![removed]).await.unwrap(),
        vec![removed]
    );
    let replaced = *client
        .send_eth(addr, None, None, Some(10), 1)
        .await
        .unwrap()
        .tx_hash();
    let queued = *client
        .send_eth(addr, Some(20), Some(MAX_FEE_PER_GAS * 2), Some(10), 1)
        .await
        .unwrap()
        .tx_hash();
    assert!(!client.is_transaction_in_mempool(replaced).await.unwrap());
    assert_eq!(client.get_mempool_transaction_count().await.unwrap(), 2);
    assert!(
        !sequencer_db_dir.join("mempool.rlp").exists(),
        "No per-transaction disk writes"
    );
    seq_task.graceful_shutdown();

    let copy_dir = db_dir.path().join("sequencer_copy");
    copy_db_dir_recursive(&sequencer_db_dir, &copy_dir).unwrap();
    let (seq_task, client) = initialize_test(copy_dir.clone(), da_db_dir.clone()).await;
    wait_for_mempool_count(&client, 2).await;
    for hash in [pending, queued] {
        assert!(client.is_transaction_in_mempool(hash).await.unwrap());
    }
    for hash in [mined, removed, replaced] {
        assert!(!client.is_transaction_in_mempool(hash).await.unwrap());
    }

    client.send_publish_batch_request().await;
    wait_for_l2_block(&client, 2, None).await;
    // Block production starts only after restoration has finished.
    assert!(
        !copy_dir.join("mempool.rlp").exists(),
        "Restored snapshots should be consumed"
    );
    let block = client
        .eth_get_block_by_number(Some(BlockNumberOrTag::Number(2)))
        .await;
    assert!(block.transactions.as_hashes().unwrap().contains(&pending));
    wait_for_mempool_count(&client, 1).await;
    let rpc = HttpClientBuilder::default()
        .build(format!("http://{}", client.rpc_addr))
        .unwrap();
    assert_eq!(
        rpc.txpool_remove_txs_by_hash(vec![queued]).await.unwrap(),
        vec![queued]
    );
    seq_task.graceful_shutdown();

    let empty_dir = db_dir.path().join("sequencer_empty");
    copy_db_dir_recursive(&copy_dir, &empty_dir).unwrap();
    let (seq_task, client) = initialize_test(empty_dir, da_db_dir).await;
    // The explicitly removed queued transaction must not come back.
    let fresh = *client
        .send_eth(addr, None, None, Some(2), 1)
        .await
        .unwrap()
        .tx_hash();
    assert_eq!(client.get_mempool_transaction_count().await.unwrap(), 1);
    assert!(client.is_transaction_in_mempool(fresh).await.unwrap());
    seq_task.graceful_shutdown();
}

/// An old snapshot must be revalidated against the current chain, dropping stale nonces while
/// retaining valid queued transactions.
#[tokio::test(flavor = "multi_thread")]
async fn test_mempool_snapshot_revalidation() {
    let db_dir = tempdir_with_children(&["DA", "sequencer"]);
    let da_db_dir = db_dir.path().join("DA");
    let sequencer_db_dir = db_dir.path().join("sequencer");
    let addr = Address::from_str("0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266").unwrap();
    let (seq_task, client) = initialize_test(sequencer_db_dir.clone(), da_db_dir.clone()).await;
    // Commit the initial DA header before restarting; the mock proof provider retains this ledger.
    client.send_publish_batch_request().await;
    wait_for_l2_block(&client, 1, None).await;
    let stale = *client
        .send_eth(addr, None, None, Some(0), 1)
        .await
        .unwrap()
        .tx_hash();
    let queued = *client
        .send_eth(addr, None, None, Some(10), 1)
        .await
        .unwrap()
        .tx_hash();
    seq_task.graceful_shutdown();
    let original_snapshot = std::fs::read(sequencer_db_dir.join("mempool.rlp")).unwrap();

    let copy_dir = db_dir.path().join("sequencer_copy");
    copy_db_dir_recursive(&sequencer_db_dir, &copy_dir).unwrap();
    let (seq_task, client) = initialize_test(copy_dir.clone(), da_db_dir.clone()).await;
    wait_for_mempool_count(&client, 2).await;
    client.send_publish_batch_request().await;
    wait_for_l2_block(&client, 2, None).await;
    wait_for_mempool_count(&client, 1).await;
    seq_task.graceful_shutdown();

    let stale_dir = db_dir.path().join("sequencer_stale");
    copy_db_dir_recursive(&copy_dir, &stale_dir).unwrap();
    std::fs::write(stale_dir.join("mempool.rlp"), original_snapshot).unwrap();
    let (seq_task, client) = initialize_test(stale_dir, da_db_dir).await;
    // Transactions are restored in nonce order, so the stale one has been processed by now.
    wait_for_mempool_count(&client, 1).await;
    assert!(!client.is_transaction_in_mempool(stale).await.unwrap());
    assert!(client.is_transaction_in_mempool(queued).await.unwrap());
    seq_task.graceful_shutdown();
}

/// A corrupt snapshot is best-effort recovery data and must not prevent node startup.
#[tokio::test(flavor = "multi_thread")]
async fn test_mempool_corrupt_snapshot() {
    let db_dir = tempdir_with_children(&["DA", "sequencer"]);
    let da_db_dir = db_dir.path().join("DA");
    let sequencer_db_dir = db_dir.path().join("sequencer");
    let (seq_task, _) = initialize_test(sequencer_db_dir.clone(), da_db_dir.clone()).await;
    seq_task.graceful_shutdown();
    let corrupt_dir = db_dir.path().join("sequencer_corrupt");
    copy_db_dir_recursive(&sequencer_db_dir, &corrupt_dir).unwrap();
    // An RLP list declaring more bytes than are present.
    std::fs::write(corrupt_dir.join("mempool.rlp"), [0xf8, 0xff]).unwrap();
    let (seq_task, client) = initialize_test(corrupt_dir.clone(), da_db_dir).await;
    let _ = client
        .send_eth(client.from_addr, None, None, Some(10), 1)
        .await
        .unwrap();
    assert_eq!(client.get_mempool_transaction_count().await.unwrap(), 1);
    seq_task.graceful_shutdown();
    let bytes = std::fs::read(corrupt_dir.join("mempool.rlp")).unwrap();
    let transactions: Vec<reth_ethereum_primitives::TransactionSigned> =
        alloy_rlp::decode_exact(bytes).unwrap();
    assert_eq!(
        transactions.len(),
        1,
        "Shutdown should replace the corrupt snapshot"
    );
}

/// Test that stale transactions are evicted from mempool after max lifetime
#[tokio::test(flavor = "multi_thread")]
async fn test_stale_tx_eviction() {
    let db_dir = tempdir_with_children(&["DA", "sequencer", "full-node"]);
    let da_db_dir = db_dir.path().join("DA").to_path_buf();
    let sequencer_db_dir = db_dir.path().join("sequencer").to_path_buf();

    // Create a custom sequencer config with short max_tx_lifetime
    let (seq_port_tx, seq_port_rx) = tokio::sync::oneshot::channel();

    let rollup_config = create_default_rollup_config(
        true,
        &sequencer_db_dir,
        &da_db_dir,
        NodeMode::SequencerNode,
        None,
    );

    // Configure sequencer with a very short transaction lifetime (2 seconds)
    let mut sequencer_config = SequencerConfig::default();
    sequencer_config
        .mempool_conf
        .maintenance
        .max_tx_lifetime_secs = 2;

    let seq_task = start_rollup(
        seq_port_tx,
        GenesisPaths::from_dir(TEST_DATA_GENESIS_PATH),
        None,
        None,
        rollup_config,
        Some(sequencer_config.clone()),
        None,
        false,
    )
    .await;

    let seq_port = seq_port_rx.await.unwrap();
    let test_client = make_test_client(seq_port).await.unwrap();

    test_client.send_publish_batch_request().await;
    wait_for_l2_block(&test_client, 1, None).await;

    let addr = Address::from_str("0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266").unwrap();

    // Send transactions with FUTURE nonces that won't be included in blocks
    // These will sit in mempool and become stale
    let tx1 = test_client
        .send_eth(addr, None, None, Some(10), 1_000_000_000u128) // Future nonce
        .await
        .unwrap();
    let tx2 = test_client
        .send_eth(addr, None, None, Some(11), 2_000_000_000u128) // Future nonce
        .await
        .unwrap();
    let tx3 = test_client
        .send_eth(addr, None, None, Some(12), 3_000_000_000u128) // Future nonce
        .await
        .unwrap();

    let tx1_hash = *tx1.tx_hash();
    let tx2_hash = *tx2.tx_hash();
    let tx3_hash = *tx3.tx_hash();

    assert_eq!(
        test_client.get_mempool_transaction_count().await.unwrap(),
        3,
        "Should have 3 transactions in mempool initially"
    );
    assert!(
        test_client
            .is_transaction_in_mempool(tx1_hash)
            .await
            .unwrap(),
        "TX1 should be in mempool initially"
    );
    assert!(
        test_client
            .is_transaction_in_mempool(tx2_hash)
            .await
            .unwrap(),
        "TX2 should be in mempool initially"
    );
    assert!(
        test_client
            .is_transaction_in_mempool(tx3_hash)
            .await
            .unwrap(),
        "TX3 should be in mempool initially"
    );

    seq_task.graceful_shutdown();
    let restored_dir = db_dir.path().join("sequencer_restored");
    copy_db_dir_recursive(&sequencer_db_dir, &restored_dir).unwrap();
    let (seq_port_tx, seq_port_rx) = tokio::sync::oneshot::channel();
    let rollup_config = create_default_rollup_config(
        true,
        &restored_dir,
        &da_db_dir,
        NodeMode::SequencerNode,
        None,
    );
    let seq_task = start_rollup(
        seq_port_tx,
        GenesisPaths::from_dir(TEST_DATA_GENESIS_PATH),
        None,
        None,
        rollup_config,
        Some(sequencer_config),
        None,
        false,
    )
    .await;
    let test_client = make_test_client(seq_port_rx.await.unwrap()).await.unwrap();
    wait_for_mempool_count(&test_client, 3).await;

    // Wait for transactions to become stale
    // We set max_tx_lifetime to 2 seconds, so wait 3 seconds to ensure they're stale
    tokio::time::sleep(Duration::from_secs(3)).await;

    // Trigger maintenance by publishing an empty block
    // The future nonce transactions won't be included, but maintenance should evict them as stale
    test_client.send_publish_batch_request().await;
    wait_for_l2_block(&test_client, 2, None).await;

    // Wait a bit for maintenance task to process
    tokio::time::sleep(Duration::from_secs(1)).await;

    // Check block to verify transactions were NOT included
    let block = test_client
        .eth_get_block_by_number(Some(BlockNumberOrTag::Latest))
        .await;
    let block_transactions = block.transactions.hashes().collect::<Vec<_>>();

    // Future nonce transactions should NOT be in the block
    assert!(
        !block_transactions.contains(&tx1_hash),
        "TX1 with future nonce should NOT be in block"
    );
    assert!(
        !block_transactions.contains(&tx2_hash),
        "TX2 with future nonce should NOT be in block"
    );
    assert!(
        !block_transactions.contains(&tx3_hash),
        "TX3 with future nonce should NOT be in block"
    );

    // Check that stale transactions were evicted from mempool
    assert!(
        !test_client
            .is_transaction_in_mempool(tx1_hash)
            .await
            .unwrap(),
        "TX1 should be evicted from mempool due to staleness"
    );
    assert!(
        !test_client
            .is_transaction_in_mempool(tx2_hash)
            .await
            .unwrap(),
        "TX2 should be evicted from mempool due to staleness"
    );
    assert!(
        !test_client
            .is_transaction_in_mempool(tx3_hash)
            .await
            .unwrap(),
        "TX3 should be evicted from mempool due to staleness"
    );

    let mempool_count = test_client.get_mempool_transaction_count().await.unwrap();
    assert_eq!(
        mempool_count, 0,
        "All stale transactions should be evicted, but found {mempool_count} transactions"
    );

    seq_task.graceful_shutdown();
}

/// The mempool reserves the Citrea L1 fee at admission: a transaction whose sender can cover the
/// L2 cost but would be left without enough balance for the L1 fee is rejected, while an
/// otherwise-identical transaction that keeps enough headroom is admitted.
#[tokio::test(flavor = "multi_thread")]
async fn test_mempool_reserves_l1_fee_at_admission() {
    let db_dir = tempdir_with_children(&["DA", "sequencer", "full-node"]);
    let da_db_dir = db_dir.path().join("DA").to_path_buf();
    let sequencer_db_dir = db_dir.path().join("sequencer").to_path_buf();
    let (seq_task, test_client) = initialize_test(sequencer_db_dir, da_db_dir).await;

    // Produce one block so the latest committed block carries a real (non-zero) L1 fee rate;
    // the admission check prices the L1 fee against the latest block's rate.
    test_client.send_publish_batch_request().await;
    wait_for_l2_block(&test_client, 1, None).await;

    let from_addr = Address::from_str("0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266").unwrap();
    let to_addr = Address::from([0x22u8; 20]);

    let balance = test_client.eth_get_balance(from_addr, None).await.unwrap();

    // `send_eth` reserves `SEND_ETH_GAS * MAX_FEE_PER_GAS + value` for the L2 cost (this is what
    // reth checks against the balance). Sizing `value` against that reservation controls exactly
    // how much balance is left over for the L1 fee.
    let l2_reserved = U256::from(SEND_ETH_GAS) * U256::from(MAX_FEE_PER_GAS);

    // Leave exactly 1 wei over the L2 reservation — not enough for any positive L1 fee, so the
    // transaction must be rejected at admission.
    let value_reject = u128::try_from(balance - l2_reserved - U256::from(1u64)).unwrap();
    let res = test_client
        .send_eth(to_addr, None, None, Some(0), value_reject)
        .await;
    assert!(
        res.is_err(),
        "transaction leaving no balance for the L1 fee must be rejected at admission"
    );

    // The same transaction shape, but leaving ample headroom (0.001 cBTC) over the L2 reservation,
    // comfortably covers the L1 fee and is admitted.
    let headroom = 1_000_000_000_000_000u128; // 1e15 wei, far above any L1 fee
    let value_ok = u128::try_from(balance - l2_reserved - U256::from(headroom)).unwrap();
    let res = test_client
        .send_eth(to_addr, None, None, Some(0), value_ok)
        .await;
    assert!(
        res.is_ok(),
        "transaction with enough balance for the L1 fee must be admitted: {res:?}"
    );

    seq_task.graceful_shutdown();
}
