#![no_main]
sp1_zkvm::entrypoint!(main);

use algo_txn_prover_lib::txn_merkle_tree;
use algod_client::models::Block;

pub fn main() {
    let block_bytes = sp1_zkvm::io::read::<Vec<u8>>();
    let txn_idx = sp1_zkvm::io::read::<u64>();
    let sender = sp1_zkvm::io::read::<[u8; 32]>();

    let block = Block::from_msgpack(&block_bytes).unwrap();

    let txn = block
        .clone()
        .transactions
        .unwrap()
        .get(txn_idx as usize)
        .unwrap()
        .signed_transaction
        .transaction
        .clone();

    assert_eq!(txn.header().sender.0, sender);

    let block_root = block.clone().transactions_root_sha256.unwrap();

    let tree = txn_merkle_tree(&block);

    assert_eq!(tree.root(), block_root);

    sp1_zkvm::io::commit_slice(&tree.root());
    sp1_zkvm::io::commit_slice(&sender);
}
