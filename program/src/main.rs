#![no_main]
sp1_zkvm::entrypoint!(main);

use sha2::{Digest, Sha256};

fn extract_transaction(stxn_in_block: &[u8]) -> Vec<u8> {
    stxn_in_block.to_vec() // Placeholder: return the entire input for now
}

pub fn main() {
    let merkle_path = sp1_zkvm::io::read::<Vec<[u8; 32]>>();
    let txn_index = sp1_zkvm::io::read::<u64>();
    let stxn_in_block = sp1_zkvm::io::read_vec();

    let txn = extract_transaction(&stxn_in_block);

    let txn_id_sha256 = {
        let mut hasher = Sha256::new();
        hasher.update(&txn); // msgpack encoded Transaction
        hasher.finalize()
    };

    let stib_hash = {
        let mut hasher = Sha256::new();
        hasher.update(b"SignedTxnInBlock"); // protocol.SignedTxnInBlock prefix
        hasher.update(&stxn_in_block);
        hasher.finalize()
    };

    let leaf = {
        let mut hasher = Sha256::new();
        hasher.update(b"TL"); // protocol.TxnMerkleLeaf
        hasher.update(txn_id_sha256);
        hasher.update(stib_hash);
        hasher.finalize()
    };

    let mut current_hash = leaf.to_vec();
    let mut current_pos = txn_index;

    for sibling in merkle_path.iter() {
        let mut hasher = Sha256::new();
        hasher.update(b"MA"); // protocol.MerkleArrayNode for internal nodes

        if current_pos.is_multiple_of(2) {
            // Current is left child
            hasher.update(&current_hash);
            hasher.update(sibling);
        } else {
            hasher.update(sibling);
            hasher.update(&current_hash);
        }

        current_hash = hasher.finalize().to_vec();
        current_pos /= 2;
    }

    sp1_zkvm::io::commit_slice(&current_hash);
    sp1_zkvm::io::commit_slice(&stxn_in_block);
}
