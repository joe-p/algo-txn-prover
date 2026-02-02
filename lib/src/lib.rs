use algod_client::models::{Block, SignedTxnInBlock};
use algokit_transact::{AlgorandMsgpack, Transaction};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, VecDeque};

const HASH_SIZE: usize = 32;

/// Domain separators for Algorand hashing (from protocol/hash.go)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HashId {
    Message,                          // "MX" - generic message
    MerkleArrayNode,                  // "MA" - internal merkle nodes
    TxnMerkleLeaf,                    // "TL" - transaction merkle leaves
    SignedTxnInBlock,                 // "STIB" - signed transaction in block
    MerkleVectorCommitmentBottomLeaf, // "MB" - padding for vector commitments
}

impl HashId {
    pub const fn as_bytes(&self) -> &'static [u8] {
        match self {
            HashId::Message => b"MX",
            HashId::MerkleArrayNode => b"MA",
            HashId::TxnMerkleLeaf => b"TL",
            HashId::SignedTxnInBlock => b"STIB",
            HashId::MerkleVectorCommitmentBottomLeaf => b"MB",
        }
    }

    /// Compute SHA-256 hash with this domain separator prefix
    pub fn hash(&self, data: &[u8]) -> Vec<u8> {
        let mut hasher = Sha256::new();
        hasher.update(self.as_bytes());
        hasher.update(data);
        hasher.finalize().to_vec()
    }
}

/// Compute SHA-256 hash without domain separator
fn sha256(data: &[u8]) -> Vec<u8> {
    Sha256::digest(data).to_vec()
}

#[derive(Debug, Clone, PartialEq)]
pub enum MerkleError {
    RootMismatch,
    ProvingZeroCommitment,
    NonEmptyProofForEmptyElements,
    PosOutOfBound,
    Generic(String),
}

impl std::fmt::Display for MerkleError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            MerkleError::RootMismatch => write!(f, "root mismatch"),
            MerkleError::ProvingZeroCommitment => write!(f, "proving in zero-length commitment"),
            MerkleError::NonEmptyProofForEmptyElements => {
                write!(f, "non-empty proof for empty set of elements")
            }
            MerkleError::PosOutOfBound => write!(f, "pos out of bound"),
            MerkleError::Generic(msg) => write!(f, "{}", msg),
        }
    }
}

impl std::error::Error for MerkleError {}

pub type Layer = Vec<Vec<u8>>;

/// A Merkle tree for generating proofs of membership.
#[derive(Debug)]
pub struct Tree {
    levels: Vec<Layer>,
    num_of_elements: u64,
    is_vector_commitment: bool,
    leaf_hash_id: HashId,
}

impl Tree {
    /// Build a tree from pre-hashed leaves
    pub fn from_leaves(leaves: Vec<Vec<u8>>, leaf_hash_id: HashId) -> Self {
        let num_of_elements = leaves.len() as u64;
        let mut tree = Self {
            levels: Vec::new(),
            num_of_elements,
            is_vector_commitment: false,
            leaf_hash_id,
        };
        tree.build_layers(leaves);
        tree
    }

    /// Build a tree by hashing elements with the leaf hash ID
    pub fn from_elements(elements: &[Vec<u8>], leaf_hash_id: HashId) -> Self {
        let leaves = elements.iter().map(|e| leaf_hash_id.hash(e)).collect();
        Self::from_leaves(leaves, leaf_hash_id)
    }

    /// Build a vector commitment tree from pre-hashed leaves
    pub fn vector_commitment_from_leaves(
        leaves: Vec<Vec<u8>>,
        original_count: usize,
        leaf_hash_id: HashId,
    ) -> Self {
        let mut tree = Self::from_leaves(leaves, leaf_hash_id);
        tree.is_vector_commitment = true;
        tree.num_of_elements = original_count as u64;
        tree
    }

    pub fn root(&self) -> Vec<u8> {
        self.levels
            .last()
            .and_then(|l| l.first())
            .cloned()
            .unwrap_or_default()
    }

    pub fn prove(&self, idx: u64) -> Result<Proof, MerkleError> {
        if self.num_of_elements == 0 {
            return Err(MerkleError::ProvingZeroCommitment);
        }
        if idx >= self.num_of_elements {
            return Err(MerkleError::PosOutOfBound);
        }

        let tree_depth = self.depth();
        let pos = if self.is_vector_commitment {
            bit_reverse(idx, tree_depth)
        } else {
            idx
        };

        let mut pl = vec![LayerItem {
            pos,
            hash: self.levels[0][pos as usize].clone(),
        }];
        let mut path = Vec::new();

        for level in 0..tree_depth as usize {
            pl = self.layer_up(&pl, level, &mut path)?;
        }

        Ok(Proof {
            path,
            tree_depth,
            leaf_hash_id: self.leaf_hash_id,
        })
    }

    fn depth(&self) -> u8 {
        self.levels.len().saturating_sub(1) as u8
    }

    fn build_layers(&mut self, leaves: Vec<Vec<u8>>) {
        if leaves.is_empty() {
            return;
        }
        self.levels = vec![leaves];
        while self.levels.last().map_or_else(|| false, |l| l.len() > 1) {
            self.build_next_layer();
        }
    }

    fn build_next_layer(&mut self) {
        let current = self.levels.last().unwrap();
        let zero_hash = vec![0u8; HASH_SIZE];

        let new_layer: Vec<Vec<u8>> = current
            .chunks(2)
            .map(|pair| {
                let left = &pair[0];
                let right = pair.get(1).unwrap_or(&zero_hash);
                hash_pair(left, right)
            })
            .collect();

        self.levels.push(new_layer);
    }

    fn layer_up(
        &self,
        pl: &[LayerItem],
        level: usize,
        path: &mut Vec<Vec<u8>>,
    ) -> Result<Vec<LayerItem>, MerkleError> {
        compute_parent_layer(pl, |sibling_pos| {
            let hash = self.levels[level][sibling_pos as usize].clone();
            path.push(hash.clone());
            Ok(hash)
        })
    }
}

/// A Merkle proof for verifying membership.
pub struct Proof {
    pub path: Vec<Vec<u8>>,
    pub tree_depth: u8,
    pub leaf_hash_id: HashId,
}

impl Proof {
    /// Verify elements against a root hash
    pub fn verify(&self, root: &[u8], elems: &HashMap<u64, Vec<u8>>) -> Result<(), MerkleError> {
        if elems.is_empty() {
            return if self.path.is_empty() {
                Ok(())
            } else {
                Err(MerkleError::NonEmptyProofForEmptyElements)
            };
        }

        let hashed = self.hash_elements(elems)?;
        let pl = to_partial_layer(&hashed);
        self.verify_path(root, pl)
    }

    /// Verify vector commitment elements against a root hash
    pub fn verify_vector_commitment(
        &self,
        root: &[u8],
        elems: &HashMap<u64, Vec<u8>>,
    ) -> Result<(), MerkleError> {
        let converted: HashMap<u64, Vec<u8>> = elems
            .iter()
            .map(|(&idx, data)| (bit_reverse(idx, self.tree_depth), data.clone()))
            .collect();
        self.verify(root, &converted)
    }

    fn hash_elements(
        &self,
        elems: &HashMap<u64, Vec<u8>>,
    ) -> Result<HashMap<u64, Vec<u8>>, MerkleError> {
        let max_pos = 1u64 << self.tree_depth;
        elems
            .iter()
            .map(|(&pos, data)| {
                if pos >= max_pos && self.tree_depth > 0 {
                    Err(MerkleError::PosOutOfBound)
                } else {
                    Ok((pos, self.leaf_hash_id.hash(data)))
                }
            })
            .collect()
    }

    fn verify_path(&self, root: &[u8], mut pl: Vec<LayerItem>) -> Result<(), MerkleError> {
        let mut hints: VecDeque<_> = self.path.iter().cloned().collect();

        while !hints.is_empty() || pl.len() > 1 {
            pl = compute_parent_layer(&pl, |_| {
                hints
                    .pop_front()
                    .ok_or_else(|| MerkleError::Generic("insufficient hints".into()))
            })?;
        }

        match pl.first() {
            Some(item) if item.pos == 0 && item.hash == root => Ok(()),
            _ => Err(MerkleError::RootMismatch),
        }
    }
}

/// Transaction merkle element combining transaction ID and SignedTxnInBlock hash.
pub struct TxnMerkleElem {
    pub txn: Transaction,
    pub stib: SignedTxnInBlock,
}

impl TxnMerkleElem {
    /// Extract transaction merkle elements from a block, restoring stripped fields.
    pub fn from_block(block: &Block) -> Vec<Self> {
        let txns = block.transactions.as_ref();
        txns.map(|txns| {
            txns.iter()
                .map(|stib| {
                    let mut txn = stib.signed_transaction.transaction.clone();
                    let header = txn.header_mut();

                    if stib.has_genesis_id == Some(true) {
                        header.genesis_id = block.genesis_id.clone();
                    }
                    // Modern protocols always require genesis_hash
                    if let Some(gh) = &block.genesis_hash {
                        header.genesis_hash = gh.clone().try_into().ok();
                    }

                    Self {
                        txn,
                        stib: stib.clone(),
                    }
                })
                .collect()
        })
        .unwrap_or_default()
    }

    /// Raw leaf bytes: transaction_id || stib_hash
    pub fn raw_leaf(&self) -> Vec<u8> {
        let txn_id = sha256(&self.txn.encode().expect("encode txn"));
        let stib_hash =
            HashId::SignedTxnInBlock.hash(&self.stib.encode_raw().expect("encode stib"));

        let mut result = Vec::with_capacity(txn_id.len() + stib_hash.len());
        result.extend_from_slice(&txn_id);
        result.extend_from_slice(&stib_hash);
        result
    }

    /// Hash of this merkle element (with TL prefix)
    pub fn hash(&self) -> Vec<u8> {
        HashId::TxnMerkleLeaf.hash(&self.raw_leaf())
    }
}

/// Build a transaction merkle tree vector commitment from a block.
pub fn txn_merkle_tree(block: &Block) -> Tree {
    let elems = TxnMerkleElem::from_block(block);
    let num_txns = elems.len();

    let bottom_hash = HashId::MerkleVectorCommitmentBottomLeaf.hash(&[]);

    // Special case: 0 or 1 elements use paddedLen=1
    if num_txns <= 1 {
        let leaf = if num_txns == 0 {
            bottom_hash
        } else {
            elems[0].hash()
        };
        return Tree::vector_commitment_from_leaves(vec![leaf], num_txns, HashId::TxnMerkleLeaf);
    }

    // Calculate tree dimensions
    let path_len = 64 - (num_txns as u64 - 1).leading_zeros() as u8;
    let padded_len = 1usize << path_len;

    // Build leaves with bit-reversed positions
    let leaves: Vec<Vec<u8>> = (0..padded_len)
        .map(|i| {
            let original_idx = bit_reverse(i as u64, path_len) as usize;
            if original_idx < num_txns {
                elems[original_idx].hash()
            } else {
                bottom_hash.clone()
            }
        })
        .collect();

    Tree::vector_commitment_from_leaves(leaves, num_txns, HashId::TxnMerkleLeaf)
}

// --- Internal helpers ---

#[derive(Clone)]
struct LayerItem {
    pos: u64,
    hash: Vec<u8>,
}

fn hash_pair(left: &[u8], right: &[u8]) -> Vec<u8> {
    let mut buf = vec![0u8; 2 * HASH_SIZE];
    buf[..left.len()].copy_from_slice(left);
    buf[HASH_SIZE..HASH_SIZE + right.len()].copy_from_slice(right);
    HashId::MerkleArrayNode.hash(&buf)
}

fn bit_reverse(idx: u64, depth: u8) -> u64 {
    if depth == 0 {
        idx
    } else {
        idx.reverse_bits() >> (64 - depth)
    }
}

fn to_partial_layer(elems: &HashMap<u64, Vec<u8>>) -> Vec<LayerItem> {
    let mut pl: Vec<_> = elems
        .iter()
        .map(|(&pos, hash)| LayerItem {
            pos,
            hash: hash.clone(),
        })
        .collect();
    pl.sort_by_key(|item| item.pos);
    pl
}

fn compute_parent_layer<F>(
    pl: &[LayerItem],
    mut get_sibling: F,
) -> Result<Vec<LayerItem>, MerkleError>
where
    F: FnMut(u64) -> Result<Vec<u8>, MerkleError>,
{
    let mut result = Vec::with_capacity(pl.len());
    let mut i = 0;

    while i < pl.len() {
        let item = &pl[i];
        let is_left = item.pos.is_multiple_of(2);
        let sibling_pos = if is_left { item.pos + 1 } else { item.pos - 1 };

        // Check if sibling is next in the partial layer
        let sibling_hash = if i + 1 < pl.len() && pl[i + 1].pos == sibling_pos {
            i += 1;
            pl[i].hash.clone()
        } else {
            get_sibling(sibling_pos)?
        };

        let (left, right) = if is_left {
            (&item.hash, &sibling_hash)
        } else {
            (&sibling_hash, &item.hash)
        };

        result.push(LayerItem {
            pos: item.pos / 2,
            hash: hash_pair(left, right),
        });

        i += 1;
    }

    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    use algod_client::AlgodClient;

    #[test]
    fn test_empty_tree() {
        let tree = Tree::from_elements(&[], HashId::Message);
        assert!(tree.root().is_empty());
    }

    #[test]
    fn test_single_element() {
        let tree = Tree::from_elements(&[vec![1, 2, 3]], HashId::Message);
        assert_eq!(tree.levels.len(), 1);
    }

    #[test]
    fn test_two_elements() {
        let tree = Tree::from_elements(&[vec![1, 2, 3], vec![4, 5, 6]], HashId::Message);
        assert_eq!(tree.levels.len(), 2);
        assert_eq!(tree.levels[0].len(), 2);
        assert_eq!(tree.levels[1].len(), 1);
    }

    #[test]
    fn test_three_elements() {
        let tree = Tree::from_elements(
            &[vec![1, 2, 3], vec![4, 5, 6], vec![7, 8, 9]],
            HashId::Message,
        );
        assert_eq!(tree.levels.len(), 3);
        assert_eq!(tree.levels[0].len(), 3);
        assert_eq!(tree.levels[1].len(), 2);
        assert_eq!(tree.levels[2].len(), 1);
    }

    #[test]
    fn test_proof_generation() {
        let tree = Tree::from_elements(&[vec![1, 2, 3], vec![4, 5, 6]], HashId::Message);
        let proof = tree.prove(0).unwrap();
        assert_eq!(proof.path.len(), 1);
    }

    fn hex_decode(hex: &str) -> Vec<u8> {
        (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect()
    }

    // KAT vectors from go-algorand merkle_test.go
    fn get_kat_tests() -> Vec<(&'static str, Vec<&'static str>)> {
        vec![
            (
                "5a7fb9d3fb8976d942feac36d762b8d0530476c022c297582123eca18ad8c7b8",
                vec!["d43c6748520a76f81fb8250aa9e1a656f073fff1e551562fad43e9fffb1ab88b"],
            ),
            (
                "c9bc24bd5fc8961a8721458fd93044871c9009fe4c66b9614744dd6e9216d93f",
                vec![
                    "27a9011335fc96dc095f348a6c9347d3c7cdd56c57c650297d87df95d13f770b",
                    "5878453e4d5bce024b4ee07f6c57186868f3410348f5a7d601c0d9ce1efed239",
                ],
            ),
            (
                "ad1828b8460ec541fdbeee2eb4f9d37cfad9da54c0c3a98b1eb20d24de9af6ce",
                vec![
                    "44b5606ae49d81bc7f3451c4ff803998a8fe0057e22d6367080e5a155b661008",
                    "70ce7df8bda42920f5e75ae788ee7b9809826a92701a4e0e490138380ea60f44",
                    "77b439e99f764a1f6749e669b1361fe3bb5ce41beac4b5cd55fe51aa9efe3c67",
                ],
            ),
            (
                "d78b0c411d1360bd6d49c755a60f9ada519942911411269637287bd0b5c19bab",
                vec![
                    "faae213dd72151728a24c36f9aa3e07efbe326c058f85f6822c1dc2175e09d99",
                    "29e90fcc4b1c9513bc155c018db796d07e97c7a5009bd7a5eed4281e93de9413",
                    "f93c340847344999651c1bd71949cb974c7cad7bd421ccc677670f686ae520cc",
                    "76a8ebfe26a3353c2702937191dd766215689e5a07bda60fffd48ecfc22084d4",
                ],
            ),
            (
                "f8744f4648d1974c38fca858873006126d93f1a150f0eb7da1072fef83e66341",
                vec![
                    "fc2d600b2e43457221e35fcf4275221f66d6ce250b8696879d7ce7a4974f975d",
                    "a3fa0c2e13151fd3c3d002a5450819ae7150a1172decad45e2aa93056ab245b6",
                    "eb0e437994a16b1c3b8dfee99b6e8630c7bbb12f88759eb774b4e3935c551106",
                    "3a44dce2fba3f26f0e0ae2c47483e8cb1d815f9d9981f030edc380d4efac4f57",
                    "52c4079055e96c3ef3114ca93188410e8a8a08aa7e53dfb2bb18c301756faf9e",
                ],
            ),
        ]
    }

    #[test]
    fn test_kat_vectors() {
        for (expected_root_hex, leaf_hashes_hex) in get_kat_tests() {
            let leaves: Vec<Vec<u8>> = leaf_hashes_hex.iter().map(|&h| hex_decode(h)).collect();
            let tree = Tree::from_elements(&leaves, HashId::Message);
            assert_eq!(tree.root(), hex_decode(expected_root_hex));
        }
    }

    async fn block_test(algod: AlgodClient, min_txns: usize, max_txns: usize) {
        let status = algod.get_status().await.unwrap();

        let mut round = status.last_round;
        let block = loop {
            match algod.get_block(round, None).await {
                Ok(resp) => {
                    let txn_count = resp.block.transactions.as_ref().map_or(0, |t| t.len());
                    if txn_count >= min_txns && txn_count <= max_txns {
                        println!("Using block {} with {} txns", round, txn_count);
                        break resp.block;
                    }

                    println!("Skipping block {} with {} txns", round, txn_count);
                }
                Err(e) => {
                    panic!("Failed to get block for round {} {:#?}", round, e);
                }
            }
            round -= 1;

            if round < status.last_round - 1000 {
                panic!("Could not find suitable block within 1000 rounds");
            }
        };

        let expected_root = block.transactions_root_sha256.clone().unwrap();
        let tree = txn_merkle_tree(&block);

        assert_eq!(tree.root(), expected_root, "Root mismatch");

        // Verify proofs for each transaction
        let txn_elems = TxnMerkleElem::from_block(&block);
        for (idx, elem) in txn_elems.iter().enumerate() {
            let proof = tree.prove(idx as u64).unwrap();
            let mut elems = HashMap::new();
            elems.insert(idx as u64, elem.raw_leaf());

            proof
                .verify_vector_commitment(&tree.root(), &elems)
                .unwrap_or_else(|e| panic!("Proof failed for txn {}: {:?}", idx, e));
        }
    }

    #[tokio::test]
    async fn test_e2e_0_tree() {
        block_test(AlgodClient::testnet(), 0, 0).await;
    }

    #[tokio::test]
    async fn test_e2e_1_tree() {
        block_test(AlgodClient::testnet(), 1, 1).await;
    }

    #[tokio::test]
    async fn test_e2e_3_tree() {
        block_test(AlgodClient::mainnet(), 3, usize::MAX).await;
        let algod = algod_client::AlgodClient::testnet();
        block_test(algod, 1, 1).await;
    }
}
