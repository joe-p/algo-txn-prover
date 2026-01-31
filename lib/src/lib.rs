use sha2::{Digest, Sha256};
use std::collections::HashMap;

// Placeholder types - to be implemented properly later
pub struct Block {
    pub transactions: Vec<Transaction>,
}

#[derive(Clone)]
pub struct Transaction {
    pub data: Vec<u8>,
}

// Merkle tree errors
#[derive(Debug, Clone, PartialEq)]
pub enum MerkleError {
    RootMismatch,
    ProvingZeroCommitment,
    ProofIsNil,
    NonEmptyProofForEmptyElements,
    PosOutOfBound,
    Generic(String),
}

impl std::fmt::Display for MerkleError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            MerkleError::RootMismatch => write!(f, "root mismatch"),
            MerkleError::ProvingZeroCommitment => write!(f, "proving in zero-length commitment"),
            MerkleError::ProofIsNil => write!(f, "proof should not be nil"),
            MerkleError::NonEmptyProofForEmptyElements => {
                write!(f, "non-empty proof for empty set of elements")
            }
            MerkleError::PosOutOfBound => write!(f, "pos out of bound"),
            MerkleError::Generic(msg) => write!(f, "{}", msg),
        }
    }
}

impl std::error::Error for MerkleError {}

// Layer is a layer of nodes in the Merkle tree
pub type Layer = Vec<Vec<u8>>;

// Tree is a Merkle tree
pub struct Tree {
    pub levels: Vec<Layer>,
    pub num_of_elements: u64,
    pub is_vector_commitment: bool,
}

impl Tree {
    fn top_layer(&self) -> &Layer {
        &self.levels[self.levels.len() - 1]
    }

    /// Root returns the root hash of the tree.
    /// In case the tree is empty, the return value is an empty digest.
    pub fn root(&self) -> Vec<u8> {
        if self.levels.is_empty() {
            return Vec::new();
        }
        self.top_layer()[0].clone()
    }

    /// Prove constructs a proof for a leaf in a specific position.
    pub fn prove(&self, idx: u64) -> Result<Proof, MerkleError> {
        if self.num_of_elements == 0 {
            return Err(MerkleError::ProvingZeroCommitment);
        }

        if idx >= self.num_of_elements {
            return Err(MerkleError::Generic(format!(
                "idx {} >= num_of_elements {}: {}",
                idx,
                self.num_of_elements,
                MerkleError::PosOutOfBound
            )));
        }

        let mut idxs = vec![idx];

        if self.is_vector_commitment {
            let tree_depth = (self.levels.len() - 1) as u8;
            idxs = convert_leaves_indexes(&idxs, tree_depth)?;
        }

        self.create_proof(&idxs)
    }

    fn create_proof(&self, idxs: &[u64]) -> Result<Proof, MerkleError> {
        let mut pl: Vec<LayerItem> = idxs
            .iter()
            .map(|&pos| LayerItem {
                pos,
                hash: self.levels[0][pos as usize].clone(),
            })
            .collect();

        pl.sort_by(|a, b| a.pos.cmp(&b.pos));
        let mut path: Vec<Vec<u8>> = Vec::new();

        for level in 0..(self.levels.len() - 1) {
            pl = partial_layer_up(&pl, level, &self.levels, &mut path)?;
        }

        if pl.len() != 1 {
            return Err(MerkleError::Generic(format!(
                "internal error: partial Layer produced {} hashes",
                pl.len()
            )));
        }

        Ok(Proof {
            path,
            tree_depth: (self.levels.len() - 1) as u8,
        })
    }

    fn build_layers(&mut self, leaves: Layer) {
        if leaves.is_empty() {
            return;
        }
        self.levels = vec![leaves];
        while self.top_layer().len() > 1 {
            self.build_next_layer();
        }
    }

    fn build_next_layer(&mut self) {
        let l = self.top_layer();
        let n = l.len();
        let mut new_layer = Vec::with_capacity(n.div_ceil(2));

        for i in (0..n).step_by(2) {
            let left = &l[i];
            let right = if i + 1 < n { &l[i + 1] } else { &l[i] };

            let combined = [left.as_slice(), right.as_slice()].concat();
            new_layer.push(sha256_hash(&combined));
        }

        self.levels.push(new_layer);
    }
}

// LayerItem represents a node in a layer
#[derive(Clone)]
struct LayerItem {
    pos: u64,
    hash: Vec<u8>,
}

// Proof represents a Merkle proof
pub struct Proof {
    pub path: Vec<Vec<u8>>,
    pub tree_depth: u8,
}

// Block methods
impl Block {
    fn serialize_transactions(&self) -> Vec<Vec<u8>> {
        self.transactions.iter().map(|tx| tx.data.clone()).collect()
    }

    /// TxnMerkleTree returns a cryptographic commitment to the transactions in the
    /// block, along with their ApplyData, as a Merkle tree using SHA-256.
    pub fn txn_merkle_tree(&self) -> Result<Tree, MerkleError> {
        build(&self.serialize_transactions())
    }

    /// TxnMerkleTreeVectorCommitment returns a cryptographic commitment to the transactions in the
    /// block, along with their ApplyData, as a Merkle tree vector commitment, using SHA-256.
    pub fn txn_merkle_tree_vector_commitment(&self) -> Result<Tree, MerkleError> {
        build_vector_commitment_tree(&self.serialize_transactions())
    }
}

/// BuildVectorCommitmentTree constructs a Merkle tree given an array.
/// The tree returned from this function can function as a vector commitment which has position binding property.
pub fn build_vector_commitment_tree(elements: &[Vec<u8>]) -> Result<Tree, MerkleError> {
    let vc_elements = generate_vector_commitment_elements(elements);
    let mut t = build(&vc_elements)?;
    t.is_vector_commitment = true;
    t.num_of_elements = elements.len() as u64;
    Ok(t)
}

/// Build constructs a Merkle tree given an array of byte vectors.
pub fn build(elements: &[Vec<u8>]) -> Result<Tree, MerkleError> {
    let arraylen = elements.len();
    let leaves: Layer = elements.iter().map(|e| sha256_hash(e)).collect();

    let mut tree = Tree {
        levels: Vec::new(),
        num_of_elements: arraylen as u64,
        is_vector_commitment: false,
    };

    tree.build_layers(leaves);
    Ok(tree)
}

// Generate vector commitment elements by extending to power of 2
fn generate_vector_commitment_elements(elements: &[Vec<u8>]) -> Vec<Vec<u8>> {
    let len = elements.len();
    if len == 0 {
        return Vec::new();
    }

    // Round up to next power of 2
    let mut n = len as u64;
    n -= 1;
    n |= n >> 1;
    n |= n >> 2;
    n |= n >> 4;
    n |= n >> 8;
    n |= n >> 16;
    n |= n >> 32;
    n += 1;

    let mut result = elements.to_vec();
    // Pad with empty vectors to reach power of 2
    result.resize(n as usize, Vec::new());
    result
}

/// VerifyVectorCommitment verifies a vector commitment proof against a given root.
pub fn verify_vector_commitment(
    root: &[u8],
    elems: &HashMap<u64, Vec<u8>>,
    proof: &Proof,
) -> Result<(), MerkleError> {
    if proof.path.is_empty() && !elems.is_empty() {
        return Err(MerkleError::ProofIsNil);
    }

    let msb_indexed_elements = convert_indexes(elems, proof.tree_depth)?;
    verify(root, &msb_indexed_elements, proof)
}

/// Verify ensures that the positions in elems correspond to the respective hashes
/// in a tree with the given root hash.
pub fn verify(
    root: &[u8],
    elems: &HashMap<u64, Vec<u8>>,
    proof: &Proof,
) -> Result<(), MerkleError> {
    if proof.path.is_empty() && !elems.is_empty() {
        return Err(MerkleError::ProofIsNil);
    }

    if elems.is_empty() {
        if !proof.path.is_empty() {
            return Err(MerkleError::NonEmptyProofForEmptyElements);
        }
        return Ok(());
    }

    let hashed_leaves = hash_leaves(elems, proof.tree_depth)?;
    let pl = build_first_partial_layer(&hashed_leaves);
    verify_path(root, proof, &pl)
}

fn verify_path(root: &[u8], proof: &Proof, pl: &[LayerItem]) -> Result<(), MerkleError> {
    let mut hints = proof.path.clone();
    let mut pl = pl.to_vec();
    let mut level: usize = 0;

    while !hints.is_empty() || pl.len() > 1 {
        pl = verify_partial_layer_up(&pl, level, &mut hints)?;
        level += 1;
    }

    inspect_root(root, &pl)
}

// For verification, we consume from the proof path when sibling is not in partial layer
fn verify_partial_layer_up(
    pl: &[LayerItem],
    _tree_level: usize,
    hints: &mut Vec<Vec<u8>>,
) -> Result<Vec<LayerItem>, MerkleError> {
    let mut new_pl: Vec<LayerItem> = Vec::with_capacity(pl.len());
    let mut i = 0;

    while i < pl.len() {
        let item = &pl[i];
        let sibling_pos = if item.pos.is_multiple_of(2) {
            item.pos + 1
        } else {
            item.pos - 1
        };

        // Check if sibling is in the current partial layer
        let sibling_in_pl = i + 1 < pl.len() && pl[i + 1].pos == sibling_pos;

        let sibling_hash = if sibling_in_pl {
            i += 1;
            pl[i].hash.clone()
        } else {
            // Get sibling from proof path
            if hints.is_empty() {
                return Err(MerkleError::Generic("insufficient hints".to_string()));
            }
            hints.remove(0)
        };

        let (left, right) = if item.pos.is_multiple_of(2) {
            (&item.hash, &sibling_hash)
        } else {
            (&sibling_hash, &item.hash)
        };

        let combined = [left.as_slice(), right.as_slice()].concat();

        new_pl.push(LayerItem {
            pos: item.pos / 2,
            hash: sha256_hash(&combined),
        });

        i += 1;
    }

    Ok(new_pl)
}

fn hash_leaves(
    elems: &HashMap<u64, Vec<u8>>,
    tree_depth: u8,
) -> Result<HashMap<u64, Vec<u8>>, MerkleError> {
    let mut hashed_leaves = HashMap::with_capacity(elems.len());

    for (&i, data) in elems.iter() {
        if i >= (1u64 << tree_depth) {
            return Err(MerkleError::Generic(format!(
                "pos {} >= 2^treeDepth {}: {}",
                i,
                1u64 << tree_depth,
                MerkleError::PosOutOfBound
            )));
        }
        hashed_leaves.insert(i, sha256_hash(data));
    }

    Ok(hashed_leaves)
}

fn convert_indexes(
    elems: &HashMap<u64, Vec<u8>>,
    tree_depth: u8,
) -> Result<HashMap<u64, Vec<u8>>, MerkleError> {
    let mut msb_indexed_elements = HashMap::with_capacity(elems.len());

    for (&i, data) in elems.iter() {
        let idx = merkle_tree_to_vector_commitment_index(i, tree_depth)?;
        msb_indexed_elements.insert(idx, data.clone());
    }

    Ok(msb_indexed_elements)
}

fn build_first_partial_layer(elems: &HashMap<u64, Vec<u8>>) -> Vec<LayerItem> {
    let mut pl: Vec<LayerItem> = elems
        .iter()
        .map(|(&pos, hash)| LayerItem {
            pos,
            hash: hash.clone(),
        })
        .collect();

    pl.sort_by(|a, b| a.pos.cmp(&b.pos));
    pl
}

fn inspect_root(root: &[u8], pl: &[LayerItem]) -> Result<(), MerkleError> {
    if pl.is_empty() {
        return Err(MerkleError::RootMismatch);
    }

    let computed_root = &pl[0];
    if computed_root.pos != 0 || computed_root.hash != root {
        return Err(MerkleError::RootMismatch);
    }
    Ok(())
}

// Convert Merkle tree index to vector commitment index
fn convert_leaves_indexes(idxs: &[u64], tree_depth: u8) -> Result<Vec<u64>, MerkleError> {
    idxs.iter()
        .map(|&idx| merkle_tree_to_vector_commitment_index(idx, tree_depth))
        .collect()
}

fn merkle_tree_to_vector_commitment_index(idx: u64, tree_depth: u8) -> Result<u64, MerkleError> {
    if tree_depth == 0 {
        return Ok(idx);
    }

    if idx >= (1u64 << tree_depth) {
        return Err(MerkleError::PosOutOfBound);
    }

    // Reverse the bits of idx to get the vector commitment index
    let mut result = 0u64;
    let mut idx = idx;
    for _ in 0..tree_depth {
        result = (result << 1) | (idx & 1);
        idx >>= 1;
    }

    Ok(result)
}

// Partial layer operations
fn partial_layer_up(
    pl: &[LayerItem],
    tree_level: usize,
    all_levels: &[Layer],
    path: &mut Vec<Vec<u8>>,
) -> Result<Vec<LayerItem>, MerkleError> {
    let mut new_pl: Vec<LayerItem> = Vec::with_capacity(pl.len());
    let mut i = 0;

    while i < pl.len() {
        let item = &pl[i];
        let sibling_pos = if item.pos.is_multiple_of(2) {
            item.pos + 1
        } else {
            item.pos - 1
        };

        // Check if sibling is in the current partial layer
        let sibling_in_pl = i + 1 < pl.len() && pl[i + 1].pos == sibling_pos;

        let sibling_hash = if sibling_in_pl {
            i += 1;
            pl[i].hash.clone()
        } else {
            // Sibling is not in our proof set, add it to the proof path
            let hash = all_levels[tree_level][sibling_pos as usize].clone();
            path.push(hash.clone());
            hash
        };

        let (left, right) = if item.pos.is_multiple_of(2) {
            (&item.hash, &sibling_hash)
        } else {
            (&sibling_hash, &item.hash)
        };

        let combined = [left.as_slice(), right.as_slice()].concat();

        new_pl.push(LayerItem {
            pos: item.pos / 2,
            hash: sha256_hash(&combined),
        });

        i += 1;
    }

    Ok(new_pl)
}

// Helper function to compute SHA-256 hash
fn sha256_hash(data: &[u8]) -> Vec<u8> {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hasher.finalize().to_vec()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_empty_tree() {
        let block = Block {
            transactions: vec![],
        };
        let tree = block.txn_merkle_tree().unwrap();
        assert!(tree.levels.is_empty());
        assert!(tree.root().is_empty());
    }

    #[test]
    fn test_single_element() {
        let block = Block {
            transactions: vec![Transaction {
                data: vec![1, 2, 3],
            }],
        };
        let tree = block.txn_merkle_tree().unwrap();
        assert_eq!(tree.levels.len(), 1);
        assert_eq!(tree.levels[0].len(), 1);
    }

    #[test]
    fn test_two_elements() {
        let block = Block {
            transactions: vec![
                Transaction {
                    data: vec![1, 2, 3],
                },
                Transaction {
                    data: vec![4, 5, 6],
                },
            ],
        };
        let tree = block.txn_merkle_tree().unwrap();
        assert_eq!(tree.levels.len(), 2);
        assert_eq!(tree.levels[0].len(), 2);
        assert_eq!(tree.levels[1].len(), 1);
    }

    #[test]
    fn test_three_elements() {
        let block = Block {
            transactions: vec![
                Transaction {
                    data: vec![1, 2, 3],
                },
                Transaction {
                    data: vec![4, 5, 6],
                },
                Transaction {
                    data: vec![7, 8, 9],
                },
            ],
        };
        let tree = block.txn_merkle_tree().unwrap();
        // With 3 elements: level 0 has 3 leaves, level 1 has 2 nodes, level 2 has 1 root
        assert_eq!(tree.levels.len(), 3);
        assert_eq!(tree.levels[0].len(), 3);
        assert_eq!(tree.levels[1].len(), 2);
        assert_eq!(tree.levels[2].len(), 1);
    }

    #[test]
    fn test_vector_commitment() {
        let block = Block {
            transactions: vec![
                Transaction {
                    data: vec![1, 2, 3],
                },
                Transaction {
                    data: vec![4, 5, 6],
                },
                Transaction {
                    data: vec![7, 8, 9],
                },
            ],
        };
        let tree = block.txn_merkle_tree_vector_commitment().unwrap();
        assert!(tree.is_vector_commitment);
        assert_eq!(tree.num_of_elements, 3);
        // Should be padded to power of 2 (4 leaves)
        assert_eq!(tree.levels[0].len(), 4);
    }

    #[test]
    fn test_proof_generation() {
        let block = Block {
            transactions: vec![
                Transaction {
                    data: vec![1, 2, 3],
                },
                Transaction {
                    data: vec![4, 5, 6],
                },
            ],
        };
        let tree = block.txn_merkle_tree().unwrap();
        let proof = tree.prove(0).unwrap();
        assert_eq!(proof.path.len(), 1); // One sibling for 2 leaves
    }
}
