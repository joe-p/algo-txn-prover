use algod_client::models::{Block, SignedTxnInBlock};
use algokit_transact::{AlgorandMsgpack, Transaction};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, VecDeque};
// Constants
const HASH_SIZE: usize = 32; // SHA-256 produces 32-byte hashes

// Domain separators for Algorand Merkle tree (from protocol/hash.go)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HashId {
    Message,         // For leaves
    MerkleArrayNode, // For internal nodes
    TxnMerkleLeaf,   // For transaction merkle tree leaves
}

impl HashId {
    /// Returns the domain separator bytes for this hash ID
    pub fn as_bytes(&self) -> &'static [u8] {
        match self {
            HashId::Message => b"MX",
            HashId::MerkleArrayNode => b"MA",
            HashId::TxnMerkleLeaf => b"TL",
        }
    }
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

/// A layer of nodes in the Merkle tree, where each node is represented as a hash (Vec<u8>).
pub type Layer = Vec<Vec<u8>>;

/// A Merkle tree structure containing all levels from leaves to root.
///
/// The tree stores all intermediate layers, allowing for efficient proof generation.
/// For vector commitments, elements are padded to the next power of 2.
#[derive(Debug)]
pub struct Tree {
    /// All layers of the tree, from leaves (level 0) to root (last level)
    pub levels: Vec<Layer>,
    /// Number of original elements in the tree (before padding for vector commitments)
    pub num_of_elements: u64,
    /// Whether this tree represents a vector commitment (padded to power of 2)
    pub is_vector_commitment: bool,
    /// The hash ID used for hashing leaf elements
    pub leaf_hash_id: HashId,
}

/// Builder for constructing Merkle trees with a specific leaf hash ID.
///
/// This builder allows configuring the domain separator used for hashing leaf elements,
/// which is important for ensuring domain separation in cryptographic protocols.
pub struct MerkleTreeBuilder {
    leaf_hash_id: HashId,
}

impl MerkleTreeBuilder {
    /// Creates a new MerkleTreeBuilder with the specified HashId for leaves
    pub fn new(leaf_hash_id: HashId) -> Self {
        Self { leaf_hash_id }
    }

    /// Builds a Merkle tree from the given elements
    pub fn build(&self, elements: &[Vec<u8>]) -> Result<Tree, MerkleError> {
        let arraylen = elements.len();
        // Hash leaves with the configured domain separator
        let leaves: Layer = elements
            .iter()
            .map(|e| sha256_hash_with_prefix(self.leaf_hash_id, e))
            .collect();

        let mut tree = Tree {
            levels: Vec::new(),
            num_of_elements: arraylen as u64,
            is_vector_commitment: false,
            leaf_hash_id: self.leaf_hash_id,
        };

        tree.build_layers(leaves);
        Ok(tree)
    }

    /// Builds a Merkle tree from pre-hashed leaves
    pub fn build_from_prehashed(&self, leaves: &[Vec<u8>]) -> Result<Tree, MerkleError> {
        let arraylen = leaves.len();

        let mut tree = Tree {
            levels: Vec::new(),
            num_of_elements: arraylen as u64,
            is_vector_commitment: false,
            leaf_hash_id: self.leaf_hash_id,
        };

        tree.build_layers(leaves.to_vec());
        Ok(tree)
    }

    /// Builds a vector commitment tree from the given elements
    pub fn build_vector_commitment(&self, elements: &[Vec<u8>]) -> Result<Tree, MerkleError> {
        let vc_elements = generate_vector_commitment_elements(elements);
        let mut t = self.build(&vc_elements)?;
        t.is_vector_commitment = true;
        t.num_of_elements = elements.len() as u64;
        Ok(t)
    }
}

impl Default for MerkleTreeBuilder {
    fn default() -> Self {
        Self::new(HashId::Message)
    }
}

impl Tree {
    fn top_layer(&self) -> &Layer {
        self.levels.last().expect("levels should not be empty")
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
            leaf_hash_id: self.leaf_hash_id,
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

        // Zero hash for missing right siblings
        let zero_hash = vec![0u8; HASH_SIZE];

        for i in (0..n).step_by(2) {
            let left = &l[i];
            let right = l.get(i + 1).unwrap_or(&zero_hash);

            // Create buffer of 2*HASH_SIZE bytes for left and right hashes
            let mut buf = Vec::with_capacity(2 * HASH_SIZE);
            buf.extend_from_slice(left);
            buf.extend_from_slice(right);

            // Hash with domain separator "MA" (protocol.MerkleArrayNode)
            new_layer.push(sha256_hash_with_prefix(HashId::MerkleArrayNode, &buf));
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

/// A Merkle proof for verifying membership of elements in a tree.
///
/// Contains the authentication path (sibling hashes) needed to reconstruct
/// the root hash from leaf elements.
pub struct Proof {
    /// Authentication path containing sibling hashes from leaf to root
    pub path: Vec<Vec<u8>>,
    /// Depth of the tree (number of levels - 1)
    pub tree_depth: u8,
    /// The hash ID used for hashing leaf elements
    pub leaf_hash_id: HashId,
}

/// Verifier for checking Merkle proofs with a specific leaf hash ID.
///
/// This verifier is configured with a domain separator for leaf hashing,
/// ensuring that proofs are verified using the correct hashing scheme.
pub struct MerkleVerifier {
    leaf_hash_id: HashId,
}

impl MerkleVerifier {
    /// Creates a new MerkleVerifier with the specified HashId for leaves
    pub fn new(leaf_hash_id: HashId) -> Self {
        Self { leaf_hash_id }
    }

    /// Verifies a vector commitment proof
    pub fn verify_vector_commitment(
        &self,
        root: &[u8],
        elems: &HashMap<u64, Vec<u8>>,
        proof: &Proof,
    ) -> Result<(), MerkleError> {
        if proof.path.is_empty() && !elems.is_empty() {
            return Err(MerkleError::ProofIsNil);
        }

        let msb_indexed_elements = convert_indexes(elems, proof.tree_depth)?;
        self.verify(root, &msb_indexed_elements, proof)
    }

    /// Verifies a Merkle proof
    pub fn verify(
        &self,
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

        let hashed_leaves = self.hash_leaves(elems, proof.tree_depth)?;
        let pl = build_first_partial_layer(&hashed_leaves);
        verify_path(root, proof, &pl)
    }

    fn hash_leaves(
        &self,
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
            // Hash leaves with the configured domain separator
            hashed_leaves.insert(i, sha256_hash_with_prefix(self.leaf_hash_id, data));
        }

        Ok(hashed_leaves)
    }
}

impl Default for MerkleVerifier {
    fn default() -> Self {
        Self::new(HashId::Message)
    }
}

/// Transaction merkle element that combines transaction ID and SignedTxnInBlock hash
pub struct TxnMerkleElem {
    pub txn: Transaction,
    pub stib: SignedTxnInBlock,
}

impl TxnMerkleElem {
    pub fn from_block(block: &Block) -> Vec<Self> {
        block
            .transactions
            .clone()
            .unwrap_or_default()
            .iter()
            .map(|stib| {
                let mut txn = stib.signed_transaction.transaction.clone();

                if stib.has_genesis_id == Some(true) {
                    txn.header_mut().genesis_id = block.genesis_id.clone()
                }

                // Modern protocols (RequireGenesisHash=true) always have genesis_hash set,
                // and HasGenesisHash is not used. For older protocols, HasGenesisHash indicates
                // whether the genesis_hash should be restored.
                // Since testnet/mainnet use modern protocols, we always set genesis_hash.
                if let Some(gh) = &block.genesis_hash {
                    txn.header_mut().genesis_hash = gh.clone().try_into().ok()
                }

                TxnMerkleElem {
                    txn,
                    stib: stib.clone(),
                }
            })
            .collect()
    }

    /// Creates a raw leaf by concatenating transaction ID and STIB hash
    pub fn raw_leaf(&self) -> Vec<u8> {
        let encoded_txn = self.txn.encode().expect("failed to encode transaction");
        let txn_id = sha256_hash(&encoded_txn);

        let encoded_stib = self
            .stib
            .encode_raw()
            .expect("failed to encode SignedTxnInBlock transaction");
        // Add "STIB" prefix before hashing (protocol.SignedTxnInBlock)
        let stib_hash = sha256_hash_with_prefix_bytes(b"STIB", &encoded_stib);
        txn_merkle_to_raw(&txn_id, &stib_hash)
    }

    /// Returns the hash representation with domain separator
    pub fn hash_representation(&self) -> Vec<u8> {
        let raw = self.raw_leaf();
        let mut buf = Vec::with_capacity(HashId::TxnMerkleLeaf.as_bytes().len() + raw.len());
        buf.extend_from_slice(HashId::TxnMerkleLeaf.as_bytes());
        buf.extend_from_slice(&raw);
        buf
    }

    /// Returns the hash of this merkle element
    pub fn hash(&self) -> Vec<u8> {
        sha256_hash(&self.hash_representation())
    }
}

/// Combines transaction ID and STIB hash into a raw leaf
fn txn_merkle_to_raw(txn_id: &[u8], stib_hash: &[u8]) -> Vec<u8> {
    let mut result = Vec::with_capacity(txn_id.len() + stib_hash.len());
    result.extend_from_slice(txn_id);
    result.extend_from_slice(stib_hash);
    result
}

// Block methods
/// TxnMerkleTree returns a cryptographic commitment to the transactions in the
/// block, along with their ApplyData, as a Merkle tree using SHA-256.
///
/// This method constructs transaction merkle elements that combine both the
/// transaction ID and the SignedTxnInBlock hash for each transaction.
pub fn txn_merkle_tree(block: &Block) -> Result<Tree, MerkleError> {
    let leaves = TxnMerkleElem::from_block(block)
        .iter()
        .map(|elem| elem.hash())
        .collect::<Vec<Vec<u8>>>();
    MerkleTreeBuilder::new(HashId::TxnMerkleLeaf).build_from_prehashed(&leaves)
}

/// TxnMerkleTreeVectorCommitment returns a cryptographic commitment to the transactions in the
/// block, along with their ApplyData, as a Merkle tree vector commitment, using SHA-256.
pub fn txn_merkle_tree_vector_commitment(block: &Block) -> Result<Tree, MerkleError> {
    let elems = TxnMerkleElem::from_block(block);
    let num_txns = elems.len();

    // Bottom element hash for padding: SHA256("MB" || empty) - MerkleVectorCommitmentBottomLeaf
    let bottom_hash = sha256_hash_with_prefix_bytes(b"MB", &[]);

    // Special case: 0 or 1 elements - paddedLen is 1
    // Go code: if arrayLen == 0 || arrayLen == 1 { pathLen: 1, paddedLen: 1 }
    if num_txns <= 1 {
        // For 0 elements: single bottom element leaf
        // For 1 element: single transaction leaf
        let leaf = if num_txns == 0 {
            bottom_hash
        } else {
            elems[0].hash()
        };
        let builder = MerkleTreeBuilder::new(HashId::TxnMerkleLeaf);
        let mut tree = builder.build_from_prehashed(&[leaf])?;
        tree.is_vector_commitment = true;
        tree.num_of_elements = num_txns as u64;
        return Ok(tree);
    }

    // Calculate path length: bits.Len64(arrayLen - 1)
    // For num_txns > 1, this gives the number of bits needed to represent (num_txns - 1)
    let path_len: u8 = 64 - (num_txns as u64 - 1).leading_zeros() as u8;
    let padded_len = 1usize << path_len;

    // Create leaves array with bit-reversed positions
    let mut leaves = vec![Vec::new(); padded_len];
    for i in 0..padded_len {
        // Convert tree position (MSB-indexed) to original index (LSB-indexed) using bit reversal
        let original_idx = (i as u64).reverse_bits() >> (64 - path_len);

        if (original_idx as usize) < num_txns {
            leaves[i] = elems[original_idx as usize].hash();
        } else {
            // Padding element
            leaves[i] = bottom_hash.clone();
        }
    }

    let builder = MerkleTreeBuilder::new(HashId::TxnMerkleLeaf);
    let mut tree = builder.build_from_prehashed(&leaves)?;
    tree.is_vector_commitment = true;
    tree.num_of_elements = num_txns as u64;
    Ok(tree)
}

// Generate vector commitment elements by extending to power of 2
fn generate_vector_commitment_elements(elements: &[Vec<u8>]) -> Vec<Vec<u8>> {
    let len = elements.len();
    if len == 0 {
        return Vec::new();
    }

    // Round up to next power of 2
    let n = len.next_power_of_two();

    let mut result = elements.to_vec();
    // Pad with empty vectors to reach power of 2
    result.resize(n, Vec::new());
    result
}

/// VerifyVectorCommitment verifies a vector commitment proof against a given root.
/// Uses the leaf_hash_id from the proof.
pub fn verify_vector_commitment(
    root: &[u8],
    elems: &HashMap<u64, Vec<u8>>,
    proof: &Proof,
) -> Result<(), MerkleError> {
    let verifier = MerkleVerifier::new(proof.leaf_hash_id);
    verifier.verify_vector_commitment(root, elems, proof)
}

/// Verify ensures that the positions in elems correspond to the respective hashes
/// in a tree with the given root hash.
/// Uses the leaf_hash_id from the proof.
pub fn verify(
    root: &[u8],
    elems: &HashMap<u64, Vec<u8>>,
    proof: &Proof,
) -> Result<(), MerkleError> {
    let verifier = MerkleVerifier::new(proof.leaf_hash_id);
    verifier.verify(root, elems, proof)
}

fn verify_path(root: &[u8], proof: &Proof, pl: &[LayerItem]) -> Result<(), MerkleError> {
    let mut hints: VecDeque<Vec<u8>> = proof.path.iter().cloned().collect();
    let mut pl = pl.to_vec();
    let mut level: usize = 0;

    while !hints.is_empty() || pl.len() > 1 {
        pl = verify_partial_layer_up(&pl, level, &mut hints)?;
        level += 1;
    }

    inspect_root(root, &pl)
}

/// Common logic for computing parent layer from partial layer
/// The `get_sibling` closure is called when a sibling is not in the partial layer
fn compute_parent_layer<F>(
    pl: &[LayerItem],
    mut get_sibling: F,
) -> Result<Vec<LayerItem>, MerkleError>
where
    F: FnMut(u64) -> Result<Vec<u8>, MerkleError>,
{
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
            // Get sibling from external source (proof path or tree level)
            get_sibling(sibling_pos)?
        };

        let (left, right) = if item.pos.is_multiple_of(2) {
            (&item.hash, &sibling_hash)
        } else {
            (&sibling_hash, &item.hash)
        };

        // Create buffer of 2*HASH_SIZE bytes for left and right hashes
        let mut buf = vec![0u8; 2 * HASH_SIZE];
        buf[..left.len()].copy_from_slice(left);
        buf[HASH_SIZE..HASH_SIZE + right.len()].copy_from_slice(right);

        // Hash with domain separator "MA"
        new_pl.push(LayerItem {
            pos: item.pos / 2,
            hash: sha256_hash_with_prefix(HashId::MerkleArrayNode, &buf),
        });

        i += 1;
    }

    Ok(new_pl)
}

// For verification, we consume from the proof path when sibling is not in partial layer
fn verify_partial_layer_up(
    pl: &[LayerItem],
    _tree_level: usize,
    hints: &mut VecDeque<Vec<u8>>,
) -> Result<Vec<LayerItem>, MerkleError> {
    compute_parent_layer(pl, |_sibling_pos| {
        hints
            .pop_front()
            .ok_or_else(|| MerkleError::Generic("insufficient hints".to_string()))
    })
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

// Partial layer operations - for building proofs from the tree
fn partial_layer_up(
    pl: &[LayerItem],
    tree_level: usize,
    all_levels: &[Layer],
    path: &mut Vec<Vec<u8>>,
) -> Result<Vec<LayerItem>, MerkleError> {
    compute_parent_layer(pl, |sibling_pos| {
        // Sibling is not in our proof set, add it to the proof path
        let hash = all_levels[tree_level][sibling_pos as usize].clone();
        path.push(hash.clone());
        Ok(hash)
    })
}

// Helper function to compute SHA-256 hash with domain separator
fn sha256_hash_with_prefix(hash_id: HashId, data: &[u8]) -> Vec<u8> {
    let mut hasher = Sha256::new();
    hasher.update(hash_id.as_bytes());
    hasher.update(data);
    hasher.finalize().to_vec()
}

// Helper function to compute SHA-256 hash with arbitrary prefix bytes
fn sha256_hash_with_prefix_bytes(prefix: &[u8], data: &[u8]) -> Vec<u8> {
    let mut hasher = Sha256::new();
    hasher.update(prefix);
    hasher.update(data);
    hasher.finalize().to_vec()
}

// Helper function to compute SHA-256 hash without domain separator
fn sha256_hash(data: &[u8]) -> Vec<u8> {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hasher.finalize().to_vec()
}

#[cfg(test)]
mod tests {
    use std::usize;

    use super::*;

    #[test]
    fn test_empty_tree() {
        let builder = MerkleTreeBuilder::new(HashId::Message);
        let tree = builder.build(&[]).unwrap();
        assert!(tree.levels.is_empty());
        assert!(tree.root().is_empty());
    }

    #[test]
    fn test_single_element() {
        let builder = MerkleTreeBuilder::new(HashId::Message);
        let tree = builder.build(&[vec![1, 2, 3]]).unwrap();
        assert_eq!(tree.levels.len(), 1);
        assert_eq!(tree.levels[0].len(), 1);
    }

    #[test]
    fn test_two_elements() {
        let builder = MerkleTreeBuilder::new(HashId::Message);
        let tree = builder.build(&[vec![1, 2, 3], vec![4, 5, 6]]).unwrap();
        assert_eq!(tree.levels.len(), 2);
        assert_eq!(tree.levels[0].len(), 2);
        assert_eq!(tree.levels[1].len(), 1);
    }

    #[test]
    fn test_three_elements() {
        let builder = MerkleTreeBuilder::new(HashId::Message);
        let tree = builder
            .build(&[vec![1, 2, 3], vec![4, 5, 6], vec![7, 8, 9]])
            .unwrap();
        // With 3 elements: level 0 has 3 leaves, level 1 has 2 nodes, level 2 has 1 root
        assert_eq!(tree.levels.len(), 3);
        assert_eq!(tree.levels[0].len(), 3);
        assert_eq!(tree.levels[1].len(), 2);
        assert_eq!(tree.levels[2].len(), 1);
    }

    #[test]
    fn test_vector_commitment() {
        let builder = MerkleTreeBuilder::new(HashId::Message);
        let tree = builder
            .build_vector_commitment(&[vec![1, 2, 3], vec![4, 5, 6], vec![7, 8, 9]])
            .unwrap();
        assert!(tree.is_vector_commitment);
        assert_eq!(tree.num_of_elements, 3);
        // Should be padded to power of 2 (4 leaves)
        assert_eq!(tree.levels[0].len(), 4);
    }

    #[test]
    fn test_proof_generation() {
        let builder = MerkleTreeBuilder::new(HashId::Message);
        let tree = builder.build(&[vec![1, 2, 3], vec![4, 5, 6]]).unwrap();
        let proof = tree.prove(0).unwrap();
        assert_eq!(proof.path.len(), 1); // One sibling for 2 leaves
    }

    // Helper function to decode hex string to bytes
    fn hex_decode(hex: &str) -> Vec<u8> {
        (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect()
    }

    // KAT (Known Answer Test) vectors for SHA256 Merkle tree
    // Each element contains: (expected_root_hex, leaf_hashes_hex)
    // https://github.com/algorand/go-algorand/blob/master/crypto/merklearray/merkle_test.go#L594-L594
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
        let builder = MerkleTreeBuilder::new(HashId::Message);
        for (expected_root_hex, leaf_hashes_hex) in get_kat_tests() {
            // Decode leaf data (treat hex strings as raw data to be hashed)
            let leaves: Vec<Vec<u8>> = leaf_hashes_hex.iter().map(|&hex| hex_decode(hex)).collect();

            // Build tree (will hash the leaves)
            let tree = builder.build(&leaves).unwrap();

            // Get root and compare
            let actual_root = tree.root();
            let expected_root = hex_decode(expected_root_hex);

            assert_eq!(
                actual_root,
                expected_root,
                "Root mismatch for {} leaves",
                leaves.len()
            );
        }
    }

    async fn block_test(min_txns: usize, max_txns: usize) {
        let algod = algod_client::AlgodClient::testnet();
        let status = algod.get_status().await.unwrap();

        let mut round = status.last_round;
        let mut block;
        loop {
            let result = algod.get_block(round, None).await;

            if let Ok(resp) = result {
                block = resp.block;
                let txns = block.transactions.clone().unwrap_or_default();
                if txns.len() >= min_txns && txns.len() <= max_txns {
                    break;
                }
            }

            round -= 1;
            if round < status.last_round - 1000 {
                panic!("Could not find suitable block within 1000 rounds");
            }
        }

        let expected_vector_commitment = block.clone().transactions_root_sha256.unwrap();

        let tree = txn_merkle_tree_vector_commitment(&block).unwrap();
        let actual_root = tree.root();

        assert_eq!(
            actual_root, expected_vector_commitment,
            "Transaction Merkle tree root mismatch"
        );

        // Test proof verification for each transaction in the block
        let txns = block.transactions.clone().unwrap_or_default();
        let txn_merkle_elems = TxnMerkleElem::from_block(&block);

        for (idx, stib) in txns.iter().enumerate() {
            // Generate proof for this transaction
            let proof = tree.prove(idx as u64).unwrap();

            // Get the raw leaf for this transaction
            let raw_leaf = txn_merkle_elems[idx].raw_leaf();

            // Create the element map for verification
            let mut elems = HashMap::new();
            elems.insert(idx as u64, raw_leaf);

            // Verify the proof
            let result = verify_vector_commitment(&actual_root, &elems, &proof);

            assert!(
                result.is_ok(),
                "Proof verification failed for transaction {} in block {}: {:?}",
                idx,
                round,
                result.err()
            );
        }
    }

    #[tokio::test]
    async fn test_e2e_0_tree() {
        block_test(0, 0).await;
    }

    #[tokio::test]
    async fn test_e2e_1_tree() {
        block_test(1, 1).await;
    }

    #[tokio::test]
    async fn test_e2e_many_tree() {
        block_test(2, usize::MAX).await;
    }
}
