// Copyright 2019 Conflux Foundation. All rights reserved.
// Conflux is free software and distributed under GNU General Public License.
// See http://www.gnu.org/licenses/

#[derive(Clone, Debug, Default, PartialEq)]
pub struct TrieProof {
    /// The first node must be the root node. Child node must come later than
    /// one of its parent node.
    nodes: Vec<TrieProofNode>,
    merkle_to_node_index: HashMap<MerkleHash, usize>,
    number_leaf_nodes: u32,
}

/// Byte keys start at the trie root. An integer index carries the layout
/// needed to locate the root of a legacy SimpleMpt proof.
#[derive(Clone, Copy, Debug)]
pub enum TrieProofKey<'a> {
    Bytes(&'a [u8]),
    SimpleMptIndex { index: usize, num_keys: usize },
}

impl<'a> TrieProofKey<'a> {
    fn path(self) -> Option<(Cow<'a, [u8]>, Option<u8>)> {
        match self {
            Self::Bytes(key) => Some((Cow::Borrowed(key), None)),
            Self::SimpleMptIndex { index, num_keys } => {
                if index >= num_keys {
                    return None;
                }
                let key =
                    super::simple_mpt::into_simple_mpt_key(index, num_keys);
                // SimpleMpt omits child edge 0 when every index starts with it.
                let last_index = (num_keys - 1).to_be_bytes();
                let first_byte = last_index[last_index.len() - key.len()];
                Some((Cow::Owned(key), (first_byte < 0x10).then_some(0)))
            }
        }
    }
}

impl<'a, T: AsRef<[u8]> + ?Sized> From<&'a T> for TrieProofKey<'a> {
    fn from(key: &'a T) -> Self { Self::Bytes(key.as_ref()) }
}

/// The node is the child_index child of the node at parent_node_index.
#[derive(Clone, Debug, PartialEq)]
struct ParentInfo {
    parent_node_index: usize,
    child_index: u8,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct TrieProofNode(VanillaTrieNode<MerkleHash>);

impl TrieProofNode {
    pub fn new(
        children_table: VanillaChildrenTable<MerkleHash>,
        maybe_value: Option<Box<[u8]>>, compressed_path: CompressedPathRaw,
        path_without_first_nibble: bool,
    ) -> Self {
        let merkle = compute_merkle(
            compressed_path.as_ref(),
            path_without_first_nibble,
            if children_table.get_children_count() == 0 {
                None
            } else {
                Some(children_table.get_children_table())
            },
            maybe_value.as_ref().map(|v| v.as_ref()),
        );
        Self(VanillaTrieNode::new(
            merkle,
            children_table,
            maybe_value,
            compressed_path,
        ))
    }

    fn has_valid_merkle(&self) -> bool {
        let path = self.compressed_path_ref();
        let mask = path.path_mask();
        if !matches!(mask, 0 | 0x0f | 0xf0 | 0xff)
            || (path.path_slice().is_empty() && mask != 0)
            || path.path_slice().len() > CompressedPathRaw::MAX_PATH_BYTES
            || self.get_merkle() == &MERKLE_NULL_NODE
        {
            return false;
        }

        let children = self.get_children_table_ref();
        children.iter().count() == children.get_children_count() as usize
            && self.get_merkle()
                == &self.compute_merkle(
                    Some(children.get_children_table()),
                    CompressedPathRaw::second_nibble(mask) != 0,
                )
    }
}

impl TrieProof {
    pub const MAX_NODES: usize = 1000;

    /// Makes sure that the proof nodes are valid and connected at the time of
    /// creation.
    pub fn new(nodes: Vec<TrieProofNode>) -> Result<Self> {
        if nodes.iter().any(|node| !node.has_valid_merkle()) {
            bail!(Error::InvalidTrieProof);
        }
        let merkle_to_node_index = nodes
            .iter()
            .enumerate()
            .map(|(index, node)| (node.get_merkle().clone(), index))
            .collect::<HashMap<H256, usize>>();
        let number_nodes = nodes.len();

        // Connectivity check.
        let mut connected_child_parent_map =
            HashMap::<MerkleHash, Vec<ParentInfo>, RandomState>::default();
        if let Some(node) = nodes.get(0) {
            connected_child_parent_map
                .entry(node.get_merkle().clone())
                .or_insert(vec![]);
        }
        for (node_index, node) in nodes.iter().enumerate() {
            if !connected_child_parent_map.contains_key(node.get_merkle()) {
                // Not connected.
                bail!(Error::InvalidTrieProof);
            }
            for (child_index, child_merkle) in
                node.get_children_table_ref().iter()
            {
                connected_child_parent_map
                    .entry(child_merkle.clone())
                    .or_insert(vec![])
                    .push(ParentInfo {
                        parent_node_index: node_index,
                        child_index,
                    });
            }
        }

        let mut is_non_leaf = vec![false; number_nodes];
        for node in &nodes {
            if let Some(parent_infos) =
                connected_child_parent_map.get(node.get_merkle())
            {
                for parent_info in parent_infos {
                    is_non_leaf[parent_info.parent_node_index] = true;
                }
            }
        }

        let mut number_leaf_nodes = 0;
        for non_leaf in is_non_leaf {
            if !non_leaf {
                number_leaf_nodes += 1;
            }
        }

        Ok(TrieProof {
            nodes,
            merkle_to_node_index,
            number_leaf_nodes,
        })
    }

    pub fn get_merkle_root(&self) -> &MerkleHash {
        match self.nodes.get(0) {
            None => &MERKLE_NULL_NODE,
            Some(node) => node.get_merkle(),
        }
    }

    /// Verify that the trie `root` has `value` under `key`.
    /// Use `None` for exclusion proofs (i.e. there is no value under `key`).
    // NOTE: This API cannot be used to prove that there is a value under `key`
    // but it does not equal a given value. We add this later on if it's needed.
    pub fn is_valid_kv<'k>(
        &self, key: impl Into<TrieProofKey<'k>>, value: Option<&[u8]>,
        root: &MerkleHash,
    ) -> bool {
        self.is_valid(key, root, |node| match node {
            None => value == None,
            Some(node) => value == node.value_as_slice().into_option(),
        })
    }

    /// Check if the key can be proved. The only reason of inability to prove a
    /// key is missing nodes.
    pub fn if_proves_key(&self, key: &[u8]) -> (bool, Option<&TrieProofNode>) {
        let mut proof_node = None;
        let proof_node_mut = &mut proof_node;
        let proves = self.is_valid(key, self.get_merkle_root(), |maybe_node| {
            *proof_node_mut = maybe_node.clone();
            true
        });
        (proves, proof_node)
    }

    /// Get the value under `key` starting from `root`.
    pub fn get_value<'k>(
        &self, key: impl Into<TrieProofKey<'k>>, root: &MerkleHash,
    ) -> (bool, Option<&[u8]>) {
        let mut proof_node = None;
        let proof_node_mut = &mut proof_node;

        let proves = self.is_valid(key, root, |maybe_node| {
            *proof_node_mut = maybe_node.clone();
            true
        });

        (
            proves,
            proof_node.and_then(|node| node.value_as_slice().into_option()),
        )
    }

    #[cfg(test)]
    /// Verify that the trie `root` has a node with `hash` under `path`.
    /// Use `MERKLE_NULL_NODE` for exclusion proofs (i.e. `path` does not exist
    /// or leads to another hash).
    pub fn is_valid_path_to(
        &self, path: &[u8], hash: &MerkleHash, root: &MerkleHash,
    ) -> bool {
        self.is_valid(path, root, |node| match node {
            None => hash.eq(&MERKLE_NULL_NODE),
            Some(node) => hash == node.get_merkle(),
        })
    }

    /// Verify that the trie `root` has a node with `node_merkle` under `key`.
    /// If `node_merkle` is `None`, then it must prove that the trie does not
    /// contain `key`.
    /// If `node_merkle` is `Tombstone`, then it must prove that the trie
    /// contains a tombstone value under `key`.
    /// If `node_merkle` is `Some(hash)`, then it must prove that the trie
    /// contains a node under `key` whose node merkle equals `hash`.
    pub fn is_valid_node_merkle(
        &self, key: &[u8], node_merkle: &MptValue<MerkleHash>,
        root: &MerkleHash,
    ) -> bool {
        self.is_valid(key, root, |node| match node {
            None => node_merkle == &MptValue::None,
            Some(node) if node.value_as_slice().is_tombstone() => {
                node_merkle == &MptValue::TombStone
            }
            Some(node) => {
                let h = node.get_merkle_hash_wo_compressed_path();
                node_merkle == &MptValue::Some(h)
            }
        })
    }

    fn is_valid<'this: 'pred_param, 'pred_param, 'k>(
        &'this self, path: impl Into<TrieProofKey<'k>>, root: &MerkleHash,
        pred: impl FnOnce(Option<&'pred_param TrieProofNode>) -> bool,
    ) -> bool {
        let Some((path, mut parent_nibble)) = path.into().path() else {
            return false;
        };
        // empty trie
        if root == &MERKLE_NULL_NODE {
            return pred(None);
        }

        // NOTE: an empty proof is only valid if it is an
        // exclusion proof for an empty trie, covered above

        // traverse the trie along `path`
        if root != self.get_merkle_root() {
            return false;
        }
        let mut key = path.as_ref();
        let mut hash = root;

        loop {
            let node = match self.merkle_to_node_index.get(hash) {
                Some(node_index) => self
                    .nodes
                    .get(*node_index)
                    .expect("Proof node guaranteed to exist"),
                None => {
                    // Missing node. The proof can be invalid or incomplete for
                    // the key.
                    return false;
                }
            };

            let Some(path) = node.proof_path(parent_nibble) else {
                return false;
            };
            match walk::<access_mode::Read, _>(key, path.as_ref(), &**node) {
                WalkStop::Arrived => {
                    return pred(Some(node));
                }
                WalkStop::PathDiverted { .. } => {
                    return pred(None);
                }
                WalkStop::ChildNotFound { .. } => {
                    return pred(None);
                }
                WalkStop::Descent {
                    key_remaining,
                    child_node,
                    child_index,
                } => {
                    parent_nibble =
                        CompressedPathRaw::has_second_nibble(path.path_mask())
                            .then_some(child_index);
                    hash = child_node;
                    key = key_remaining;
                }
            }
        }
    }

    #[inline]
    pub fn number_nodes(&self) -> usize { self.nodes.len() }

    #[inline]
    pub fn number_leaf_nodes(&self) -> u32 { self.number_leaf_nodes }

    #[inline]
    pub fn get_proof_nodes(&self) -> &Vec<TrieProofNode> { &self.nodes }

    #[inline]
    pub fn into_proof_nodes(self) -> Vec<TrieProofNode> { self.nodes }

    /// Returns the (snapshot_mpt_key, child_index, trie_node) along the proof
    /// path of key.
    pub fn compute_snapshot_mpt_path_for_proof(
        &self, key: &[u8],
    ) -> Vec<(CompressedPathRaw, u8, &VanillaTrieNode<MerkleHash>)> {
        if key.len() > CompressedPathRaw::MAX_PATH_BYTES {
            return vec![];
        }
        let mut full_paths = Vec::with_capacity(self.nodes.len());
        let mut keys_child_indices_and_nodes =
            Vec::with_capacity(self.nodes.len());
        // At the time of coding, The root node is guaranteed to have empty
        // compressed_path. But to be on the safe side, we use the root
        // node's compressed path as its full path.
        let merkle_root;
        // root node isn't a child, so we use CHILDREN_COUNT to distinguish
        let mut child_index = CHILDREN_COUNT as u8;
        if let Some(node) = self.nodes.get(0) {
            let Some(root_path) = node.proof_path(None) else {
                return vec![];
            };
            full_paths.push(root_path.into_owned());
            keys_child_indices_and_nodes.push((
                CompressedPathRaw::default(),
                child_index,
                &**node,
            ));
            merkle_root = *node.get_merkle();
        } else {
            return vec![];
        }

        let mut key_remaining = key;
        let mut hash = &merkle_root;

        loop {
            let node = match self.merkle_to_node_index.get(hash) {
                Some(node_index) => self
                    .nodes
                    .get(*node_index)
                    .expect("Proof node guaranteed to exist"),
                None => {
                    // Missing node. The proof can be invalid or incomplete for
                    // the key.
                    return vec![];
                }
            };

            let parent_node_full_path = full_paths.last().unwrap();
            let is_child = child_index < CHILDREN_COUNT as u8;
            let parent_nibble = (is_child
                && CompressedPathRaw::has_second_nibble(
                    parent_node_full_path.path_mask(),
                ))
            .then_some(child_index);
            let Some(path) = node.proof_path(parent_nibble) else {
                return vec![];
            };
            if is_child {
                if parent_node_full_path.path_slice().len()
                    + path.path_slice().len()
                    > CompressedPathRaw::MAX_PATH_BYTES
                {
                    return vec![];
                }
                let full_path = CompressedPathRaw::join_connected_paths(
                    parent_node_full_path,
                    child_index,
                    path.as_ref(),
                );
                keys_child_indices_and_nodes.push((
                    CompressedPathRaw::extend_path(
                        parent_node_full_path,
                        child_index,
                    ),
                    child_index,
                    &**node,
                ));
                full_paths.push(full_path);
            }

            match walk::<access_mode::Read, _>(
                key_remaining,
                path.as_ref(),
                &**node,
            ) {
                WalkStop::Arrived => {
                    return keys_child_indices_and_nodes;
                }
                WalkStop::PathDiverted { .. } => {
                    return vec![];
                }
                WalkStop::ChildNotFound { .. } => {
                    return vec![];
                }
                WalkStop::Descent {
                    key_remaining: new_key_remaining,
                    child_node,
                    child_index: new_child_index,
                } => {
                    child_index = new_child_index;
                    hash = child_node;
                    key_remaining = new_key_remaining;
                }
            }
        }
    }
}

impl Encodable for TrieProof {
    fn rlp_append(&self, s: &mut RlpStream) { s.append_list(&self.nodes); }
}

impl Decodable for TrieProof {
    fn decode(rlp: &Rlp) -> std::result::Result<Self, DecoderError> {
        if rlp.item_count()? > Self::MAX_NODES {
            return Err(DecoderError::Custom("TrieProof too long."));
        }
        match Self::new(rlp.as_list()?) {
            Err(_) => Err(DecoderError::Custom("Invalid TrieProof")),
            Ok(proof) => Ok(proof),
        }
    }
}

impl Serialize for TrieProof {
    fn serialize<S>(
        &self, serializer: S,
    ) -> std::result::Result<S::Ok, S::Error>
    where S: Serializer {
        let mut seq = serializer.serialize_seq(Some(self.nodes.len()))?;
        for element in self.nodes.iter() {
            seq.serialize_element(element)?;
        }
        seq.end()
    }
}

impl<'a> Deserialize<'a> for TrieProof {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where D: Deserializer<'a> {
        let nodes: Vec<TrieProofNode> = Deserialize::deserialize(deserializer)?;
        if nodes.len() > Self::MAX_NODES {
            return Err(de::Error::custom("TrieProof too long."));
        }

        match Self::new(nodes) {
            Err(_) => Err(de::Error::custom("Invalid TrieProof")),
            Ok(proof) => Ok(proof),
        }
    }
}

// FIXME: in rlp encode / decode, children_count and merkle_hash should be
// omitted.
impl Encodable for TrieProofNode {
    fn rlp_append(&self, s: &mut RlpStream) { s.append_internal(&self.0); }
}

impl Decodable for TrieProofNode {
    fn decode(rlp: &Rlp) -> std::result::Result<Self, DecoderError> {
        Ok(Self(rlp.as_val()?))
    }
}

impl Deref for TrieProofNode {
    type Target = VanillaTrieNode<MerkleHash>;

    fn deref(&self) -> &Self::Target { &self.0 }
}

impl DerefMut for TrieProofNode {
    fn deref_mut(&mut self) -> &mut <Self as Deref>::Target { &mut self.0 }
}

use crate::{
    impls::{
        errors::*,
        merkle_patricia_trie::{
            merkle::compute_merkle,
            walk::{walk, WalkStop},
            CompressedPathRaw, CompressedPathTrait, TrieNodeTrait,
            VanillaChildrenTable, VanillaTrieNode, CHILDREN_COUNT,
        },
    },
    utils::access_mode,
};
use cfx_types::H256;
use primitives::{MerkleHash, MptValue, MERKLE_NULL_NODE};
use rlp::*;
use serde::{
    de, ser::SerializeSeq, Deserialize, Deserializer, Serialize, Serializer,
};
use std::{
    borrow::Cow,
    collections::{hash_map::RandomState, HashMap},
    ops::{Deref, DerefMut},
};
