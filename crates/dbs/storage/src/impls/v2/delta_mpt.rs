// Copyright 2026 Conflux Foundation. All rights reserved.
// Conflux is free software and distributed under GNU General Public License.
// See http://www.gnu.org/licenses/

use std::{collections::HashMap, sync::Arc};

use primitives::{MerkleHash, MptValue, MERKLE_NULL_NODE};
use rayon::prelude::*;

use crate::{
    impls::{
        delta_mpt::storage_thread_pool,
        errors::*,
        merkle_patricia_trie::{
            merkle::{compute_merkle as mpt_compute_merkle, ChildrenMerkleTable},
            trie_proof::{TrieProof, TrieProofNode},
            walk::{walk, GetChildTrait, KeyPart, WalkStop},
            CompressedPathRaw, CompressedPathTrait, MptKeyValue,
            VanillaChildrenTable, CHILDREN_COUNT,
        },
    },
    utils::access_mode,
};

#[derive(Clone, Debug)]
pub struct V2TrieNode {
    pub compressed_path: CompressedPathRaw,
    pub value: MptValue<Box<[u8]>>,
    pub children: [Option<Arc<V2TrieNode>>; CHILDREN_COUNT],
    pub children_count: u8,
    pub merkle: Option<MerkleHash>,
}

impl Default for V2TrieNode {
    fn default() -> Self {
        Self {
            compressed_path: CompressedPathRaw::default(),
            value: MptValue::None,
            children: Default::default(),
            children_count: 0,
            merkle: None,
        }
    }
}

impl V2TrieNode {
    #[inline]
    pub fn has_value(&self) -> bool { !matches!(self.value, MptValue::None) }

    #[inline]
    pub fn set_child(&mut self, child_index: u8, child: Option<Arc<V2TrieNode>>) {
        let slot = &mut self.children[child_index as usize];
        let was_some = slot.is_some();
        let is_some = child.is_some();
        *slot = child;
        if !was_some && is_some {
            self.children_count += 1;
        } else if was_some && !is_some {
            self.children_count -= 1;
        }
    }

    #[inline]
    pub fn only_child(&self) -> Option<(u8, &Arc<V2TrieNode>)> {
        if self.children_count != 1 {
            return None;
        }
        for (i, c) in self.children.iter().enumerate() {
            if let Some(node) = c {
                return Some((i as u8, node));
            }
        }
        None
    }

    fn value_as_slice(&self) -> Option<&[u8]> {
        match &self.value {
            MptValue::None => None,
            MptValue::TombStone => Some(&[]),
            MptValue::Some(v) => Some(v.as_ref()),
        }
    }

    fn value_clone_boxed(&self) -> Option<Box<[u8]>> {
        match &self.value {
            MptValue::None => None,
            MptValue::TombStone => Some(Box::new([])),
            MptValue::Some(v) => Some(v.clone()),
        }
    }
}

impl<'node> GetChildTrait<'node> for V2TrieNode {
    type ChildIdType = &'node Arc<V2TrieNode>;

    #[inline]
    fn get_child(&'node self, child_index: u8) -> Option<&'node Arc<V2TrieNode>> {
        self.children[child_index as usize].as_ref()
    }
}

#[inline]
fn mpt_value_from_boxed(value: Box<[u8]>) -> MptValue<Box<[u8]>> {
    if value.is_empty() {
        MptValue::TombStone
    } else {
        MptValue::Some(value)
    }
}

/// Pure in-memory persistent Copy-on-Write DeltaMPT implementing Conflux's
/// exact nibble-walk, path compression, TombStone, and keccak Merkle hashing.
pub struct V2DeltaMpt;

impl V2DeltaMpt {
    pub fn get(root: &Option<Arc<V2TrieNode>>, key: &[u8]) -> MptValue<Box<[u8]>> {
        let Some(mut cur) = root.as_ref() else {
            return MptValue::None;
        };
        let mut remaining = key;
        loop {
            match walk::<access_mode::Read, _>(remaining, &cur.compressed_path, cur.as_ref()) {
                WalkStop::Arrived => return cur.value.clone(),
                WalkStop::Descent {
                    key_remaining,
                    child_node,
                    ..
                } => {
                    remaining = key_remaining;
                    cur = child_node;
                }
                _ => return MptValue::None,
            }
        }
    }

    /// Insert or update `key -> value`. Empty `value` is stored as `TombStone`.
    /// Creates an empty root node on first insert to match v1's
    /// `State::get_or_create_delta_root_node()`.
    pub fn set(
        root: &mut Option<Arc<V2TrieNode>>, key: &[u8], value: Box<[u8]>,
    ) -> Result<()> {
        if root.is_none() {
            *root = Some(Arc::new(V2TrieNode::default()));
        }
        let mpt_val = mpt_value_from_boxed(value);
        Self::insert_rec(root.as_mut().unwrap(), key, mpt_val);
        Ok(())
    }

    fn insert_rec(
        node_arc: &mut Arc<V2TrieNode>, key: KeyPart<'_>,
        mpt_val: MptValue<Box<[u8]>>,
    ) {
        enum Action {
            Arrived,
            Descent {
                rem_offset: usize,
                child_index: u8,
            },
            ChildNotFound {
                key_remaining: CompressedPathRaw,
                child_index: u8,
            },
            PathDiverted {
                key_child_index: Option<u8>,
                key_remaining: CompressedPathRaw,
                matched_path: CompressedPathRaw,
                unmatched_child_index: u8,
                unmatched_path_remaining: CompressedPathRaw,
            },
        }

        let action = match walk::<access_mode::Write, _>(
            key,
            &node_arc.compressed_path,
            node_arc.as_ref(),
        ) {
            WalkStop::Arrived => Action::Arrived,
            WalkStop::Descent {
                key_remaining,
                child_index,
                ..
            } => Action::Descent {
                rem_offset: key.len() - key_remaining.len(),
                child_index,
            },
            WalkStop::ChildNotFound {
                key_remaining,
                child_index,
            } => Action::ChildNotFound {
                key_remaining: CompressedPathRaw::new(
                    key_remaining.path_slice,
                    key_remaining.path_mask(),
                ),
                child_index,
            },
            WalkStop::PathDiverted {
                key_child_index,
                key_remaining,
                matched_path,
                unmatched_child_index,
                unmatched_path_remaining,
            } => Action::PathDiverted {
                key_child_index,
                key_remaining: CompressedPathRaw::new(
                    key_remaining.path_slice,
                    key_remaining.path_mask(),
                ),
                matched_path,
                unmatched_child_index,
                unmatched_path_remaining,
            },
        };

        match action {
            Action::Arrived => {
                let node = Arc::make_mut(node_arc);
                node.value = mpt_val;
                node.merkle = None;
            }
            Action::Descent {
                rem_offset,
                child_index,
            } => {
                let node = Arc::make_mut(node_arc);
                let child = node.children[child_index as usize]
                    .as_mut()
                    .expect("descent child must exist");
                Self::insert_rec(child, &key[rem_offset..], mpt_val);
                node.merkle = None;
            }
            Action::ChildNotFound {
                key_remaining,
                child_index,
            } => {
                let mut child = V2TrieNode::default();
                child.compressed_path = key_remaining;
                child.value = mpt_val;
                let node = Arc::make_mut(node_arc);
                node.set_child(child_index, Some(Arc::new(child)));
                node.merkle = None;
            }
            Action::PathDiverted {
                key_child_index,
                key_remaining,
                matched_path,
                unmatched_child_index,
                unmatched_path_remaining,
            } => {
                let mut new_node = V2TrieNode::default();
                new_node.compressed_path = matched_path;

                let mut old_arc = std::mem::replace(node_arc, Arc::new(V2TrieNode::default()));
                {
                    let old_node = Arc::make_mut(&mut old_arc);
                    old_node.compressed_path = unmatched_path_remaining;
                    old_node.merkle = None;
                }
                new_node.set_child(unmatched_child_index, Some(old_arc));

                match key_child_index {
                    None => {
                        new_node.value = mpt_val;
                    }
                    Some(ci) => {
                        let mut child = V2TrieNode::default();
                        child.compressed_path = key_remaining;
                        child.value = mpt_val;
                        new_node.set_child(ci, Some(Arc::new(child)));
                    }
                }
                *node_arc = Arc::new(new_node);
            }
        }
    }

    /// Physical delete matching v1 `SubTrieVisitor::delete` (used by `delete_test_only`).
    pub fn delete_physical(
        root: &mut Option<Arc<V2TrieNode>>, key: &[u8],
    ) -> Option<Box<[u8]>> {
        let root_arc = root.as_mut()?;
        let (old_val, remove_self) = Self::delete_rec(root_arc, key);
        if remove_self {
            *root = None;
        }
        old_val
    }

    fn delete_rec(
        node_arc: &mut Arc<V2TrieNode>, key: KeyPart<'_>,
    ) -> (Option<Box<[u8]>>, bool) {
        enum Action {
            NotFound,
            Arrived,
            Descent { rem_offset: usize, child_index: u8 },
        }

        let action = match walk::<access_mode::Read, _>(
            key,
            &node_arc.compressed_path,
            node_arc.as_ref(),
        ) {
            WalkStop::Arrived => Action::Arrived,
            WalkStop::Descent {
                key_remaining,
                child_index,
                ..
            } => Action::Descent {
                rem_offset: key.len() - key_remaining.len(),
                child_index,
            },
            _ => Action::NotFound,
        };

        match action {
            Action::NotFound => (None, false),
            Action::Arrived => {
                if !node_arc.has_value() {
                    return (None, false);
                }
                let old_val = node_arc.value_clone_boxed();
                if node_arc.children_count == 0 {
                    (old_val, true)
                } else if node_arc.children_count == 1 {
                    let (ci, child_arc) = node_arc.only_child().unwrap();
                    let merged_path = CompressedPathRaw::join_connected_paths(
                        &node_arc.compressed_path,
                        ci,
                        &child_arc.compressed_path,
                    );
                    let mut new_arc = child_arc.clone();
                    {
                        let merged = Arc::make_mut(&mut new_arc);
                        merged.compressed_path = merged_path;
                        merged.merkle = None;
                    }
                    *node_arc = new_arc;
                    (old_val, false)
                } else {
                    let node = Arc::make_mut(node_arc);
                    node.value = MptValue::None;
                    node.merkle = None;
                    (old_val, false)
                }
            }
            Action::Descent {
                rem_offset,
                child_index,
            } => {
                let (old_val, remove_child) = {
                    let node = Arc::make_mut(node_arc);
                    let child = node.children[child_index as usize]
                        .as_mut()
                        .expect("descent child must exist");
                    Self::delete_rec(child, &key[rem_offset..])
                };
                if old_val.is_none() {
                    return (None, false);
                }
                if remove_child {
                    let node = Arc::make_mut(node_arc);
                    node.set_child(child_index, None);
                    node.merkle = None;
                    if !node.has_value() && node.children_count == 0 {
                        return (old_val, true);
                    }
                    if !node.has_value() && node.children_count == 1 {
                        let (ci, child_arc) = node.only_child().unwrap();
                        let merged_path = CompressedPathRaw::join_connected_paths(
                            &node.compressed_path,
                            ci,
                            &child_arc.compressed_path,
                        );
                        let mut new_arc = child_arc.clone();
                        {
                            let merged = Arc::make_mut(&mut new_arc);
                            merged.compressed_path = merged_path;
                            merged.merkle = None;
                        }
                        *node_arc = new_arc;
                    }
                } else {
                    let node = Arc::make_mut(node_arc);
                    node.merkle = None;
                }
                (old_val, false)
            }
        }
    }

    /// Physical subtree delete matching v1 `SubTrieVisitor::delete_all`.
    pub fn delete_prefix_physical(
        root: &mut Option<Arc<V2TrieNode>>, prefix: &[u8],
    ) -> Option<Vec<MptKeyValue>> {
        let root_arc = root.as_mut()?;
        let (deleted, remove_self) =
            Self::delete_prefix_rec(root_arc, prefix, prefix);
        if remove_self {
            *root = None;
        }
        deleted
    }

    fn delete_prefix_rec(
        node_arc: &mut Arc<V2TrieNode>, full_prefix: &[u8], key_rem: &[u8],
    ) -> (Option<Vec<MptKeyValue>>, bool) {
        enum Action {
            NotFound,
            RemoveSubtree(CompressedPathRaw),
            Descent { rem_offset: usize, child_index: u8 },
        }

        let action = match walk::<access_mode::Write, _>(
            key_rem,
            &node_arc.compressed_path,
            node_arc.as_ref(),
        ) {
            WalkStop::ChildNotFound { .. } => Action::NotFound,
            WalkStop::Arrived => Action::RemoveSubtree(full_prefix.into()),
            WalkStop::PathDiverted {
                key_child_index,
                unmatched_child_index,
                unmatched_path_remaining,
                ..
            } => {
                if key_child_index.is_some() {
                    Action::NotFound
                } else {
                    Action::RemoveSubtree(CompressedPathRaw::join_connected_paths(
                        &full_prefix,
                        unmatched_child_index,
                        &unmatched_path_remaining,
                    ))
                }
            }
            WalkStop::Descent {
                key_remaining,
                child_index,
                ..
            } => Action::Descent {
                rem_offset: key_rem.len() - key_remaining.len(),
                child_index,
            },
        };

        match action {
            Action::NotFound => (None, false),
            Action::RemoveSubtree(key_prefix) => {
                let mut out = Vec::new();
                Self::collect_subtree(node_arc.as_ref(), key_prefix, &mut out);
                (Some(out), true)
            }
            Action::Descent {
                rem_offset,
                child_index,
            } => {
                let (deleted, remove_child) = {
                    let node = Arc::make_mut(node_arc);
                    let child = node.children[child_index as usize]
                        .as_mut()
                        .expect("descent child must exist");
                    Self::delete_prefix_rec(child, full_prefix, &key_rem[rem_offset..])
                };
                if deleted.is_none() {
                    return (None, false);
                }
                if remove_child {
                    let node = Arc::make_mut(node_arc);
                    node.set_child(child_index, None);
                    node.merkle = None;
                    if !node.has_value() && node.children_count == 0 {
                        return (deleted, true);
                    }
                    if !node.has_value() && node.children_count == 1 {
                        let (ci, child_arc) = node.only_child().unwrap();
                        let merged_path = CompressedPathRaw::join_connected_paths(
                            &node.compressed_path,
                            ci,
                            &child_arc.compressed_path,
                        );
                        let mut new_arc = child_arc.clone();
                        {
                            let merged = Arc::make_mut(&mut new_arc);
                            merged.compressed_path = merged_path;
                            merged.merkle = None;
                        }
                        *node_arc = new_arc;
                    }
                } else {
                    let node = Arc::make_mut(node_arc);
                    node.merkle = None;
                }
                (deleted, false)
            }
        }
    }

    /// Traverse all `(delta_key, value)` pairs with prefix `prefix`.
    /// Empty `value` represents a `TombStone`.
    pub fn traverse_prefix(
        root: &Option<Arc<V2TrieNode>>, prefix: &[u8],
    ) -> Option<Vec<MptKeyValue>> {
        let mut cur = root.as_ref()?;
        let mut rem = prefix;
        let key_prefix = loop {
            match walk::<access_mode::Write, _>(rem, &cur.compressed_path, cur.as_ref()) {
                WalkStop::ChildNotFound { .. } => return None,
                WalkStop::Arrived => break CompressedPathRaw::from(prefix),
                WalkStop::PathDiverted {
                    key_child_index,
                    unmatched_child_index,
                    unmatched_path_remaining,
                    ..
                } => {
                    if key_child_index.is_some() {
                        return None;
                    }
                    break CompressedPathRaw::join_connected_paths(
                        &prefix,
                        unmatched_child_index,
                        &unmatched_path_remaining,
                    );
                }
                WalkStop::Descent {
                    key_remaining,
                    child_node,
                    ..
                } => {
                    rem = key_remaining;
                    cur = child_node;
                }
            }
        };

        let mut out = Vec::new();
        Self::collect_subtree(cur.as_ref(), key_prefix, &mut out);
        Some(out)
    }

    /// Iterate every `(delta_key, value)` pair in the trie (empty value = TombStone).
    pub fn iterate_all(root: &Option<Arc<V2TrieNode>>) -> Vec<MptKeyValue> {
        let Some(root_node) = root.as_ref() else {
            return Vec::new();
        };
        let mut out = Vec::new();
        let initial_prefix = root_node.compressed_path.clone();
        Self::collect_subtree(root_node.as_ref(), initial_prefix, &mut out);
        out
    }

    fn collect_subtree(
        node: &V2TrieNode, key_prefix: CompressedPathRaw, out: &mut Vec<MptKeyValue>,
    ) {
        if let Some(val) = node.value_clone_boxed() {
            debug_assert!(CompressedPathRaw::has_second_nibble(
                key_prefix.path_mask()
            ));
            out.push((key_prefix.path_slice().to_vec(), val));
        }
        for (i, maybe_child) in node.children.iter().enumerate() {
            if let Some(child) = maybe_child {
                let child_prefix = CompressedPathRaw::join_connected_paths(
                    &key_prefix,
                    i as u8,
                    &child.compressed_path,
                );
                Self::collect_subtree(child.as_ref(), child_prefix, out);
            }
        }
    }

    /// Compute and cache the exact Conflux Merkle root for `root`.
    /// Clean subtrees (already cached `merkle: Some(h)`) return in O(1).
    pub fn compute_merkle(
        root: &mut Option<Arc<V2TrieNode>>, allow_parallel: bool,
    ) -> MerkleHash {
        let Some(root_arc) = root.as_mut() else {
            return MERKLE_NULL_NODE;
        };
        Self::compute_merkle_rec(root_arc, allow_parallel, 0)
    }

    fn compute_merkle_rec(
        node_arc: &mut Arc<V2TrieNode>, allow_parallel: bool, depth: usize,
    ) -> MerkleHash {
        if let Some(cached) = node_arc.merkle {
            return cached;
        }
        let node = Arc::make_mut(node_arc);
        let children_merkles = if node.children_count > 0 {
            let mut table: ChildrenMerkleTable = [MERKLE_NULL_NODE; CHILDREN_COUNT];
            if allow_parallel && depth == 0 {
                let dirty_children = node
                    .children
                    .iter()
                    .filter(|c| c.as_ref().is_some_and(|n| n.merkle.is_none()))
                    .count();
                if dirty_children >= 2 {
                    storage_thread_pool().install(|| {
                        node.children
                            .par_iter_mut()
                            .zip(table.par_iter_mut())
                            .for_each(|(slot, out)| {
                                if let Some(child) = slot.as_mut() {
                                    *out = Self::compute_merkle_rec(child, false, depth + 1);
                                }
                            });
                    });
                } else {
                    for (i, slot) in node.children.iter_mut().enumerate() {
                        if let Some(child) = slot.as_mut() {
                            table[i] = Self::compute_merkle_rec(child, false, depth + 1);
                        }
                    }
                }
            } else {
                for (i, slot) in node.children.iter_mut().enumerate() {
                    if let Some(child) = slot.as_mut() {
                        table[i] = Self::compute_merkle_rec(child, false, depth + 1);
                    }
                }
            }
            Some(table)
        } else {
            None
        };

        let path_without_first_nibble =
            CompressedPathRaw::second_nibble(node.compressed_path.path_mask())
                != CompressedPathRaw::NO_MISSING_NIBBLE;
        let hash = mpt_compute_merkle(
            node.compressed_path.as_ref(),
            path_without_first_nibble,
            children_merkles.as_ref(),
            node.value_as_slice(),
        );
        node.merkle = Some(hash);
        hash
    }

    /// Generate a `TrieProof` matching v1 `SubTrieVisitor::get_proof`.
    pub fn get_proof(root: &Option<Arc<V2TrieNode>>, key: &[u8]) -> Option<TrieProof> {
        let mut cur = root.as_ref()?;
        let mut remaining = key;
        let mut path_without_first_nibble = false;
        let mut proof_nodes = Vec::new();

        loop {
            let next = match walk::<access_mode::Read, _>(
                remaining,
                &cur.compressed_path,
                cur.as_ref(),
            ) {
                WalkStop::Descent {
                    key_remaining,
                    child_node,
                    ..
                } => Some((key_remaining, child_node)),
                _ => None,
            };

            let mut merkles: ChildrenMerkleTable = [MERKLE_NULL_NODE; CHILDREN_COUNT];
            let mut has_any = false;
            for (i, slot) in cur.children.iter().enumerate() {
                if let Some(child) = slot {
                    has_any = true;
                    let h = if let Some(h) = child.merkle {
                        h
                    } else {
                        let mut cloned = child.clone();
                        Self::compute_merkle_rec(&mut cloned, false, 1)
                    };
                    merkles[i] = h;
                }
            }
            let children_table: VanillaChildrenTable<MerkleHash> =
                if has_any { Some(merkles) } else { None }.into();
            let maybe_value = cur.value_clone_boxed();
            let compressed_path = cur.compressed_path.clone();
            let this_without_first = path_without_first_nibble;
            path_without_first_nibble =
                CompressedPathRaw::has_second_nibble(compressed_path.path_mask());

            proof_nodes.push(TrieProofNode::new(
                children_table,
                maybe_value,
                compressed_path,
                this_without_first,
            ));

            match next {
                Some((key_remaining, child_node)) => {
                    remaining = key_remaining;
                    cur = child_node;
                }
                None => break,
            }
        }

        TrieProof::new(proof_nodes).ok()
    }

    /// Serialize a node subtree into flat `(row_number, bytes)` records for
    /// binary big-endian persistence in `CF_WINDOW_DELTA`.
    pub fn serialize_node(
        node: &V2TrieNode, next_row: &mut u64,
        seen: &mut HashMap<usize, u64>,
        out: &mut Vec<(u64, Vec<u8>)>,
    ) -> u64 {
        let ptr = node as *const V2TrieNode as usize;
        if let Some(&existing_row) = seen.get(&ptr) {
            return existing_row;
        }

        let mut child_rows = [0u64; CHILDREN_COUNT];
        let mut child_present = 0u16;
        for (i, slot) in node.children.iter().enumerate() {
            if let Some(child) = slot {
                let row =
                    Self::serialize_node(child.as_ref(), next_row, seen, out);
                child_rows[i] = row;
                child_present |= 1u16 << i;
            }
        }

        let row = *next_row;
        *next_row += 1;
        seen.insert(ptr, row);

        let path_slice = node.compressed_path.path_slice();
        let mut buf = Vec::with_capacity(64 + path_slice.len());
        buf.push(node.compressed_path.path_mask());
        buf.extend_from_slice(&(path_slice.len() as u16).to_be_bytes());
        buf.extend_from_slice(path_slice);

        match &node.value {
            MptValue::None => buf.push(0),
            MptValue::TombStone => buf.push(1),
            MptValue::Some(v) => {
                buf.push(2);
                buf.extend_from_slice(&(v.len() as u32).to_be_bytes());
                buf.extend_from_slice(v);
            }
        }

        match node.merkle {
            None => buf.push(0),
            Some(h) => {
                buf.push(1);
                buf.extend_from_slice(h.as_bytes());
            }
        }

        buf.extend_from_slice(&child_present.to_be_bytes());
        for i in 0..CHILDREN_COUNT {
            if (child_present & (1u16 << i)) != 0 {
                buf.extend_from_slice(&child_rows[i].to_be_bytes());
            }
        }

        out.push((row, buf));
        row
    }

    pub fn deserialize_node(
        row: u64, map: &std::collections::HashMap<u64, Vec<u8>>,
        cache: &mut std::collections::HashMap<u64, Arc<V2TrieNode>>,
    ) -> Result<Arc<V2TrieNode>> {
        if let Some(existing) = cache.get(&row) {
            return Ok(existing.clone());
        }
        let buf = map
            .get(&row)
            .ok_or_else(|| Error::Msg(format!("missing v2 window delta row {}", row)))?;
        let mut pos = 0;
        let path_mask = buf[pos];
        pos += 1;
        let path_len = u16::from_be_bytes([buf[pos], buf[pos + 1]]) as usize;
        pos += 2;
        let compressed_path = CompressedPathRaw::new(&buf[pos..pos + path_len], path_mask);
        pos += path_len;

        let value = match buf[pos] {
            0 => {
                pos += 1;
                MptValue::None
            }
            1 => {
                pos += 1;
                MptValue::TombStone
            }
            2 => {
                pos += 1;
                let vlen = u32::from_be_bytes([
                    buf[pos],
                    buf[pos + 1],
                    buf[pos + 2],
                    buf[pos + 3],
                ]) as usize;
                pos += 4;
                let v = buf[pos..pos + vlen].to_vec().into_boxed_slice();
                pos += vlen;
                MptValue::Some(v)
            }
            tag => {
                return Err(Error::Msg(format!("invalid v2 node value tag {}", tag)).into());
            }
        };

        let merkle = match buf[pos] {
            0 => {
                pos += 1;
                None
            }
            1 => {
                pos += 1;
                let mut h = MerkleHash::zero();
                h.as_bytes_mut().copy_from_slice(&buf[pos..pos + 32]);
                pos += 32;
                Some(h)
            }
            tag => {
                return Err(Error::Msg(format!("invalid v2 node merkle tag {}", tag)).into());
            }
        };

        let child_present = u16::from_be_bytes([buf[pos], buf[pos + 1]]);
        pos += 2;
        let mut node = V2TrieNode {
            compressed_path,
            value,
            children: Default::default(),
            children_count: 0,
            merkle,
        };
        for i in 0..CHILDREN_COUNT {
            if (child_present & (1u16 << i)) != 0 {
                let mut arr = [0u8; 8];
                arr.copy_from_slice(&buf[pos..pos + 8]);
                pos += 8;
                let child_row = u64::from_be_bytes(arr);
                let child_arc = Self::deserialize_node(child_row, map, cache)?;
                node.set_child(i as u8, Some(child_arc));
            }
        }

        let arc = Arc::new(node);
        cache.insert(row, arc.clone());
        Ok(arc)
    }
}
