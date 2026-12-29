// Copyright 2019 Conflux Foundation. All rights reserved.
// Conflux is free software and distributed under GNU General Public License.
// See http://www.gnu.org/licenses/

#[derive(Clone)]
pub struct DeltaMptIterator {
    pub mpt: Arc<DeltaMpt>,
    pub maybe_root_node: Option<NodeRefDeltaMpt>,
}

impl DeltaMptIterator {
    pub fn iterate<'a, DeltaMptDumper: KVInserter<MptKeyValue>>(
        &self, dumper: &mut DeltaMptDumper,
    ) -> Result<()> {
        match &self.maybe_root_node {
            None => {}
            Some(root_node) => {
                let arc_db = self.mpt.get_arc_db()?;
                let db = &mut *arc_db.to_owned_read()?;
                let owned_node_set = Default::default();
                let mut cow_root_node = CowNodeRef::new(
                    root_node.clone(),
                    &owned_node_set,
                    self.mpt.get_mpt_id(),
                );
                let guarded_trie_node =
                    GuardedValue::take(cow_root_node.get_trie_node(
                        self.mpt.get_node_memory_manager(),
                        &self.mpt.get_node_memory_manager().get_allocator(),
                        db,
                    )?);
                cow_root_node.iterate_internal(
                    &owned_node_set,
                    &self.mpt,
                    guarded_trie_node,
                    CompressedPathRaw::new_zeroed(0, 0),
                    dumper,
                    db,
                )?;
            }
        }

        Ok(())
    }

    /// Collect all key-value pairs in parallel partitioned by snapshot shard.
    pub fn collect_sharded_for_snapshot(
        &self, num_shards: usize,
    ) -> Result<Vec<(Vec<(Vec<u8>, Box<[u8]>)>, Vec<Vec<u8>>)>> {
        let mut buckets: Vec<(Vec<(Vec<u8>, Box<[u8]>)>, Vec<Vec<u8>>)> =
            (0..num_shards)
                .map(|_| (Vec::new(), Vec::new()))
                .collect();

        let Some(root_node) = self.maybe_root_node.as_ref() else {
            return Ok(buckets);
        };

        let arc_db = self.mpt.get_arc_db()?;
        let owned_node_set = Default::default();
        let node_memory_manager = self.mpt.get_node_memory_manager();
        let allocator = node_memory_manager.get_allocator();
        let mut cow_root_node = CowNodeRef::new(
            root_node.clone(),
            &owned_node_set,
            self.mpt.get_mpt_id(),
        );

        let (root_path, root_val, children) = {
            let db = &mut *arc_db.to_owned_read()?;
            let root_node_ref = cow_root_node.get_trie_node(
                node_memory_manager,
                &allocator,
                db,
            )?;
            let path = CompressedPathRaw::from(
                root_node_ref.compressed_path_ref(),
            );
            let val = if root_node_ref.has_value() {
                Some(root_node_ref.value_clone().unwrap())
            } else {
                None
            };
            let children_table = root_node_ref.children_table.clone();
            drop(root_node_ref);
            let children: Vec<(u8, NodeRefDeltaMpt)> = children_table
                .iter()
                .map(|(i, nr)| (i, (*nr).into()))
                .collect();
            (path, val, children)
        };

        // Fall back to serial traversal for small or spine-only roots.
        if root_path.path_steps() > 0 || children.len() < 2 {
            drop(allocator);
            struct BucketInserter<'a> {
                buckets: &'a mut [(Vec<(Vec<u8>, Box<[u8]>)>, Vec<Vec<u8>>)],
                num_shards: usize,
            }
            impl KVInserter<MptKeyValue> for BucketInserter<'_> {
                fn push(&mut self, x: MptKeyValue) -> Result<()> {
                    let (mpt_key, value) = x;
                    let snapshot_key =
                        StorageKeyWithSpace::from_delta_mpt_key(&mpt_key)
                            .to_key_bytes();
                    let shard = key_to_shard_id(&snapshot_key, self.num_shards);
                    if !value.is_empty() {
                        self.buckets[shard].0.push((snapshot_key, value));
                    } else {
                        self.buckets[shard].1.push(snapshot_key);
                    }
                    Ok(())
                }
            }
            let mut inserter = BucketInserter {
                buckets: &mut buckets,
                num_shards,
            };
            self.iterate(&mut inserter)?;
            return Ok(buckets);
        }

        if let Some(val) = root_val {
            assert!(CompressedPathRaw::has_second_nibble(root_path.path_mask()));
            let snapshot_key =
                StorageKeyWithSpace::from_delta_mpt_key(root_path.path_slice())
                    .to_key_bytes();
            let shard = key_to_shard_id(&snapshot_key, num_shards);
            if !val.is_empty() {
                buckets[shard].0.push((snapshot_key, val));
            } else {
                buckets[shard].1.push(snapshot_key);
            }
        }
        drop(allocator);

        let mpt = &self.mpt;
        let mpt_id = mpt.get_mpt_id();
        let branch_results: Vec<
            Result<Vec<(Vec<(Vec<u8>, Box<[u8]>)>, Vec<Vec<u8>>)>>,
        > = storage_thread_pool().install(|| {
            children
                .into_par_iter()
                .map(|(i, child_ref)| {
                    let mut local_buckets: Vec<(
                        Vec<(Vec<u8>, Box<[u8]>)>,
                        Vec<Vec<u8>>,
                    )> = (0..num_shards)
                        .map(|_| (Vec::new(), Vec::new()))
                        .collect();
                    struct LocalInserter<'a> {
                        buckets:
                            &'a mut [(Vec<(Vec<u8>, Box<[u8]>)>, Vec<Vec<u8>>)],
                        num_shards: usize,
                    }
                    impl KVInserter<MptKeyValue> for LocalInserter<'_> {
                        fn push(&mut self, x: MptKeyValue) -> Result<()> {
                            let (mpt_key, value) = x;
                            let snapshot_key =
                                StorageKeyWithSpace::from_delta_mpt_key(
                                    &mpt_key,
                                )
                                .to_key_bytes();
                            let shard =
                                key_to_shard_id(&snapshot_key, self.num_shards);
                            if !value.is_empty() {
                                self.buckets[shard]
                                    .0
                                    .push((snapshot_key, value));
                            } else {
                                self.buckets[shard].1.push(snapshot_key);
                            }
                            Ok(())
                        }
                    }

                    let local_db = arc_db.clone_pinned();
                    let db = &mut *local_db.to_owned_read()?;
                    let local_owned = Default::default();
                    let mut cow_child =
                        CowNodeRef::new(child_ref, &local_owned, mpt_id);
                    let allocator =
                        mpt.get_node_memory_manager().get_allocator();
                    let child_node = cow_child.get_trie_node(
                        mpt.get_node_memory_manager(),
                        &allocator,
                        db,
                    )?;
                    let key_prefix = CompressedPathRaw::join_connected_paths(
                        &root_path,
                        i,
                        &child_node.compressed_path_ref(),
                    );
                    let child_node = GuardedValue::take(child_node);
                    let mut inserter = LocalInserter {
                        buckets: &mut local_buckets,
                        num_shards,
                    };
                    cow_child.iterate_internal(
                        &local_owned,
                        mpt,
                        child_node,
                        key_prefix,
                        &mut inserter,
                        db,
                    )?;
                    Ok(local_buckets)
                })
                .collect()
        });

        for local in branch_results {
            for (shard, (sets, deletes)) in local?.into_iter().enumerate() {
                buckets[shard].0.extend(sets);
                buckets[shard].1.extend(deletes);
            }
        }

        Ok(buckets)
    }
}

use crate::{
    impls::{
        delta_mpt::{
            storage_thread_pool, CowNodeRef, DeltaMpt, NodeRefDeltaMpt,
        },
        errors::Result,
        merkle_patricia_trie::{
            trie_node::TrieNodeTrait, CompressedPathRaw, CompressedPathTrait,
            KVInserter, MptKeyValue,
        },
        storage_db::kvdb_sqlite_sharded::key_to_shard_id,
    },
    utils::guarded_value::GuardedValue,
};
use primitives::StorageKeyWithSpace;
use rayon::prelude::*;
use std::sync::Arc;
