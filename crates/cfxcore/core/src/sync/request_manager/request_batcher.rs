use crate::{
    sync::{
        message::{GetBlockHashesByEpoch, GetBlockHeaders, GetBlocks},
        request_manager::Request,
    },
    NodeType,
};
use cfx_types::H256;
use std::{cmp::min, time::Duration};

const DEFAULT_REQUEST_BATCHER_BUCKET_NUMBER: usize = 30;
const DEFAULT_REQUEST_HEADER_BATCH_SIZE: usize = 256;
const DEFAULT_REQUEST_BLOCK_BATCH_SIZE: usize = 128;
const DEFAULT_REQUEST_EPOCH_BATCH_SIZE: usize = 64;

/// Submit as many immediate header batches as peer quota allows and return
/// any unsent items with their keys still reserved.
pub(super) fn submit_initial_batch(
    mut request: Box<dyn Request>,
    mut submit: impl FnMut(Box<dyn Request>) -> Result<(), Box<dyn Request>>,
) -> Option<Box<dyn Request>> {
    let limit = DEFAULT_REQUEST_HEADER_BATCH_SIZE;
    let Some(headers) = request
        .as_any_mut()
        .downcast_mut::<GetBlockHeaders>()
        .filter(|headers| headers.hashes.len() > limit)
    else {
        return submit(request).err();
    };

    while !headers.hashes.is_empty() {
        let batch_len = min(limit, headers.hashes.len());
        let batch = GetBlockHeaders {
            request_id: 0,
            hashes: headers.hashes[..batch_len].to_vec(),
        };
        if submit(Box::new(batch)).is_err() {
            // Keep the rejected batch and all remaining hashes for retry.
            return Some(request);
        }
        headers.hashes.drain(..batch_len);
    }
    None
}

/// Batch requests that are going to be resent.
/// Resent requests include: `GetBlockHeaders`, `GetBlockTxn`,
/// `GetBlockHashesByEpoch`, and `GetBlocks`. `GetBlockTxn` only includes one
/// block so cannot be batched.
/// TODO: Exclude failing peers for requests and batch based on peers.
pub struct RequestBatcher {
    /// Hashes in header requests
    headers: DelayBucket<H256>,

    /// Hashes in block requests
    /// TODO Handle with_public.
    blocks: DelayBucket<H256>,

    /// Epoch numbers in epoch requests
    epochs: DelayBucket<u64>,

    original_requests: Vec<(Duration, Box<dyn Request>)>,
}

impl RequestBatcher {
    pub fn new(bucket_size: Duration) -> Self {
        Self {
            headers: DelayBucket::new(
                DEFAULT_REQUEST_BATCHER_BUCKET_NUMBER,
                bucket_size,
            ),
            blocks: DelayBucket::new(
                DEFAULT_REQUEST_BATCHER_BUCKET_NUMBER,
                bucket_size,
            ),
            epochs: DelayBucket::new(
                DEFAULT_REQUEST_BATCHER_BUCKET_NUMBER,
                bucket_size,
            ),
            original_requests: Vec::new(),
        }
    }

    /// Insert request and its delay into this batcher
    /// TODO Remove these downcast.
    pub fn insert(&mut self, delay: Duration, mut request: Box<dyn Request>) {
        if let Some(header_req) =
            request.as_any_mut().downcast_mut::<GetBlockHeaders>()
        {
            self.headers.insert(&mut header_req.hashes, delay);
        } else if let Some(block_req) =
            request.as_any_mut().downcast_mut::<GetBlocks>()
        {
            self.blocks.insert(&mut block_req.hashes, delay);
        } else if let Some(epoch_req) =
            request.as_any_mut().downcast_mut::<GetBlockHashesByEpoch>()
        {
            self.epochs.insert(&mut epoch_req.epochs, delay);
        } else {
            self.original_requests.push((delay, request));
        }
    }

    /// Batch inserted requests according to their request types.
    /// Requests with close delays are batched together.
    pub fn get_batched_requests(
        mut self, prefer_archive_node_for_blocks: bool,
    ) -> impl Iterator<Item = (Duration, Box<dyn Request>)> {
        let mut requests = Vec::new();
        for (delay, hashes) in
            self.headers.batch_iter(DEFAULT_REQUEST_HEADER_BATCH_SIZE)
        {
            requests.push((
                delay,
                Box::new(GetBlockHeaders {
                    request_id: 0,
                    hashes,
                }) as Box<dyn Request>,
            ));
        }
        let preferred_node_type = if prefer_archive_node_for_blocks {
            Some(NodeType::Archive)
        } else {
            None
        };
        for (delay, hashes) in
            self.blocks.batch_iter(DEFAULT_REQUEST_BLOCK_BATCH_SIZE)
        {
            requests.push((
                delay,
                Box::new(GetBlocks {
                    request_id: 0,
                    with_public: false,
                    hashes,
                    preferred_node_type: preferred_node_type.clone(),
                }) as Box<dyn Request>,
            ));
        }
        for (delay, epochs) in
            self.epochs.batch_iter(DEFAULT_REQUEST_EPOCH_BATCH_SIZE)
        {
            requests.push((
                delay,
                Box::new(GetBlockHashesByEpoch {
                    request_id: 0,
                    epochs,
                }) as Box<dyn Request>,
            ));
        }
        requests.append(&mut self.original_requests);
        requests.into_iter()
    }
}

/// Store requests with close delay to the same buckets.
struct DelayBucket<T> {
    /// Each bucket keeps the sum of request delays and the flattened request
    /// set in the bucket.
    buckets: Vec<(Duration, Vec<T>)>,

    /// requests with delay in [i*bucket_size, (i+1)*bucket_size) is stored in
    /// buckets i
    bucket_size: Duration,
}

impl<T> DelayBucket<T> {
    fn new(bucket_number: usize, bucket_size: Duration) -> Self {
        let mut buckets = Vec::with_capacity(bucket_number);
        for _ in 0..bucket_number {
            buckets.push((Duration::default(), Vec::new()));
        }
        Self {
            buckets,
            bucket_size,
        }
    }

    fn insert(&mut self, new_requests: &mut Vec<T>, delay: Duration) {
        let bucket_index = min(
            (delay.as_millis() / self.bucket_size.as_millis()) as usize,
            self.buckets.len() - 1,
        );
        let (delay_sum, requests) = &mut self.buckets[bucket_index];
        *delay_sum += delay * new_requests.len() as u32;
        requests.append(new_requests);
    }
}

impl<T: Clone> DelayBucket<T> {
    /// Return the batched requests with the given batch_size.
    /// The delay is the average of all requests in this bucket.
    fn batch_iter(
        &self, batch_size: usize,
    ) -> impl Iterator<Item = (Duration, Vec<T>)> {
        let mut batches = Vec::new();
        for (delay_sum, bucket) in &self.buckets {
            if bucket.is_empty() {
                continue;
            }
            let delay = *delay_sum / bucket.len() as u32;
            for batch in bucket.chunks(batch_size) {
                batches.push((delay, batch.to_vec()));
            }
        }
        batches.into_iter()
    }
}

#[test]
fn only_the_first_header_batch_is_submitted_immediately() {
    use crate::sync::message::KeyContainer;

    fn hashes_of(req: &dyn Request) -> &[H256] {
        let headers = req.as_any().downcast_ref::<GetBlockHeaders>().unwrap();
        &headers.hashes
    }

    let limit = DEFAULT_REQUEST_HEADER_BATCH_SIZE;
    let hashes: Vec<_> =
        (0..=2 * limit as u64).map(H256::from_low_u64_be).collect();
    let mut request = GetBlockHeaders {
        request_id: 0,
        hashes: hashes.clone(),
    };
    request.hashes.push(hashes[0]);
    request.with_inflight(&KeyContainer::default());

    // Only the first batch is accepted; remainder stays reserved.
    let mut calls = 0;
    let remaining = submit_initial_batch(Box::new(request.clone()), |first| {
        calls += 1;
        if calls == 1 {
            assert_eq!(hashes_of(first.as_ref()), &hashes[..limit]);
            Ok(())
        } else {
            Err(first)
        }
    })
    .unwrap();
    assert_eq!(calls, 2);
    assert_eq!(hashes_of(remaining.as_ref()), &hashes[limit..]);

    // When quota allows, all batches are dispatched immediately in one call.
    let mut dispatched = Vec::new();
    let none_left = submit_initial_batch(Box::new(request.clone()), |batch| {
        dispatched.extend_from_slice(hashes_of(batch.as_ref()));
        Ok(())
    });
    assert!(none_left.is_none());
    assert_eq!(dispatched, hashes);

    let rejected = submit_initial_batch(Box::new(request), Err).unwrap();
    assert_eq!(hashes_of(rejected.as_ref()), hashes);
}

#[test]
fn test_bucket_batch() {
    let mut bucket = DelayBucket::<usize>::new(5, Duration::from_secs(1));
    bucket.insert(&mut vec![1, 2, 3, 4, 5], Duration::from_millis(500));
    let mut iter = bucket.batch_iter(2);
    let item1 = iter.next();
    assert!(item1.is_some());
    let item1 = item1.unwrap();
    assert_eq!(item1.0, Duration::from_millis(500));
    assert_eq!(item1.1, vec![1, 2]);
    iter.next();
    let item3 = iter.next();
    assert!(item3.is_some());
    assert_eq!(item3.unwrap().1, vec![5]);
    let item4 = iter.next();
    assert!(item4.is_none());
}
