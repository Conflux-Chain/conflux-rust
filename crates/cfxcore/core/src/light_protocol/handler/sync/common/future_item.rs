// Copyright 2019 Conflux Foundation. All rights reserved.
// Conflux is free software and distributed under GNU General Public License.
// See http://www.gnu.org/licenses/

use crate::{
    channel::BlameVerificationChannel,
    light_protocol::error::{ClonableError, Error},
};
use cfx_parameters::{
    consensus::DEFERRED_STATE_EPOCH_COUNT, light::CACHE_TIMEOUT,
};
use futures::FutureExt;
use lru_time_cache::LruCache;
use parking_lot::RwLock;
use std::{
    future::Future,
    hash::Hash,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll, Waker},
};

pub enum PendingItem<Item, Err> {
    Ready(Item),
    Pending(Vec<Waker>),
    Error(Err),
}

impl<Item, Err> PendingItem<Item, Err> {
    pub fn pending() -> Self { Self::Pending(vec![]) }

    pub fn clear_error(&mut self) {
        if let Self::Error(_) = self {
            *self = Self::pending();
        }
    }

    // NOTE: `set` has to be called in a thread-safe environment
    pub fn set(&mut self, item: Item) {
        match self {
            Self::Ready(_old) => {
                // FIXME: we might want to check if old == item and raise an
                // error if not. This, however, would require that T : Eq.
                // This should not happen unless there are deep chain reorgs.
            }
            Self::Pending(ws) => {
                // move `ws` out
                let ws = std::mem::replace(ws, Vec::<Waker>::new());

                // transform `self`
                *self = Self::Ready(item);

                // notify waiting futures
                for w in ws {
                    w.wake();
                }
            }
            Self::Error(_) => {
                // if we managed to verify the item, we do not care about the
                // error anymore. wakers must have been notified when `self` was
                // set to `Error`, so they either received an error or haven't
                // polled yet.
                *self = Self::Ready(item);
            }
        }
    }

    // NOTE: `set_error` has to be called in a thread-safe environment
    pub fn set_error(&mut self, err: Err) {
        match self {
            Self::Ready(_) => {
                // if we already have a verified value, we do not care about
                // errors anymore
            }
            Self::Pending(ws) => {
                // move `ws` out
                let ws = std::mem::replace(ws, Vec::<Waker>::new());

                // transform `self`
                *self = Self::Error(err);

                // notify waiting futures
                for w in ws {
                    w.wake();
                }
            }
            Self::Error(_) => {
                *self = Self::Error(err);
            }
        }
    }
}

impl<Item: Clone, Err: Clone> PendingItem<Item, Err> {
    // NOTE: `poll` has to be called in a thread-safe environment
    fn poll(&mut self, ctx: &mut Context) -> Poll<Result<Item, Err>> {
        match self {
            Self::Ready(item) => Poll::Ready(Ok(item.clone())),
            Self::Pending(ws) => {
                // FIXME: is it safe to keep old wakers?
                ws.push(ctx.waker().clone());
                Poll::Pending
            }
            Self::Error(e) => Poll::Ready(Err(e.clone())),
        }
    }
}

pub struct FutureItem<K, V, E> {
    key: K,
    verified: Arc<RwLock<LruCache<K, PendingItem<V, E>>>>,
}

impl<K, V, E> FutureItem<K, V, E> {
    pub fn new(
        key: K, verified: Arc<RwLock<LruCache<K, PendingItem<V, E>>>>,
    ) -> FutureItem<K, V, E> {
        FutureItem { key, verified }
    }
}

impl<K, V, E> Future for FutureItem<K, V, E>
where
    K: Clone + Eq + Hash + Ord,
    V: Clone,
    E: Clone + From<Error>,
{
    type Output = Result<V, E>;

    fn poll(self: Pin<&mut Self>, ctx: &mut Context) -> Poll<Self::Output> {
        // Callers insert or verify an entry before creating `FutureItem`.
        // Never resurrect an expired entry into an orphan `Pending` slot
        // without a matching in-flight request.
        match self.verified.write().get_mut(&self.key) {
            Some(item) => item.poll(ctx),
            None => Poll::Ready(Err(Error::InternalError(
                "Cached light query expired".into(),
            )
            .into())),
        }
    }
}

// A successful proof is reusable only on the pivot history that verified it.
// Block/transaction bodies keyed by their own hash use FutureItem directly.
#[derive(Clone)]
struct Verified<V> {
    revision: u64,
    height: u64,
    value: V,
}

pub struct WitnessCache<K, V> {
    entries: Arc<RwLock<LruCache<K, PendingItem<Verified<V>, ClonableError>>>>,
    decisions: Arc<BlameVerificationChannel>,
}

impl<K: Clone + Eq + Hash + Ord, V: Clone> WitnessCache<K, V> {
    pub fn new(decisions: Arc<BlameVerificationChannel>) -> Self {
        Self {
            entries: Arc::new(RwLock::new(LruCache::with_expiry_duration(
                *CACHE_TIMEOUT,
            ))),
            decisions,
        }
    }

    pub fn len(&self) -> usize { self.entries.read().len() }

    pub fn get(&self, key: &K) -> Option<V> {
        match self.entries.write().get(key) {
            Some(PendingItem::Ready(item))
                if self
                    .decisions
                    .unchanged_through(item.revision, item.height) =>
            {
                Some(item.value.clone())
            }
            _ => None,
        }
    }

    pub fn request(
        &self, key: K, send: &dyn Fn(),
    ) -> impl Future<Output = Result<V, Error>> {
        let mut cache = self.entries.write();
        let decisions = self.decisions.clone();
        let revision = decisions.revision();
        let needed = match cache.get(&key) {
            Some(PendingItem::Pending(_)) => false,
            Some(PendingItem::Ready(item)) => {
                item.revision != revision
                    && !decisions.unchanged_through(item.revision, item.height)
            }
            _ => true,
        };
        if needed {
            cache.insert(key.clone(), PendingItem::pending());
            drop(cache);
            send();
        }
        FutureItem::new(key, self.entries.clone()).map(move |result| {
            let item = result.map_err(Into::<Error>::into)?;
            // Both the request and its answer must survive each intervening
            // rewind.
            if !decisions
                .unchanged_through(revision.min(item.revision), item.height)
            {
                return Err(Error::InternalError(
                    "Pivot changed during light query".into(),
                ));
            }
            Ok(item.value)
        })
    }

    pub fn validate_and_store(
        &self, key: K, epoch: u64, verify: impl FnOnce() -> Result<V, Error>,
        on_store: impl FnOnce(),
    ) -> Result<(), Error> {
        let height = epoch.saturating_add(DEFERRED_STATE_EPOCH_COUNT);
        let revision = self.decisions.revision();
        let result = verify();
        let mut cache = self.entries.write();
        let entry = cache.entry(key).or_insert(PendingItem::pending());
        let result = if self.decisions.unchanged_through(revision, height) {
            result
        } else {
            Err(Error::InternalError(
                "Pivot changed during light verification".into(),
            ))
        };
        match result {
            Ok(value) => {
                // Retire the in-flight request before exposing `Ready` so a
                // racing rewind + re-request cannot observe `Ready` while the
                // old flight still suppresses sending a replacement.
                on_store();
                entry.set(Verified {
                    revision,
                    height,
                    value,
                });
                Ok(())
            }
            Err(error) => {
                let error = ClonableError::from(error);
                entry.set_error(error.clone());
                Err(error.into())
            }
        }
    }

    pub fn clean_up(&self)
    where K: Default {
        self.entries.write().get(&K::default());
    }
}

#[cfg(test)]
mod tests {
    use super::{FutureItem, PendingItem, WitnessCache};
    use crate::{
        channel::BlameVerification,
        light_protocol::error::{ClonableError, Error},
        Notifications,
    };
    use futures::{future::join3, FutureExt};
    use lru_time_cache::LruCache;
    use parking_lot::RwLock;
    use std::{sync::Arc, time::Duration};
    use tokio::{runtime::Runtime, time::sleep};

    #[test]
    fn cached_answers_follow_their_verified_prefix() {
        let decisions =
            Notifications::init().blame_verification_results.clone();
        let cache = WitnessCache::new(decisions.clone());
        let height = super::DEFERRED_STATE_EPOCH_COUNT + 7;
        let rewind = |first| {
            decisions.send(BlameVerification::RevertFrom(first));
            decisions.rewind_applied();
        };
        let retire = || assert!(cache.entries.try_read().is_none());
        let first = cache.request(7, &|| {});
        let second = cache.request(7, &|| panic!("duplicate request"));
        cache.validate_and_store(7, 7, || Ok(45), retire).unwrap();
        rewind(height + 1);
        assert_eq!(first.now_or_never().unwrap().unwrap(), 45);
        rewind(height);
        assert!(second.now_or_never().unwrap().is_err());
        assert!(cache.get(&7).is_none());

        let retry = cache.request(7, &|| {});
        let verify = || {
            rewind(height);
            Ok(52)
        };
        assert!(cache
            .validate_and_store(7, 7, verify, || panic!(
                "retired invalid proof"
            ))
            .is_err());
        assert!(retry.now_or_never().unwrap().is_err());
        let fresh = cache.request(7, &|| {});
        cache.validate_and_store(7, 7, || Ok(53), retire).unwrap();
        assert_eq!(fresh.now_or_never().unwrap().unwrap(), 53);
    }

    #[test]
    fn polling_an_evicted_hit_does_not_recreate_pending_work() {
        let cache = WitnessCache::new(
            Notifications::init().blame_verification_results.clone(),
        );
        cache.validate_and_store(7, 7, || Ok(45), || {}).unwrap();
        let read = cache.request(7, &|| panic!("expected a hit"));
        cache.entries.write().remove(&7);
        assert!(read.now_or_never().unwrap().is_err());
        assert_eq!(cache.len(), 0);
    }

    #[test]
    fn test_set() {
        const KEY: u64 = 1;
        const VALUE: u64 = 2;

        let cache =
            LruCache::<u64, PendingItem<u64, ClonableError>>::with_capacity(1);
        let verified = Arc::new(RwLock::new(cache));
        let err = ClonableError::from(Error::InternalError("test".into()));

        let runtime = Runtime::new().expect("Unable to create a runtime");

        // set error
        verified
            .write()
            .entry(KEY)
            .or_insert(PendingItem::pending())
            .set_error(err.clone());

        // caller should get the error
        let res = runtime.block_on(FutureItem::new(KEY, verified.clone()));
        assert!(res.is_err());

        // set value
        verified
            .write()
            .entry(KEY)
            .or_insert(PendingItem::pending())
            .set(VALUE);

        // caller should get the value
        let res = runtime.block_on(FutureItem::new(KEY, verified.clone()));
        assert_eq!(res.unwrap(), VALUE);

        // set error again
        verified
            .write()
            .entry(KEY)
            .or_insert(PendingItem::pending())
            .set_error(err);

        // result is not overwritten by error
        let res = runtime.block_on(FutureItem::new(KEY, verified.clone()));
        assert_eq!(res.unwrap(), VALUE);
    }

    #[test]
    fn test_concurrent_access() {
        const KEY: u64 = 1;
        const VALUE: u64 = 2;
        const DELAY: u64 = 10;

        let cache =
            LruCache::<u64, PendingItem<u64, ClonableError>>::with_capacity(1);
        let verified = Arc::new(RwLock::new(cache));
        verified.write().insert(KEY, PendingItem::pending());

        // we will simulate 3 concurrent accesses to the same item
        let item1 = FutureItem::new(KEY, verified.clone());
        let item2 = FutureItem::new(KEY, verified.clone());
        let item3 = FutureItem::new(KEY, verified.clone());

        // request item once
        let fut1 = async move { item1.await };

        // request item, wait, then request again
        let fut2 = async move {
            let res2 = item2.await;
            sleep(Duration::from_millis(2 * DELAY)).await;
            let res3 = item3.await;
            (res2, res3)
        };

        // wait, then provide item
        let fut3 = async move {
            sleep(Duration::from_millis(DELAY)).await;

            verified
                .write()
                .entry(KEY)
                .or_insert(PendingItem::pending())
                .set(VALUE);
        };

        let runtime = Runtime::new().expect("Unable to create a runtime");
        let (res1, (res2, res3), _) = runtime.block_on(join3(fut1, fut2, fut3));

        assert_eq!(res1.unwrap(), VALUE);
        assert_eq!(res2.unwrap(), VALUE);
        assert_eq!(res3.unwrap(), VALUE);
    }
}
