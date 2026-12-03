// Copyright 2026 Conflux Foundation. All rights reserved.
// Conflux is free software and distributed under GNU General Public License.
// See http://www.gnu.org/licenses/

use super::network::ConsensusMsg;
use crate::sync::Error;
use diem_types::account_address::AccountAddress;
use futures::{
    stream::{self, BoxStream, Fuse},
    StreamExt,
};
use linked_hash_map::LinkedHashMap;
use metrics::{Counter, CounterUsize};
use network::node_table::NodeId;
use parking_lot::Mutex;
use std::{
    mem::{discriminant, size_of, Discriminant},
    sync::Arc,
};
use tokio::sync::mpsc;

type Message = (AccountAddress, ConsensusMsg);
pub(super) type ConsensusMessages = Fuse<BoxStream<'static, Message>>;
type MessageKinds = LinkedHashMap<Discriminant<ConsensusMsg>, PendingAuthors>;

lazy_static::lazy_static! {
    static ref BYTE_BUDGET_DROPS: Arc<dyn Counter<usize>> =
        CounterUsize::register("pos_consensus_inbox_byte_budget_drops");
}

#[derive(Default)]
struct PendingAuthors {
    entries: LinkedHashMap<Option<AccountAddress>, (usize, Message)>,
    bytes: usize,
}

impl PendingAuthors {
    fn push(
        &mut self, author: Option<AccountAddress>, charge: usize,
        message: Message, budget: usize,
    ) -> Result<Option<Message>, Message> {
        let old = self.entries.get_mut(&author);
        let remaining = self.bytes - old.as_ref().map_or(0, |entry| entry.0);
        // Keep one legal transport frame even if framing/accounting makes it
        // larger than the usual packet budget. Additional authors share that
        // budget. If a larger update cannot fit alongside the other authors,
        // keep the old item. Accepted updates preserve the FIFO position.
        if remaining != 0 && charge > budget.saturating_sub(remaining) {
            return Err(message);
        }
        self.bytes = remaining + charge;
        if let Some(entry) = old {
            Ok(Some(std::mem::replace(entry, (charge, message)).1))
        } else {
            self.entries.insert(author, (charge, message));
            Ok(None)
        }
    }
}

#[derive(Default)]
struct Pending {
    sources: LinkedHashMap<Option<NodeId>, MessageKinds>,
}

impl Pending {
    fn pop(&mut self) -> Option<Message> {
        let (source, mut kinds) = self.sources.pop_front()?;
        let (kind, mut authors) = kinds.pop_front().expect("ready source");
        let (_, (charge, message)) =
            authors.entries.pop_front().expect("ready message type");
        authors.bytes -= charge;
        if !authors.entries.is_empty() {
            kinds.insert(kind, authors);
        }
        if !kinds.is_empty() {
            self.sources.insert(source, kinds);
        }
        Some(message)
    }
}

pub(in crate::pos) struct ConsensusInbox {
    pending: Arc<Mutex<Pending>>,
    ready: mpsc::Sender<()>,
    byte_budget_per_source_and_kind: usize,
}

impl ConsensusInbox {
    pub(super) fn new(
        byte_budget_per_source_and_kind: usize,
    ) -> (Self, ConsensusMessages) {
        let pending = Arc::new(Mutex::new(Pending::default()));
        // Only signal the empty -> nonempty transition. Messages live in the
        // fair queue; this channel never holds payloads or per-peer tokens.
        let (ready, receiver) = mpsc::channel(1);
        let messages = stream::unfold(
            (pending.clone(), receiver),
            |(pending, mut ready)| async move {
                loop {
                    let next = pending.lock().pop();
                    if let Some(msg) = next {
                        return Some((msg, (pending, ready)));
                    }
                    ready.recv().await?;
                }
            },
        )
        .boxed()
        .fuse();
        (
            Self {
                pending,
                ready,
                byte_budget_per_source_and_kind,
            },
            messages,
        )
    }

    pub(in crate::pos) fn enqueue_local(
        &self, account: AccountAddress, msg: ConsensusMsg,
    ) -> Result<(), Error> {
        self.push(None, 0, account, msg)
            .map(drop)
            .map_err(|(err, _msg)| err)
    }

    // Return replaced, rejected, or unsent payloads to the protocol, which
    // releases its peer registry guard before destroying them.
    pub(in crate::pos) fn enqueue_remote(
        &self, peer: NodeId, encoded_len: usize, account: AccountAddress,
        msg: ConsensusMsg,
    ) -> Result<Option<Message>, (Error, ConsensusMsg)> {
        self.push(
            Some(peer),
            encoded_len.saturating_add(size_of::<Message>()),
            account,
            msg,
        )
    }

    fn push(
        &self, source: Option<NodeId>, charge: usize,
        peer_address: AccountAddress, msg: ConsensusMsg,
    ) -> Result<Option<Message>, (Error, ConsensusMsg)> {
        let author = match &msg {
            ConsensusMsg::ProposalMsg(p) => match p.proposer() {
                Some(author) => Some(author),
                None => return Err((Error::InvalidMessageFormat, msg)),
            },
            ConsensusMsg::VoteMsg(v) => Some(v.vote().author()),
            _ => None,
        };
        if self.ready.is_closed() {
            return Err((
                Error::InternalError("Consensus inbox is closed".into()),
                msg,
            ));
        }

        let mut pending = self.pending.lock();
        let was_empty = pending.sources.is_empty();
        let kinds = pending
            .sources
            .entry(source)
            .or_insert_with(Default::default);
        let authors = kinds
            .entry(discriminant(&msg))
            .or_insert_with(Default::default);
        // Local sends keep one entry per type, regardless of the author.
        let result = authors.push(
            source.and(author),
            charge,
            (peer_address, msg),
            self.byte_budget_per_source_and_kind,
        );
        // Release the scheduler before waking the consumer or dropping a
        // potentially large replaced/rejected message.
        drop(pending);
        if was_empty {
            let _ = self.ready.try_send(());
        }
        match result {
            Ok(replaced) => Ok(replaced),
            Err(rejected) => {
                BYTE_BUDGET_DROPS.inc(1);
                Ok(Some(rejected))
            }
        }
    }

    pub(in crate::pos) fn take_peer(&self, peer: NodeId) -> Option<impl Drop> {
        self.pending.lock().sources.remove(&Some(peer))
    }
}
