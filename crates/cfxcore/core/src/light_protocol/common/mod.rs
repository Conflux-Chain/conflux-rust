// Copyright 2019 Conflux Foundation. All rights reserved.
// Conflux is free software and distributed under GNU General Public License.
// See http://www.gnu.org/licenses/

mod ledger_info;
mod peers;

pub use ledger_info::LedgerInfo;
pub use peers::{FullPeerFilter, FullPeerState, LightPeerState, Peers};

use super::{Error, LIGHT_PROTOCOL_ID, LIGHT_PROTOCOL_VERSION};
use crate::message::{decode_rlp_and_check_deprecation, Message};
use cfx_internal_common::ChainIdParamsOneChainInner;
use network::service::ProtocolVersion;
use rlp::{Decodable, Rlp};
use std::{cmp, fmt::Debug};

pub fn decode_light_message<T: Message + Decodable>(
    rlp: &Rlp, min_supported: ProtocolVersion, peer: ProtocolVersion,
) -> Result<T, Error> {
    let msg: T = decode_rlp_and_check_deprecation(
        rlp,
        min_supported,
        LIGHT_PROTOCOL_ID,
    )?;
    // The peer advertises its highest version, even when speaking ours.
    let version = ProtocolVersion(peer.0.min(LIGHT_PROTOCOL_VERSION.0));
    if version < msg.version_introduced() || version > msg.version_valid_till()
    {
        bail!(Error::UnexpectedMessage {
            expected: vec![],
            received: msg.msg_id(),
        });
    }
    Ok(msg)
}

pub fn max_of_collection<I, T: Ord>(collection: I) -> Option<T>
where I: Iterator<Item = T> {
    collection.fold(None, |max_so_far, x| match max_so_far {
        None => Some(x),
        Some(max_so_far) => Some(cmp::max(max_so_far, x)),
    })
}

// TODO: we validate for Conflux space currently.
pub fn validate_chain_id(
    ours: &ChainIdParamsOneChainInner, theirs: ChainIdParamsOneChainInner,
    peer_height: u64,
) -> Result<(), Error> {
    if !ours.matches(&theirs, peer_height) {
        let error_kind = Error::ChainIdMismatch {
            ours: ours.clone(),
            theirs,
        };
        debug!("{:?}", error_kind);
        bail!(error_kind);
    } else {
        Ok(())
    }
}

// TODO(thegaram): consider distinguishing between expected and unexpected
// errors, e.g. some errors suggest the peer requested a non-existent item
// (normal) while others suggest a local db inconsistency (exception).
pub fn partition_results<I, E>(
    it: impl Iterator<Item = Result<I, E>>,
) -> (Vec<I>, Vec<E>)
where
    I: Debug,
    E: Debug,
{
    let (success, failure): (Vec<_>, Vec<_>) = it.partition(Result::is_ok);
    let success = success.into_iter().map(Result::unwrap).collect();
    let failure = failure.into_iter().map(Result::unwrap_err).collect();
    (success, failure)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::light_protocol::{
        message::{
            GetStateRoots, GetStorageRoots, NodeType, StatusPingDeprecatedV1,
        },
        LIGHT_PROTO_V1, LIGHT_PROTO_V2,
    };
    use rlp::Encodable;

    fn accepts<T: Message + Encodable + Decodable>(
        msg: &T, peer: ProtocolVersion,
    ) -> bool {
        decode_light_message::<T>(
            &Rlp::new(&msg.rlp_bytes()),
            LIGHT_PROTO_V1,
            peer,
        )
        .is_ok()
    }

    #[test]
    fn decode_at_the_highest_common_version() {
        let storage = GetStorageRoots {
            request_id: 1,
            keys: vec![],
        };
        let legacy = StatusPingDeprecatedV1 {
            protocol_version: 1,
            genesis_hash: Default::default(),
            node_type: NodeType::Light,
        };
        let shared = GetStateRoots {
            request_id: 2,
            epochs: vec![1],
        };
        for version in [LIGHT_PROTO_V1, LIGHT_PROTO_V2, ProtocolVersion(3)] {
            assert_eq!(accepts(&storage, version), version >= LIGHT_PROTO_V2);
            assert_eq!(accepts(&legacy, version), version == LIGHT_PROTO_V1);
            assert!(accepts(&shared, version));
        }
    }
}

#[cfg(test)]
mod throttling_tests {
    use crate::light_protocol::TokenBucketConfig;
    use std::fs;
    use throttling::token_bucket::{ThrottleResult, TokenBucketManager};

    #[test]
    fn peer_limits_are_loaded_once_and_independent() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("throttling.toml");
        let file = path.to_str().unwrap();
        let section = "light_protocol";
        fs::write(file, "[light_protocol]\nGetTxs = '2,1,1,1,0'").unwrap();
        let limits = TokenBucketConfig::load_optional(file, section).unwrap();
        let missing = "light_protocol::unexpected_msgs";
        assert!(TokenBucketConfig::load_optional(file, missing).is_ok());
        assert!(TokenBucketManager::load(file, Some(missing)).is_err());
        fs::remove_file(file).unwrap();

        let first = limits.new_manager().get("GetTxs").unwrap();
        let second = limits.new_manager().get("GetTxs").unwrap();
        assert_eq!(first.lock().throttle_default(), ThrottleResult::Success);
        assert!(!std::sync::Arc::ptr_eq(&first, &second));
        assert_eq!(second.lock().throttle_default(), ThrottleResult::Success);

        assert!(TokenBucketConfig::load_optional(file, section).is_err());
        for bad in [
            "light_protocol = 1",
            "[light_protocol]\nGetTxs = '1,2,1,1,0'",
        ] {
            fs::write(file, bad).unwrap();
            assert!(TokenBucketConfig::load_optional(file, section).is_err());
        }
    }
}
