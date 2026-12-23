// Copyright 2019 Conflux Foundation. All rights reserved.
// Conflux is free software and distributed under GNU General Public License.
// See http://www.gnu.org/licenses/

use cfxkey as keylib;
use io as iolib;
use keccak_hash as hash;

pub const PROTOCOL_ID_SIZE: usize = 3;
pub type ProtocolId = [u8; PROTOCOL_ID_SIZE];
pub type HandlerWorkType = u8;
pub type PeerId = usize;

mod connection;
mod discovery;
mod error;
mod handshake;
mod ip;
mod ip_utils;
mod node_database;
pub mod node_table;
pub mod service;
mod session;
mod session_manager;
pub mod throttling;

pub use crate::{
    error::{DisconnectReason, Error, ThrottlingReason},
    ip::SessionIpLimitConfig,
    node_table::Node,
    service::NetworkService,
    session::SessionDetails,
};
pub use io::TimerToken;

use crate::{
    node_table::NodeId,
    service::{
        ProtocolVersion, DEFAULT_CONNECTION_LIFETIME_FOR_PROMOTION,
        DEFAULT_DISCOVERY_REFRESH_TIMEOUT, DEFAULT_DISCOVERY_ROUND_TIMEOUT,
        DEFAULT_FAST_DISCOVERY_REFRESH_TIMEOUT, DEFAULT_HOUSEKEEPING_TIMEOUT,
        DEFAULT_NODE_TABLE_TIMEOUT,
    },
};
use cfx_addr::Network;
use diem_types::validator_config::{ConsensusPublicKey, ConsensusVRFPublicKey};
use ipnetwork::{IpNetwork, IpNetworkError};
use keylib::Secret;
use priority_send_queue::SendQueuePriority;
use rlp::{Decodable, DecoderError, Encodable, Rlp, RlpStream};
use serde_derive::{Deserialize, Serialize};
use std::{
    cmp::Ordering,
    net::{Ipv4Addr, SocketAddr, SocketAddrV4},
    str::{self, FromStr},
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

pub const NODE_TAG_NODE_TYPE: &str = "node_type";
pub const NODE_TAG_ARCHIVE: &str = "archive";
pub const NODE_TAG_FULL: &str = "full";

#[derive(Debug, Clone, PartialEq)]
pub struct NetworkConfiguration {
    pub is_consortium: bool,
    /// Network identifier
    pub id: u64,
    network_type: Network,
    /// Directory path to store general network configuration. None means
    /// nothing will be saved
    pub config_path: Option<String>,
    pub listen_address: Option<SocketAddr>,
    /// IP address to advertise. Detected automatically if none.
    pub public_address: Option<SocketAddr>,
    pub udp_port: Option<u16>,
    /// Enable NAT configuration
    pub nat_enabled: bool,
    /// Enable discovery
    pub discovery_enabled: bool,
    pub boot_nodes: Vec<String>,
    /// Use provided node key instead of default
    pub use_secret: Option<Secret>,
    /// Maximum number of outgoing peers
    pub max_outgoing_peers: usize,
    /// Maximum number of outgoing connections to archive nodes. 0 represents
    /// not required to connect to archive nodes. E.g. light node or full node
    /// need not to connect to archive nodes.
    pub max_outgoing_peers_archive: usize,
    /// Maximum number of incoming peers
    pub max_incoming_peers: usize,
    /// Maximum number of ongoing handshakes
    pub max_handshakes: usize,
    /// List of reserved node addresses.
    pub reserved_nodes: Vec<String>,
    /// IP filter
    pub ip_filter: IpFilter,
    /// Timeout duration for initiating peer connection management
    pub housekeeping_timeout: Duration,
    /// Timeout duration for refreshing discovery protocol
    /// when there are enough outgoing connections
    pub discovery_refresh_timeout: Duration,
    /// Timeout duration for refreshing discovery protocol
    /// when there are NOT enough outgoing connections
    pub fast_discovery_refresh_timeout: Duration,
    /// Period between consecutive rounds of the same current discovery process
    pub discovery_round_timeout: Duration,
    /// Timeout duration for persisting node table
    pub node_table_timeout: Duration,
    /// Connection lifetime threshold for promotion
    pub connection_lifetime_for_promotion: Duration,
    pub test_mode: bool,
    /// Maximum number of P2P nodes for subnet B (ip/16).
    pub subnet_quota: usize,
    pub session_ip_limit_config: SessionIpLimitConfig,

    pub discovery_config: DiscoveryConfiguration,
}

impl NetworkConfiguration {
    pub fn new(id: u64, discovery_config: DiscoveryConfiguration) -> Self {
        let network_type = Self::network_id_to_known_cfx_network(id);

        NetworkConfiguration {
            is_consortium: false,
            id,
            network_type,
            config_path: Some("./net_config".to_string()),
            listen_address: None,
            public_address: None,
            udp_port: None,
            nat_enabled: true,
            discovery_enabled: false,
            boot_nodes: Vec::new(),
            use_secret: None,
            max_outgoing_peers: 0,
            max_outgoing_peers_archive: 0,
            max_incoming_peers: 0,
            max_handshakes: 0,
            reserved_nodes: Vec::new(),
            ip_filter: IpFilter::default(),
            housekeeping_timeout: DEFAULT_HOUSEKEEPING_TIMEOUT,
            discovery_refresh_timeout: DEFAULT_DISCOVERY_REFRESH_TIMEOUT,
            fast_discovery_refresh_timeout:
                DEFAULT_FAST_DISCOVERY_REFRESH_TIMEOUT,
            discovery_round_timeout: DEFAULT_DISCOVERY_ROUND_TIMEOUT,
            node_table_timeout: DEFAULT_NODE_TABLE_TIMEOUT,
            connection_lifetime_for_promotion:
                DEFAULT_CONNECTION_LIFETIME_FOR_PROMOTION,
            test_mode: false,
            subnet_quota: 32,
            session_ip_limit_config: SessionIpLimitConfig::default(),
            discovery_config,
        }
    }

    pub fn new_with_port(
        id: u64, port: u16, discovery_config: DiscoveryConfiguration,
    ) -> NetworkConfiguration {
        let mut config = NetworkConfiguration::new(id, discovery_config);
        config.listen_address = Some(SocketAddr::V4(SocketAddrV4::new(
            Ipv4Addr::new(0, 0, 0, 0),
            port,
        )));
        config
    }

    pub fn get_network_type(&self) -> &Network { &self.network_type }

    pub fn network_id_to_known_cfx_network(id: u64) -> Network {
        match id {
            1 => Network::Test,
            1029 => Network::Main,
            n => Network::Id(n),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Default)]
pub struct DiscoveryConfiguration {
    pub discover_node_count: u32,
    pub expire_time: Duration,
    pub find_node_timeout: Duration,
    pub max_nodes_ping: usize,
    pub ping_timeout: Duration,
    pub throttling_interval: Duration,
    pub throttling_limit_ping: usize,
    pub throttling_limit_find_nodes: usize,
}

impl DiscoveryConfiguration {
    fn expire_timestamp(&self) -> u64 {
        (SystemTime::now() + self.expire_time)
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs()
    }
}

/// Type of NAT resolving method
#[derive(Debug, PartialEq, Eq, Clone)]
pub enum NatType {
    Nothing,
    Any,
    UPnP,
    NatPMP,
}

/// Local identity of one transport connection. Stream tokens can be reused
/// while work from an earlier connection is still in a socket worker's queue.
#[derive(Clone, Debug, Default)]
pub struct SessionId(Arc<()>);

impl PartialEq for SessionId {
    fn eq(&self, other: &Self) -> bool { Arc::ptr_eq(&self.0, &other.0) }
}

impl Eq for SessionId {}

#[derive(Clone)]
pub enum NetworkIoMessage {
    Start,
    AddHandler {
        handler: Arc<dyn NetworkProtocolHandler + Sync>,
        protocol: ProtocolId,
        version: ProtocolVersion,
        callback: std::sync::mpsc::SyncSender<()>,
    },
    /// Register a new protocol timer
    AddTimer {
        /// Protocol Id.
        protocol: ProtocolId,
        /// Timer token.
        token: TimerToken,
        /// Timer delay.
        delay: Duration,
    },
    DispatchWork {
        /// Protocol Id.
        protocol: ProtocolId,
        /// Work type.
        work_type: HandlerWorkType,
    },
    HandleProtocolMessage {
        protocol: ProtocolId,
        session_id: SessionId,
        node_id: NodeId,
        data: Vec<u8>,
    },
}

pub trait NetworkProtocolHandler: Sync + Send {
    fn minimum_supported_version(&self) -> ProtocolVersion;

    fn initialize(&self, _io: &dyn NetworkContext);

    fn on_message(
        &self, io: &dyn NetworkContext, node_id: &NodeId, data: &[u8],
    );

    fn on_peer_connected(
        &self, io: &dyn NetworkContext, node_id: &NodeId,
        peer_protocol_version: ProtocolVersion,
        pos_public_key: Option<(ConsensusPublicKey, ConsensusVRFPublicKey)>,
    );

    fn on_peer_disconnected(&self, io: &dyn NetworkContext, node_id: &NodeId);

    fn on_timeout(&self, io: &dyn NetworkContext, timer: TimerToken);

    fn send_local_message(&self, _io: &dyn NetworkContext, _message: Vec<u8>);

    fn on_work_dispatch(
        &self, _io: &dyn NetworkContext, _work_type: HandlerWorkType,
    );
}

#[derive(Serialize, Deserialize, Debug, Clone, Copy)]
pub enum UpdateNodeOperation {
    Failure,
    Demotion,
    Remove,
}

pub trait NetworkContext {
    fn get_protocol(&self) -> ProtocolId;

    /// Connection that originated this callback, if it is session-bound.
    fn session_id(&self) -> Option<&SessionId> { None }

    /// Whether the connection that originated this callback still owns the
    /// peer.
    fn is_current_session(&self, node_id: &NodeId) -> bool;

    fn get_peer_connection_origin(&self, node_id: &NodeId) -> Option<bool>;

    /// A session-bound reply must never be redirected to a replacement socket.
    fn send(
        &self, node_id: &NodeId, session: Option<&SessionId>, msg: Vec<u8>,
        min_protocol_version: ProtocolVersion,
        version_valid_till: ProtocolVersion, priority: SendQueuePriority,
    ) -> Result<(), Error>;

    fn disconnect_peer(
        &self, node_id: &NodeId, op: Option<UpdateNodeOperation>, reason: &str,
    );

    /// Disconnect only if the specified transport session is still current.
    fn disconnect_session(
        &self, node_id: &NodeId, session: &SessionId,
        op: Option<UpdateNodeOperation>, reason: &str,
    );

    /// Register a new IO timer. 'IoHandler::timeout' will be called with the
    /// token.
    fn register_timer(
        &self, token: TimerToken, delay: Duration,
    ) -> Result<(), Error>;

    fn dispatch_work(&self, work_type: HandlerWorkType);

    fn insert_peer_node_tag(&self, peer: NodeId, key: &str, value: &str);

    fn is_peer_self(&self, _node_id: &NodeId) -> bool;

    fn self_node_id(&self) -> NodeId;

    /// Get the remote socket address of a connected peer by its NodeId.
    /// Returns None if the peer is not currently connected.
    fn get_peer_addr(&self, _node_id: &NodeId) -> Option<String>;
}

#[derive(Debug, Clone)]
pub struct SessionMetadata {
    pub id: Option<NodeId>,
    /// There won't be many protocols so it's faster to use Vec than Map.
    pub peer_protocols: Vec<ProtocolInfo>,
    pub originated: bool,
    /// Packet header version of the peer.
    pub peer_header_version: u8,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProtocolInfo {
    pub protocol: ProtocolId,
    pub version: ProtocolVersion,
}

impl Encodable for ProtocolInfo {
    fn rlp_append(&self, rlp: &mut RlpStream) {
        rlp.begin_list(2);
        rlp.append(&&self.protocol[..]);
        rlp.append(&self.version);
    }
}

impl Decodable for ProtocolInfo {
    fn decode(rlp: &Rlp) -> Result<Self, DecoderError> {
        let p: Vec<u8> = rlp.val_at(0)?;
        if p.len() != 3 {
            return Err(DecoderError::Custom(
                "Invalid subprotocol string length",
            ));
        }
        let mut protocol: ProtocolId = [0u8; 3];
        protocol.clone_from_slice(&p);
        Ok(ProtocolInfo {
            protocol,
            version: rlp.val_at(1)?,
        })
    }
}

impl PartialOrd for ProtocolInfo {
    fn partial_cmp(&self, other: &ProtocolInfo) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for ProtocolInfo {
    fn cmp(&self, other: &ProtocolInfo) -> Ordering {
        self.protocol.cmp(&other.protocol)
    }
}

#[derive(Serialize, Deserialize, Clone)]
pub struct PeerInfo {
    pub id: PeerId,
    pub addr: SocketAddr,
    pub nodeid: NodeId,
    pub protocols: Vec<ProtocolInfo>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IpFilter {
    pub predefined: AllowIP,
    pub custom_allow: Vec<IpNetwork>,
    pub custom_block: Vec<IpNetwork>,
}

impl Default for IpFilter {
    fn default() -> Self {
        IpFilter {
            predefined: AllowIP::All,
            custom_allow: vec![],
            custom_block: vec![],
        }
    }
}

impl IpFilter {
    /// Attempt to parse the peer mode from a string.
    pub fn parse(s: &str) -> Result<IpFilter, IpNetworkError> {
        let mut filter = IpFilter::default();
        for f in s.split_whitespace() {
            match f {
                "all" => filter.predefined = AllowIP::All,
                "private" => filter.predefined = AllowIP::Private,
                "public" => filter.predefined = AllowIP::Public,
                "none" => filter.predefined = AllowIP::None,
                custom => {
                    if custom.starts_with('-') {
                        filter.custom_block.push(IpNetwork::from_str(
                            &custom.to_owned().split_off(1),
                        )?)
                    } else {
                        filter.custom_allow.push(IpNetwork::from_str(custom)?)
                    }
                }
            }
        }
        Ok(filter)
    }
}

/// IP filter
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AllowIP {
    /// Connect to any address
    All,
    /// Connect to private network only
    Private,
    /// Connect to public network only
    Public,
    /// Block all addresses
    None,
}

pub fn parse_msg_id_leb128_2_bytes_at_most(
    msg: &mut &[u8],
) -> Result<u16, &'static str> {
    let buf = *msg;

    if buf.is_empty() {
        return Err("empty buffer");
    }

    let mut ret = 0;
    let mut pos = buf.len() - 1;

    let byte = buf[pos] as u16;
    ret |= byte & 0x7f;
    if byte & 0x80 != 0 {
        if pos == 0 {
            return Err("leb128 continuation bit set but no second byte");
        }
        pos -= 1;
        let byte = buf[pos] as u16;
        ret |= (byte & 0x7f) << 7;
    }

    *msg = &buf[..pos];

    Ok(ret)
}
