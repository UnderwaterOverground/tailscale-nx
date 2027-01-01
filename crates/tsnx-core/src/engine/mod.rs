//! The Tailscale node engine: control session, netmap, WireGuard, DERP and
//! the overlay netstack, wired together. Sans-IO like everything else: the
//! driver performs [`Io`], delivers results via `handle_*`, and calls
//! [`Engine::handle_timeout`] at [`Engine::next_deadline`].

mod filter;
mod magic;
pub use magic::{ActivePeer, Path};
mod netmap;
mod packet;
mod relay;
pub mod taildrop;

use alloc::boxed::Box;
use alloc::collections::{BTreeMap, VecDeque};
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::net::{IpAddr, SocketAddr};
use core::time::Duration;

use ts_keys::{DiscoPrivateKey, DiscoPublicKey, NodeKeyPair, NodePrivateKey, NodePublicKey};
use ts_packet::PacketMut;
use ts_tunnel::{PeerConfig, PeerId};
use zerocopy::IntoBytes;

use crate::control::client::{ConnId, ControlClient, ControlConfig, Io as ControlIo, Keys, Update};
use crate::derp::{DerpClient, DerpEvent};
use crate::netstack::{Netstack, MTU};
use crate::stream::{self, SecureStream, TlsConfig};
use crate::time::{Backoff, Instant};
use packet::Prefix;

/// Socket work for the driver. Connection ids are unique for the engine's
/// lifetime.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Io {
    /// Resolve `host` (or parse it as an IP literal) and connect TCP. With
    /// `tls`, the driver does TLS with that server name too (on the Switch,
    /// see [`crate::stream`]) and data is plaintext both ways. `lossy`: each
    /// `Send` is whole DERP frames, which the driver may drop when the
    /// connection is backed up, as a full UDP socket would.
    Connect { id: ConnId, host: String, port: u16, tls: Option<String>, lossy: bool },
    Send { id: ConnId, data: Vec<u8> },
    Close { id: ConnId },
    /// Send a datagram from the engine's UDP socket (WireGuard, disco, STUN).
    SendUdp { dst: SocketAddr, data: Vec<u8> },
}

/// Status changes for the UI / logs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    LoginUrl(String),
    Authorized,
    /// This node's tailnet addresses.
    Addresses(Vec<IpAddr>),
    /// Peer table changed (or the tailnet's own DNS records, which also
    /// go in the hosts file); current peer count.
    Peers(usize),
    HomeDerp(u32),
    /// Our advertised direct endpoints changed.
    Endpoints(Vec<SocketAddr>),
    /// The path to a peer changed (`Some(addr)` = direct, `None` = DERP).
    PeerPath { peer: String, direct: Option<SocketAddr> },
    Error(String),
    Log(String),
    /// The control server's map stream came up (`true`) or went away.
    Control(bool),
    /// Our node key was replaced (the old one expired); persist
    /// [`Engine::node_private_key`] in place of the stored one.
    NodeKeyChanged,
}

pub struct EngineConfig {
    pub control: ControlConfig,
    pub machine_private: [u8; 32],
    pub node_private: [u8; 32],
    /// Persisted across restarts (unlike the Go client): a new disco key
    /// makes peers drop their WireGuard sessions with us, which races with
    /// the handshake we start after a restart.
    pub disco_private: [u8; 32],
}

/// In the ranges Tailscale's control server assigns from: 100.64.0.0/10,
/// fd7a:115c:a1e0::/48 (the MITM knows these without being told).
fn in_tailscale_range(a: IpAddr) -> bool {
    match a {
        IpAddr::V4(v4) => u32::from(v4) & 0xffc0_0000 == 0x6440_0000,
        IpAddr::V6(v6) => v6.segments()[..3] == [0xfd7a, 0x115c, 0xa1e0],
    }
}

struct Peer {
    name: String,
    key: NodePublicKey,
    disco: Option<DiscoPublicKey>,
    /// What this peer may source, and what we route to it: its addresses,
    /// plus its subnet routes if we accept them.
    prefixes: Vec<Prefix>,
    /// Subnet routes it serves (accepted or not).
    routes: Vec<Prefix>,
    home_derp: Option<u32>,
    endpoints: Vec<SocketAddr>,
    wg: PeerId,
    path: magic::PathState,
    /// Owner, for Taildrop's "only my own devices" rule.
    user: i64,
    tagged: bool,
}

#[derive(Clone)]
struct DerpNode {
    hostname: String,
    connect_host: String,
    port: u16,
    /// STUN server for this region, if it has a fixed IPv4 address.
    stun: Option<SocketAddr>,
}

enum Owner {
    Control(ConnId),
    Derp(u32),
    /// A TCP connect that times this DERP region (magic.rs).
    Probe(u32),
}

struct DerpConn {
    id: ConnId,
    node: DerpNode,
    client: Option<DerpClient>,
    queue: VecDeque<(NodePublicKey, Vec<u8>)>,
    last_rx: Instant,
    /// Last packet sent or received through it (not server keep-alives).
    last_used: Instant,
}

/// How long a DERP connection may be silent (server keep-alives are 60s).
const DERP_SILENCE_LIMIT: Duration = Duration::from_secs(130);
const DERP_QUEUE_MAX: usize = 64;
/// A connection to a region other than our home one (to reach a peer homed
/// there) costs a TLS session; close it once unused, like Tailscale does.
const DERP_IDLE_LIMIT: Duration = Duration::from_secs(60);

pub struct Engine {
    control: ControlClient,
    node_private: NodePrivateKey,
    disco_private: DiscoPrivateKey,
    wg: ts_tunnel::Endpoint,
    net: Netstack,
    /// Our own MagicDNS name (from the netmap).
    self_name: String,
    peers: BTreeMap<i64, Peer>,
    by_wg: BTreeMap<u32, i64>,
    by_key: BTreeMap<[u8; 32], i64>,
    by_disco: BTreeMap<[u8; 32], i64>,
    next_wg: u32,
    magic: magic::MagicState,
    derp_nodes: BTreeMap<u32, DerpNode>,
    home_derp: Option<u32>,
    // Boxed: a DerpConn is ~1.4 KB, and inserting one by value put several
    // copies on the calling thread's stack (bsd:u MITM threads have 20 KB).
    derps: BTreeMap<u32, Box<DerpConn>>,
    derp_backoff: Backoff,
    derp_retry_at: Option<Instant>,
    owners: BTreeMap<ConnId, Owner>,
    control_ids: BTreeMap<ConnId, ConnId>,
    next_conn: ConnId,
    tls: TlsConfig,
    io: VecDeque<Io>,
    events: VecDeque<Event>,
    /// Whether the last [`Event::Control`] said up.
    control_up: bool,
    now: Instant,
    last_trim: Instant,
    /// Wall clock reference: at monotonic `.0`, Unix time was `.1`.
    wall: (Instant, Duration),
    /// `node_private` as bytes (ts_keys doesn't export private keys).
    node_private_bytes: [u8; 32],
    /// The tailnet's access rules for traffic coming in to us.
    filter: filter::Filter,
    /// When our node key expires (Unix seconds, from the netmap).
    key_expiry: Option<u64>,
    /// The expiry we already replaced the key for: the netmap may report it
    /// again until the server catches up, and that must not rotate twice.
    expiry_handled: Option<u64>,
    /// Taildrop receive, once the driver enables it.
    taildrop: Option<taildrop::Server>,
    /// From our own node in the netmap: owner, and whether the tailnet
    /// allows file sharing.
    self_user: i64,
    self_tagged: bool,
    file_sharing: bool,
    /// Use peers' subnet routes (like `tailscale up --accept-routes`).
    accept_routes: bool,
    /// The tailnet's own A records (DNSConfig.ExtraRecords): name without
    /// the trailing dot, and address.
    dns_records: Vec<(String, core::net::Ipv4Addr)>,
}

/// A line of the hosts file: an IPv4 address, its name, and a short name for
/// it if it has one.
#[derive(Debug, PartialEq, Eq)]
pub struct Host<'a> {
    pub ip: core::net::Ipv4Addr,
    pub name: &'a str,
    pub short: Option<&'a str>,
}

/// How often buffers that grew for a burst are shrunk back.
const TRIM_INTERVAL: Duration = Duration::from_secs(15);

impl Engine {
    pub fn new(cfg: EngineConfig, now: Instant, unix_time: Duration) -> Result<Self, String> {
        #[cfg(not(target_os = "horizon"))]
        crate::tls::CLOCK.set(unix_time.as_secs());
        let node_private = NodePrivateKey::from_bytes(cfg.node_private);
        let tls = stream::tls_config(&cfg.control.extra_roots)?;
        let disco_private = cfg.disco_private;
        let keys = Keys {
            machine_private: cfg.machine_private,
            node_private: cfg.node_private,
            disco_public: crate::crypto::x25519_public(&disco_private),
        };
        let mut wg = ts_tunnel::Endpoint::new(NodeKeyPair::from(node_private.clone()));
        wg.set_wall_clock(now, unix_time);
        Ok(Self {
            control: ControlClient::new(cfg.control, keys, now)?,
            node_private,
            disco_private: DiscoPrivateKey::from_bytes(disco_private),
            wg,
            net: Netstack::new(now),
            self_name: String::new(),
            peers: BTreeMap::new(),
            by_wg: BTreeMap::new(),
            by_key: BTreeMap::new(),
            by_disco: BTreeMap::new(),
            next_wg: 1,
            magic: magic::MagicState::new(now),
            derp_nodes: BTreeMap::new(),
            home_derp: None,
            derps: BTreeMap::new(),
            derp_backoff: Backoff::new(Duration::from_secs(1), Duration::from_secs(30)),
            derp_retry_at: None,
            owners: BTreeMap::new(),
            control_ids: BTreeMap::new(),
            next_conn: 1,
            tls,
            io: VecDeque::new(),
            events: VecDeque::new(),
            control_up: false,
            now,
            last_trim: now,
            wall: (now, unix_time),
            node_private_bytes: cfg.node_private,
            filter: filter::Filter::default(),
            key_expiry: None,
            expiry_handled: None,
            taildrop: None,
            self_user: 0,
            self_tagged: false,
            file_sharing: false,
            accept_routes: false,
            dns_records: Vec::new(),
        })
    }

    pub fn poll_io(&mut self) -> Option<Io> {
        self.io.pop_front()
    }

    pub fn poll_event(&mut self) -> Option<Event> {
        self.events.pop_front()
    }

    /// Names and IPv4 addresses for name resolution outside the engine (a
    /// hosts file), without trailing dots: this node and every peer by their
    /// MagicDNS name, with its first label as the short name
    /// (`nas.example.ts.net` and `nas`), then the tailnet's own A records by
    /// their exact name only, as Tailscale resolves them. A record with a
    /// node's name is left out: the node wins.
    pub fn hosts(&self) -> Vec<Host<'_>> {
        let v4 = |prefixes: &[Prefix]| {
            prefixes.iter().find_map(|p| match p.addr {
                IpAddr::V4(a) if p.len == 32 => Some(a),
                _ => None,
            })
        };
        fn node(ip: core::net::Ipv4Addr, name: &str) -> Host<'_> {
            let name = name.trim_end_matches('.');
            let short = name.split_once('.').map(|(first, _)| first).filter(|f| !f.is_empty());
            Host { ip, name, short }
        }
        let mut out = Vec::new();
        let own: Vec<Prefix> = self.net.addresses().iter().map(|&addr| Prefix { addr, len: if addr.is_ipv4() { 32 } else { 128 } }).collect();
        if let Some(a) = v4(&own) {
            out.push(node(a, &self.self_name));
        }
        for p in self.peers.values() {
            if let Some(a) = v4(&p.prefixes) {
                out.push(node(a, &p.name));
            }
        }
        out.retain(|h| !h.name.is_empty());
        for (name, ip) in &self.dns_records {
            if !out.iter().any(|h| h.name.eq_ignore_ascii_case(name)) {
                out.push(Host { ip: *ip, name, short: None });
            }
        }
        out
    }

    /// Uses (or stops using) peers' subnet routes.
    pub fn set_accept_routes(&mut self, on: bool) {
        self.accept_routes = on;
        for p in self.peers.values_mut() {
            p.prefixes.retain(|pre| !p.routes.contains(pre));
            if on {
                p.prefixes.extend(p.routes.iter().copied());
            }
        }
    }

    /// What the MITM sends over the tailnet besides Tailscale's own ranges
    /// (100.64.0.0/10 and fd7a:115c:a1e0::/48), as (network, prefix
    /// length), each once: subnet routes in use (see
    /// [`Self::set_accept_routes`]), then peers' addresses outside those
    /// ranges. Headscale can hand out others (its `prefixes`, e.g.
    /// 172.16.0.0/12), and apps' connections to those went to the real
    /// network instead.
    pub fn routes(&self) -> Vec<(IpAddr, u8)> {
        let mut out = Vec::new();
        let mut add = |r: &Prefix| {
            if !out.contains(&(r.addr, r.len)) {
                out.push((r.addr, r.len));
            }
        };
        if self.accept_routes {
            self.peers.values().flat_map(|p| p.routes.iter()).for_each(&mut add);
        }
        for p in self.peers.values() {
            p.prefixes.iter().filter(|a| !p.routes.contains(a) && !in_tailscale_range(a.addr)).for_each(&mut add);
        }
        out
    }

    /// The overlay socket API. Call [`Engine::flush`] after using it so
    /// queued packets are sent.
    pub fn net(&mut self) -> &mut Netstack {
        &mut self.net
    }

    pub fn addresses(&self) -> &[IpAddr] {
        self.net.addresses()
    }

    pub fn next_deadline(&mut self) -> Instant {
        let mut t = self.control.next_deadline();
        if let Some(r) = self.wg.next_event() {
            t = t.min(r.end());
        }
        if let Some(at) = self.net.poll_at(self.now) {
            t = t.min(at);
        }
        if let Some(at) = self.derp_retry_at {
            t = t.min(at);
        }
        for (r, d) in &self.derps {
            t = t.min(d.last_rx + DERP_SILENCE_LIMIT);
            if self.home_derp != Some(*r) {
                t = t.min(d.last_used + DERP_IDLE_LIMIT);
            }
        }
        if let Some(at) = self.key_expiry_deadline() {
            t = t.min(at);
        }
        if let Some(at) = self.taildrop.as_ref().and_then(|td| td.deadline()) {
            t = t.min(at);
        }
        t.min(self.last_trim + TRIM_INTERVAL).min(self.magic_deadline())
    }

    pub fn handle_timeout(&mut self, now: Instant) {
        self.now = now;
        self.control.handle_timeout(now);
        let stale: Vec<u32> =
            self.derps.iter().filter(|(_, d)| now >= d.last_rx + DERP_SILENCE_LIMIT).map(|(r, _)| *r).collect();
        for region in stale {
            self.drop_derp(region, "DERP connection silent");
        }
        let home = self.home_derp;
        let idle: Vec<u32> = self
            .derps
            .iter()
            .filter(|(r, d)| home != Some(**r) && now >= d.last_used + DERP_IDLE_LIMIT)
            .map(|(r, _)| *r)
            .collect();
        for region in idle {
            if let Some(conn) = self.derps.remove(&region) {
                self.owners.remove(&conn.id);
                self.io.push_back(Io::Close { id: conn.id });
                self.events.push_back(Event::Log(format!("DERP region {region} idle; closed")));
            }
        }
        if self.derp_retry_at.is_some_and(|t| now >= t) {
            self.derp_retry_at = None;
            if let Some(home) = self.home_derp {
                self.ensure_derp(home);
            }
        }
        let ev = self.wg.dispatch_events(now);
        for (peer, pkts) in ev.to_peers {
            self.transmit(peer, pkts);
        }
        self.magic_tick();
        self.pump();
        self.check_key_expiry();
        if now >= self.last_trim + TRIM_INTERVAL {
            self.last_trim = now;
            self.trim();
        }
    }

    /// Releases spare buffer capacity everywhere (see [`crate::trim_vec`]).
    fn trim(&mut self) {
        self.control.trim();
        for d in self.derps.values_mut() {
            if let Some(c) = d.client.as_mut() {
                c.trim();
            }
            d.queue.shrink_to_fit();
        }
        self.net.trim();
        self.filter.expire(self.now);
        self.io.shrink_to_fit();
        self.events.shrink_to_fit();
    }

    /// A datagram arrived on the engine's UDP socket.
    pub fn handle_udp(&mut self, src: SocketAddr, data: &[u8], now: Instant) {
        self.now = now;
        if crate::stun::is_stun(data) {
            self.handle_stun(data);
        } else if self.handle_relayed(src, data) {
            // From a peer relay server: handled there.
        } else if crate::disco::is_disco(data) {
            self.handle_disco(magic::Source::Udp(src), data);
        } else {
            self.handle_wg(data.to_vec(), Some(src), None);
        }
        self.pump();
    }

    /// Tells the engine its local UDP endpoints (interface address + bound
    /// port), which are advertised to peers for direct connections.
    pub fn set_local_endpoints(&mut self, endpoints: &[SocketAddr], now: Instant) {
        self.now = now;
        self.magic.local_endpoints = endpoints.to_vec();
        self.update_endpoints();
        self.pump();
    }

    /// The underlying network came back (e.g. Wi-Fi after a wake): control
    /// and the home DERP connection retry now if they're waiting out a
    /// backoff that failures while offline grew. Connections that are up or
    /// being set up are left alone, so repeated calls are harmless.
    pub fn network_up(&mut self, now: Instant) {
        self.now = now;
        self.control.retry_now(now);
        if self.derp_retry_at.take().is_some() {
            self.derp_backoff.reset();
            if let Some(home) = self.home_derp {
                self.ensure_derp(home);
            }
        }
        self.pump();
    }

    pub fn handle_connected(&mut self, id: ConnId, now: Instant) {
        self.now = now;
        match self.owners.get(&id) {
            Some(Owner::Control(local)) => self.control.on_connected(*local, now),
            Some(Owner::Derp(region)) => {
                let region = *region;
                self.derp_connected(region);
            }
            Some(Owner::Probe(_)) => self.tcp_probe_done(id, true),
            None => {}
        }
        self.pump();
    }

    pub fn handle_data(&mut self, id: ConnId, data: &[u8], now: Instant) {
        self.now = now;
        match self.owners.get(&id) {
            Some(Owner::Control(local)) => self.control.on_data(*local, data, now),
            Some(Owner::Derp(region)) => {
                let region = *region;
                self.derp_data(region, data);
            }
            Some(Owner::Probe(_)) | None => {}
        }
        self.pump();
    }

    pub fn handle_closed(&mut self, id: ConnId, now: Instant) {
        self.now = now;
        match self.owners.remove(&id) {
            Some(Owner::Control(local)) => {
                self.control_ids.remove(&local);
                self.control.on_closed(local, now);
            }
            Some(Owner::Derp(region)) => {
                if self.derps.get(&region).is_some_and(|d| d.id == id) {
                    self.derps.remove(&region);
                    self.derp_disconnected(region, "DERP connection closed");
                }
            }
            Some(Owner::Probe(_)) => self.tcp_probe_done(id, false),
            None => {}
        }
        self.pump();
    }

    /// Re-runs the stack and flushes output after socket API calls.
    pub fn flush(&mut self, now: Instant) {
        self.now = now;
        self.pump();
    }

    // ---- Taildrop (see taildrop.rs) ----------------------------------------

    /// Receives files on `port` of our tailnet addresses and advertises it
    /// to peers.
    pub fn taildrop_enable(&mut self, port: u16) -> Result<(), String> {
        if self.taildrop.is_some() {
            return Ok(());
        }
        let server = taildrop::Server::new(&mut self.net, port).map_err(|e| format!("port {port}: {e:?}"))?;
        self.taildrop = Some(server);
        self.control.set_peerapi_port(Some(port));
        self.pump();
        Ok(())
    }

    pub fn taildrop_poll(&mut self) -> Option<taildrop::DropEvent> {
        self.taildrop.as_mut()?.poll_event()
    }

    pub fn taildrop_accept(&mut self, id: u32, now: Instant) {
        self.now = now;
        if let Some(td) = self.taildrop.as_mut() {
            td.accept(&mut self.net, now, id);
        }
        self.pump();
    }

    /// Pulls body bytes of transfer `id` (see [`taildrop::Server::read`]).
    pub fn taildrop_read(&mut self, id: u32, buf: &mut [u8], now: Instant) -> usize {
        self.now = now;
        let Some(td) = self.taildrop.as_mut() else { return 0 };
        let n = td.read(&mut self.net, now, id, buf);
        // Reading opened the receive window: tell the sender.
        self.pump();
        n
    }

    /// Ends transfer `id`: `status` 200 once the file is saved, else an
    /// HTTP error status and a message the sender will show.
    pub fn taildrop_finish(&mut self, id: u32, status: u16, msg: &str, now: Instant) {
        self.now = now;
        if let Some(td) = self.taildrop.as_mut() {
            td.finish(&mut self.net, now, id, status, msg);
        }
        self.pump();
    }

    fn service_taildrop(&mut self) {
        let Some(td) = self.taildrop.as_mut() else { return };
        let (peers, file_sharing, self_user, self_tagged) = (&self.peers, self.file_sharing, self.self_user, self.self_tagged);
        // Like Tailscale: only our own (untagged) devices may send, and only
        // if the tailnet allows file sharing.
        let who = |ip: IpAddr| -> Result<String, taildrop::Denied> {
            if !file_sharing {
                return Err(taildrop::Denied::Disabled);
            }
            let full = |p: &Prefix| p.addr == ip && p.len == if ip.is_ipv4() { 32 } else { 128 };
            let peer = peers.values().find(|p| p.prefixes.iter().any(full)).ok_or(taildrop::Denied::Forbidden)?;
            if self_tagged || peer.tagged || self_user == 0 || peer.user != self_user {
                return Err(taildrop::Denied::Forbidden);
            }
            Ok(peer.name.split('.').next().unwrap_or_default().into())
        };
        td.service(&mut self.net, self.now, &who);
        while let Some(line) = td.poll_log() {
            self.events.push_back(Event::Log(line));
        }
    }

    // ---- plumbing --------------------------------------------------------

    fn pump(&mut self) {
        // Control session.
        while let Some(io) = self.control.poll_io() {
            match io {
                ControlIo::Connect { id, host, port, tls } => {
                    let g = self.alloc_conn(Owner::Control(id));
                    self.control_ids.insert(id, g);
                    self.io.push_back(Io::Connect { id: g, host, port, tls, lossy: false });
                }
                ControlIo::Send { id, data } => {
                    if let Some(&g) = self.control_ids.get(&id) {
                        self.io.push_back(Io::Send { id: g, data });
                    }
                }
                ControlIo::Close { id } => {
                    if let Some(g) = self.control_ids.remove(&id) {
                        self.owners.remove(&g);
                        self.io.push_back(Io::Close { id: g });
                    }
                }
            }
        }
        while let Some(u) = self.control.poll_update() {
            match u {
                Update::LoginUrl(url) => self.events.push_back(Event::LoginUrl(url)),
                Update::Authorized => self.events.push_back(Event::Authorized),
                Update::NodeKeyRotated(key) => self.rotate_node_key(key),
                Update::Error(e) => self.events.push_back(Event::Error(format!("control: {e}"))),
                Update::Map(json) => {
                    if let Err(e) = self.apply_map(&json) {
                        self.events.push_back(Event::Error(format!("netmap: {e}")));
                    }
                }
            }
        }
        if self.control.is_polling() != self.control_up {
            self.control_up = !self.control_up;
            self.events.push_back(Event::Control(self.control_up));
        }

        // Overlay stack -> tunnel.
        self.net.poll(self.now);
        if self.taildrop.is_some() {
            self.service_taildrop();
            self.net.poll(self.now);
        }
        let outbound: Vec<Vec<u8>> = self.net.take_outbound().collect();
        if !outbound.is_empty() {
            let mut by_peer: BTreeMap<u32, Vec<PacketMut>> = BTreeMap::new();
            for mut pkt in outbound {
                self.filter.note_outbound(&pkt, self.now);
                let Some(dst) = packet::dst(&pkt) else { continue };
                let Some(peer) = self.route(dst) else {
                    log::debug!("no route to {dst}");
                    continue;
                };
                log::debug!("outbound {} bytes to {dst} via {}", pkt.len(), peer.name);
                packet::pad(&mut pkt, MTU);
                by_peer.entry(peer.wg.0).or_default().push(PacketMut::from(pkt));
            }
            let res = self.wg.send(self.now, by_peer.into_iter().map(|(id, p)| (PeerId(id), p)));
            for (peer, pkts) in res.to_peers {
                self.transmit(peer, pkts);
            }
        }
    }

    fn alloc_conn(&mut self, owner: Owner) -> ConnId {
        let id = self.next_conn;
        self.next_conn += 1;
        self.owners.insert(id, owner);
        id
    }

    /// Finds the peer whose addresses/allowed IPs contain `dst` (longest prefix).
    fn route(&self, dst: IpAddr) -> Option<&Peer> {
        self.peers
            .values()
            .filter_map(|p| p.prefixes.iter().filter(|pre| pre.contains(dst)).map(|pre| pre.len).max().map(|l| (l, p)))
            .max_by_key(|(l, _)| *l)
            .map(|(_, p)| p)
    }

    /// Handles a WireGuard packet from the underlay. `udp_src` is set when
    /// it arrived directly; `derp_src` when the underlay says who sent it
    /// (DERP, or a peer relay path).
    fn handle_wg(&mut self, pkt: Vec<u8>, udp_src: Option<SocketAddr>, derp_src: Option<NodePublicKey>) {
        let (ty, len) = (pkt.first().copied().unwrap_or(0), pkt.len());
        let receiver = pkt.get(4..8).map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]));
        let res = self.wg.recv(self.now, [PacketMut::from(pkt)]);
        log::trace!(
            "wg in type {ty} len {len} via {}: {} to local, {} replies",
            udp_src.map_or("derp".into(), |a| alloc::format!("{a}")),
            res.to_local.values().map(Vec::len).sum::<usize>(),
            res.to_peers.values().map(Vec::len).sum::<usize>()
        );
        // Transport data that produced nothing, for a session we don't have.
        // (For one we do, it was a duplicate: Go sends each packet over both
        // DERP and UDP while its direct path is unproven.)
        if ty == 4
            && res.to_local.is_empty()
            && res.to_peers.is_empty()
            && receiver.is_some_and(|r| !self.wg.has_session(r))
        {
            if let Some(node_id) = self.peer_for_source(derp_src.as_ref(), udp_src) {
                self.repair_session(node_id);
            }
        }
        for (wg, pkts) in res.to_local {
            let Some(&node_id) = self.by_wg.get(&wg.0) else { continue };
            self.note_active(node_id, udp_src);
            let Some(peer) = self.peers.get(&node_id) else { continue };
            for p in pkts {
                let mut p = p.as_ref().to_vec();
                // Keepalives are empty.
                let Some(len) = packet::ip_len(&p) else { continue };
                if len > p.len() {
                    continue;
                }
                p.truncate(len);
                // Cryptokey routing: the peer may only source its own prefixes.
                let Some(src_ip) = packet::src(&p) else { continue };
                if !peer.prefixes.iter().any(|pre| pre.contains(src_ip)) {
                    log::debug!("dropping packet from {src_ip}: not in {}'s prefixes", peer.name);
                    continue;
                }
                if !self.filter.allows_inbound(&p, self.now) {
                    log::debug!("dropping packet from {src_ip}: not allowed by the tailnet's access rules");
                    continue;
                }
                self.net.inject(p);
            }
        }
        for (peer, pkts) in res.to_peers {
            self.transmit(peer, pkts);
        }
    }

    // ---- netmap ----------------------------------------------------------

    /// Our private node key, e.g. to persist it after [`Event::NodeKeyChanged`].
    pub fn node_private_key(&self) -> [u8; 32] {
        self.node_private_bytes
    }

    /// Switches WireGuard and DERP to a new node key (control replaced an
    /// expired one). Peers learn the new key from the netmap and handshake
    /// again; DERP reconnects under the new identity.
    // Not inlined: it builds a tunnel Endpoint by value, which would
    // otherwise sit in pump's frame on every call.
    #[inline(never)]
    fn rotate_node_key(&mut self, key: [u8; 32]) {
        self.node_private = NodePrivateKey::from_bytes(key);
        self.node_private_bytes = key;
        let mut wg = ts_tunnel::Endpoint::new(NodeKeyPair::from(self.node_private.clone()));
        wg.set_wall_clock(self.wall.0, self.wall.1);
        for p in self.peers.values() {
            wg.upsert_peer(PeerConfig::new(p.wg, p.key, [0; 32]));
        }
        self.wg = wg;
        let regions: Vec<u32> = self.derps.keys().copied().collect();
        for region in regions {
            if let Some(conn) = self.derps.remove(&region) {
                self.owners.remove(&conn.id);
                self.io.push_back(Io::Close { id: conn.id });
            }
        }
        if let Some(home) = self.home_derp {
            self.ensure_derp(home);
        }
        self.events.push_back(Event::Log("node key expired; registering a new one".into()));
        self.events.push_back(Event::NodeKeyChanged);
    }

    /// Once our key's expiry passes (like Tailscale, on our own clock: the
    /// server keeps the map poll going, but peers stop talking to us),
    /// register again, which replaces the key.
    fn check_key_expiry(&mut self) {
        let Some(t) = self.key_expiry else { return };
        if t <= self.unix_now() && self.expiry_handled != Some(t) {
            self.expiry_handled = Some(t);
            self.control.replace_expired_node_key(self.now);
        }
    }

    /// Monotonic time at which our key expires, if it does.
    fn key_expiry_deadline(&self) -> Option<Instant> {
        let t = self.key_expiry?;
        if self.expiry_handled == Some(t) {
            return None;
        }
        let wait = t.saturating_sub(self.unix_now());
        // Far-off expiries (months) are rechecked daily instead of computing
        // a huge deadline.
        Some(self.now + Duration::from_secs(wait.min(24 * 3600)))
    }

    /// Current Unix time (seconds), from the clock the driver gave us.
    fn unix_now(&self) -> u64 {
        (self.wall.1 + self.now.saturating_duration_since(self.wall.0)).as_secs()
    }

    #[inline(never)] // like rotate_node_key: keeps netmap parsing out of pump's frame
    fn apply_map(&mut self, json: &[u8]) -> Result<(), String> {
        let m = netmap::parse(json).map_err(|e| e.to_string())?;
        self.filter.update(m.packet_filter.as_deref(), m.packet_filters.as_ref());
        if let Some(node) = &m.node {
            log::debug!("self node key expiry: {:?}", node.key_expiry());
            self.key_expiry = node.key_expiry();
            self.check_key_expiry();
            (self.self_user, self.self_tagged, self.file_sharing) = (node.user, node.tagged, node.file_sharing);
            if !node.name.is_empty() && self.self_name != node.name {
                self.self_name = node.name.as_ref().into();
            }
            let mine = node.addresses();
            let v4 = mine.iter().find(|p| p.addr.is_ipv4());
            let v6 = mine.iter().find(|p| p.addr.is_ipv6());
            if let (Some(v4), Some(v6)) = (v4, v6) {
                let addrs = [v4.addr, v6.addr];
                if self.net.addresses() != addrs {
                    self.net.set_addresses(&addrs);
                    self.events.push_back(Event::Addresses(addrs.to_vec()));
                }
            }
        }
        if let Some(dm) = &m.derp_map {
            self.derp_nodes.clear();
            for (id, region) in &dm.regions {
                let Some(n) = region.nodes.iter().flatten().find(|n| !n.stun_only) else { continue };
                let connect_host = match n.fixed_ipv4() {
                    Some(ip) => ip.to_string(),
                    None => n.hostname.into(),
                };
                self.derp_nodes.insert(
                    *id,
                    DerpNode { hostname: n.hostname.into(), connect_host, port: n.derp_port(), stun: n.stun() },
                );
            }
            self.choose_home_derp();
        }
        let mut changed = false;
        if let Some(dns) = &m.dns_config {
            // A DNSConfig replaces the last one whole.
            let mut records = Vec::new();
            for r in dns.extra_records.iter().flatten() {
                let name = r.name.trim_end_matches('.');
                if let (false, Some(ip)) = (name.is_empty(), r.ipv4()) {
                    records.push((String::from(name), ip));
                }
            }
            if records != self.dns_records {
                log::info!("MagicDNS: {} of the tailnet's own records", records.len());
                self.dns_records = records;
                changed = true;
            }
        }
        if let Some(peers) = &m.peers {
            let keep: Vec<i64> = peers.iter().map(|p| p.id).collect();
            let stale: Vec<i64> = self.peers.keys().copied().filter(|id| !keep.contains(id)).collect();
            for id in stale {
                self.remove_peer(id);
            }
            for p in peers {
                self.upsert_peer(p);
            }
            changed = true;
        }
        if let Some(peers) = &m.peers_changed {
            for p in peers {
                self.upsert_peer(p);
            }
            changed = true;
        }
        if let Some(removed) = &m.peers_removed {
            for id in removed {
                self.remove_peer(*id);
            }
            changed = true;
        }
        let mut reset = Vec::new();
        if let Some(patches) = &m.peers_changed_patch {
            for patch in patches {
                let Some(peer) = self.peers.get_mut(&patch.node_id) else { continue };
                if let Some(r) = patch.derp_region {
                    peer.home_derp = Some(r);
                }
                if let Some(eps) = patch.endpoints() {
                    peer.endpoints = eps;
                }
                if let Some(d) = patch.disco_key() {
                    if peer.disco != Some(d) {
                        peer.path = magic::PathState::default();
                        reset.push(patch.node_id);
                    }
                    peer.disco = Some(d);
                    self.by_disco.retain(|_, v| *v != patch.node_id);
                    self.by_disco.insert(disco_bytes(&d), patch.node_id);
                }
                if let Some(k) = patch.key() {
                    // A new node key: re-register with WireGuard.
                    let wg = peer.wg;
                    peer.key = k;
                    self.by_key.retain(|_, v| *v != patch.node_id);
                    self.by_key.insert(key_bytes(&k), patch.node_id);
                    self.wg.upsert_peer(PeerConfig::new(wg, k, [0; 32]));
                }
            }
            changed = true;
        }
        for id in reset {
            self.reset_wg_session(id, "peer disco key changed");
        }
        if changed {
            self.events.push_back(Event::Peers(self.peers.len()));
        }
        Ok(())
    }

    fn upsert_peer(&mut self, n: &netmap::Node) {
        let Some(key) = n.key() else { return };
        let disco_key = n.disco_key();
        let routes = n.subnet_routes();
        let mut prefixes = n.addresses();
        if self.accept_routes {
            prefixes.extend(routes.iter().copied());
        }
        let home_derp = n.home_derp();
        let wg = match self.peers.get(&n.id) {
            Some(existing) => existing.wg,
            None => {
                let id = PeerId(self.next_wg);
                self.next_wg += 1;
                id
            }
        };
        if self.peers.get(&n.id).is_none_or(|p| p.key != key) {
            self.wg.upsert_peer(PeerConfig::new(wg, key, [0; 32]));
        }
        self.by_wg.insert(wg.0, n.id);
        self.by_key.insert(key_bytes(&key), n.id);
        if let Some(d) = disco_key {
            self.by_disco.retain(|_, v| *v != n.id);
            self.by_disco.insert(disco_bytes(&d), n.id);
        }
        // Keep path state across netmap updates unless the disco key changed
        // (the peer restarted, so its paths must be re-proven).
        let (path, disco_changed) = match self.peers.remove(&n.id) {
            Some(old) if old.disco == disco_key => (old.path, false),
            Some(_) => (magic::PathState::default(), true),
            None => (magic::PathState::default(), false),
        };
        self.peers.insert(
            n.id,
            Peer {
                name: n.name.as_ref().into(),
                key,
                disco: disco_key,
                prefixes,
                routes,
                home_derp,
                endpoints: n.endpoints(),
                wg,
                path,
                user: n.user,
                tagged: n.tagged,
            },
        );
        if disco_changed {
            // The peer restarted; like Go, drop the old WireGuard session.
            self.reset_wg_session(n.id, "peer disco key changed");
        }
    }

    fn remove_peer(&mut self, id: i64) {
        if let Some(p) = self.peers.remove(&id) {
            self.wg.remove_peer(p.wg);
            self.by_wg.remove(&p.wg.0);
            self.by_key.remove(p.key.as_bytes());
            self.by_disco.retain(|_, v| *v != id);
        }
    }

    /// The DERP map changed: re-measure region latency (netcheck), which
    /// then picks our home region. Keeps the current home meanwhile.
    fn choose_home_derp(&mut self) {
        if self.home_derp.is_some_and(|r| !self.derp_nodes.contains_key(&r)) {
            self.home_derp = None;
        }
        self.start_netcheck();
    }

    /// Makes `region` our home DERP: connect, mark preferred, advertise.
    pub(super) fn set_home_derp(&mut self, region: u32) {
        if self.home_derp == Some(region) {
            return;
        }
        let old = self.home_derp.replace(region);
        self.events.push_back(Event::HomeDerp(region));
        self.update_endpoints();
        self.ensure_derp(region);
        for (r, preferred) in [(old, false), (Some(region), true)] {
            if let Some(c) = r.and_then(|r| self.derps.get_mut(&r)).and_then(|d| d.client.as_mut()) {
                if c.is_ready() && c.note_preferred(preferred).is_ok() {
                    let out = c.take_outgoing();
                    let id = self.derps[&r.unwrap()].id;
                    self.io.push_back(Io::Send { id, data: out });
                }
            }
        }
    }

    // ---- DERP connections -----------------------------------------------

    fn ensure_derp(&mut self, region: u32) {
        if !self.derps.contains_key(&region) {
            self.open_derp(region);
        }
    }

    // Kept out of ensure_derp, which runs on every DERP send.
    #[cold]
    #[inline(never)]
    fn open_derp(&mut self, region: u32) {
        let Some(node) = self.derp_nodes.get(&region).cloned() else { return };
        let id = self.alloc_conn(Owner::Derp(region));
        // With the driver's TLS, sends are plaintext frames it can drop
        // whole; rustls' ciphertext can't be.
        let tls = stream::driver_tls_name(true, &node.hostname);
        self.io.push_back(Io::Connect { id, host: node.connect_host.clone(), port: node.port, tls, lossy: stream::DRIVER_TLS });
        let now = self.now;
        let conn = Box::new(DerpConn { id, node, client: None, queue: VecDeque::new(), last_rx: now, last_used: now });
        self.derps.insert(region, conn);
    }

    fn derp_send(&mut self, region: u32, dst: NodePublicKey, pkt: Vec<u8>) {
        self.ensure_derp(region);
        let Some(conn) = self.derps.get_mut(&region) else { return };
        conn.last_used = self.now;
        log::trace!(
            "derp_send region {region}: {} bytes, ready={}, queued={}",
            pkt.len(),
            conn.client.as_ref().is_some_and(|c| c.is_ready()),
            conn.queue.len()
        );
        match conn.client.as_mut() {
            Some(c) if c.is_ready() => {
                if c.send_packet(&dst, &pkt).is_ok() {
                    let out = c.take_outgoing();
                    let id = conn.id;
                    self.io.push_back(Io::Send { id, data: out });
                }
            }
            _ => {
                if conn.queue.len() < DERP_QUEUE_MAX {
                    conn.queue.push_back((dst, pkt));
                }
            }
        }
    }

    fn derp_connected(&mut self, region: u32) {
        let tls = self.tls.clone();
        let node_private = self.node_private.clone();
        let Some(conn) = self.derps.get_mut(&region) else { return };
        let stream = match SecureStream::tls(tls, &conn.node.hostname) {
            Ok(s) => s,
            Err(e) => return self.drop_derp(region, &format!("DERP TLS: {e:?}")),
        };
        match DerpClient::new(&conn.node.hostname, stream, node_private) {
            Ok(mut c) => {
                let out = c.take_outgoing();
                conn.client = Some(c);
                conn.last_rx = self.now;
                let id = conn.id;
                self.io.push_back(Io::Send { id, data: out });
            }
            Err(e) => self.drop_derp(region, &format!("DERP: {e:?}")),
        }
    }

    fn derp_data(&mut self, region: u32, data: &[u8]) {
        let now = self.now;
        let home = self.home_derp == Some(region);
        let Some(conn) = self.derps.get_mut(&region) else { return };
        conn.last_rx = now;
        let Some(client) = conn.client.as_mut() else { return };
        if let Err(e) = client.feed(data) {
            return self.drop_derp(region, &format!("DERP: {e:?}"));
        }
        let mut received = Vec::new();
        while let Some(ev) = client.poll_event() {
            match ev {
                DerpEvent::Ready => {
                    let _ = client.note_preferred(home);
                    while let Some((dst, pkt)) = conn.queue.pop_front() {
                        let _ = client.send_packet(&dst, &pkt);
                    }
                    self.derp_backoff.reset();
                    self.events.push_back(Event::Log(format!("DERP region {region} connected")));
                }
                DerpEvent::Recv { src, packet } => {
                    conn.last_used = now;
                    received.push((src, packet))
                }
                DerpEvent::Health(h) if !h.is_empty() => {
                    self.events.push_back(Event::Log(format!("DERP {region} health: {h}")))
                }
                _ => {}
            }
        }
        let out = client.take_outgoing();
        let id = conn.id;
        if !out.is_empty() {
            self.io.push_back(Io::Send { id, data: out });
        }
        for (src, pkt) in received {
            if crate::disco::is_disco(&pkt) {
                self.handle_disco(magic::Source::Derp { region, node: src }, &pkt);
            } else {
                self.handle_wg(pkt, None, Some(src));
            }
        }
    }

    fn drop_derp(&mut self, region: u32, why: &str) {
        if let Some(conn) = self.derps.remove(&region) {
            self.owners.remove(&conn.id);
            self.io.push_back(Io::Close { id: conn.id });
        }
        self.derp_disconnected(region, why);
    }

    fn derp_disconnected(&mut self, region: u32, why: &str) {
        self.events.push_back(Event::Error(format!("DERP region {region}: {why}")));
        if self.home_derp == Some(region) {
            self.derp_retry_at = Some(self.now + self.derp_backoff.next_delay());
        }
    }
}

fn key_bytes(k: &NodePublicKey) -> [u8; 32] {
    k.as_bytes().try_into().expect("32-byte key")
}

fn disco_bytes(k: &DiscoPublicKey) -> [u8; 32] {
    k.as_bytes().try_into().expect("32-byte key")
}

#[cfg(test)]
mod tests {
    use super::*;

    const HOME: u32 = 1;

    pub(super) fn engine(now: Instant) -> Engine {
        // Disco pings and STUN need it; other tests seed it only when they run first.
        crate::rng::seed(&[5; 32]);
        let cfg = EngineConfig {
            control: ControlConfig { url: "http://control.test".into(), auth_key: None, hostname: "test".into(), extra_roots: Vec::new() },
            machine_private: [1; 32],
            node_private: [2; 32],
            disco_private: [3; 32],
        };
        let mut e = Engine::new(cfg, now, Duration::from_secs(1_700_000_000)).unwrap();
        let node = DerpNode { hostname: "derp.test".into(), connect_host: "derp.test".into(), port: 443, stun: None };
        e.derp_nodes.insert(HOME, node);
        e.home_derp = Some(HOME);
        e
    }

    /// Connections opened to the home DERP region since the last call.
    fn derp_connects(e: &mut Engine) -> usize {
        let io: Vec<Io> = core::iter::from_fn(|| e.poll_io()).collect();
        io.iter().filter(|io| matches!(io, Io::Connect { id, .. } if matches!(e.owners.get(id), Some(Owner::Derp(HOME))))).count()
    }

    pub(super) fn add_peer(e: &mut Engine, id: i64, name: &str, home_derp: Option<u32>, path: magic::PathState) {
        let peer = Peer {
            name: name.into(),
            key: NodePublicKey::from_bytes([id as u8; 32]),
            disco: None,
            prefixes: Vec::new(),
            routes: Vec::new(),
            home_derp,
            endpoints: Vec::new(),
            wg: PeerId(id as u32),
            path,
            user: 0,
            tagged: false,
        };
        e.peers.insert(id, peer);
    }

    #[test]
    fn routes_include_peer_addresses_outside_tailscales_ranges() {
        let mut e = engine(Instant::from_nanos(1_000_000_000));
        let pre = |s: &str| netmap::parse_prefix(s).unwrap();
        let ip = |s: &str| s.parse().unwrap();
        // Tailscale's ranges: known to the MITM already.
        add_peer(&mut e, 1, "pc.example.ts.net.", None, magic::PathState::default());
        e.peers.get_mut(&1).unwrap().prefixes.extend([pre("100.64.0.2/32"), pre("fd7a:115c:a1e0::2/128")]);
        // Headscale with `prefixes: v4: 172.16.0.0/12`, and a subnet router.
        add_peer(&mut e, 2, "desktop.example.com.", None, magic::PathState::default());
        e.peers.get_mut(&2).unwrap().prefixes.extend([pre("172.16.0.7/32"), pre("fd00:1::7/128")]);
        e.peers.get_mut(&2).unwrap().routes.push(pre("192.168.50.0/24"));
        assert_eq!(e.routes(), [(ip("172.16.0.7"), 32), (ip("fd00:1::7"), 128)]);
        e.set_accept_routes(true);
        assert_eq!(e.routes(), [(ip("192.168.50.0"), 24), (ip("172.16.0.7"), 32), (ip("fd00:1::7"), 128)]);
    }

    #[test]
    fn hosts_have_the_tailnets_own_records_by_exact_name() {
        let mut e = engine(Instant::from_nanos(1_000_000_000));
        add_peer(&mut e, 7, "nas.example.ts.net.", None, magic::PathState::default());
        e.peers.get_mut(&7).unwrap().prefixes.push(netmap::parse_prefix("100.64.0.10/32").unwrap());
        let map = br#"{"DNSConfig": {"ExtraRecords": [
            {"Name": "drive.nas.example.com.", "Type": "A", "Value": "100.64.0.10"},
            {"Name": "NAS.example.ts.net", "Type": "A", "Value": "100.64.0.99"},
            {"Name": "v6.nas.example.com", "Type": "AAAA", "Value": "fd7a::3"}]}}"#;
        e.apply_map(map).unwrap();
        assert!(e.events.iter().any(|ev| matches!(ev, Event::Peers(1))));
        let ip = |s: &str| s.parse().unwrap();
        assert_eq!(
            e.hosts(),
            [
                Host { ip: ip("100.64.0.10"), name: "nas.example.ts.net", short: Some("nas") },
                Host { ip: ip("100.64.0.10"), name: "drive.nas.example.com", short: None },
            ]
        );

        // A map without DNSConfig leaves them, and says nothing.
        e.events.clear();
        e.apply_map(br#"{"KeepAlive": true}"#).unwrap();
        assert_eq!(e.hosts().len(), 2);
        assert!(e.events.is_empty());

        // A DNSConfig without them removes them.
        e.apply_map(br#"{"DNSConfig": {"Resolvers": []}}"#).unwrap();
        assert_eq!(e.hosts().len(), 1);
        assert!(e.events.iter().any(|ev| matches!(ev, Event::Peers(1))));
    }

    #[test]
    fn active_peers_report_their_paths() {
        let start = Instant::from_nanos(1_000_000_000);
        let now = start + Duration::from_secs(100);
        let mut e = engine(now);
        let addr: SocketAddr = "192.0.2.10:41641".parse().unwrap();
        let sent = |ago: u64| Some(now - Duration::from_secs(ago));
        // Direct (pong 2 s ago), sent to 5 s ago.
        add_peer(&mut e, 1, "gaming-pc.tail1234.ts.net.", Some(8), magic::PathState::for_test(sent(5), Some((addr, now - Duration::from_secs(2)))));
        // Its direct path lapsed (pong 20 s ago): relayed through its home region.
        add_peer(&mut e, 2, "laptop.tail1234.ts.net.", Some(8), magic::PathState::for_test(sent(1), Some((addr, now - Duration::from_secs(20)))));
        // No region of its own: ours.
        add_peer(&mut e, 3, "phone.tail1234.ts.net.", None, magic::PathState::for_test(sent(30), None));
        // No direct path, but a peer relay path confirmed 3 s ago.
        let mut relayed = magic::PathState::for_test(sent(10), None);
        relayed.relay = Some(alloc::boxed::Box::new(relay::RelayPath::for_test(addr, now - Duration::from_secs(3), Duration::from_millis(9))));
        add_peer(&mut e, 6, "desktop.tail1234.ts.net.", Some(8), relayed);
        // Idle for longer than SESSION_ACTIVE, or never used: not listed.
        add_peer(&mut e, 4, "old.tail1234.ts.net.", Some(8), magic::PathState::for_test(sent(60), None));
        add_peer(&mut e, 5, "unused.tail1234.ts.net.", Some(8), magic::PathState::default());

        assert_eq!(
            e.active_peers(),
            [
                ActivePeer { name: "laptop", path: Path::Derp(8), latency: None },
                ActivePeer { name: "gaming-pc", path: Path::Direct, latency: Some(Duration::from_millis(4)) },
                ActivePeer { name: "desktop", path: Path::PeerRelay, latency: Some(Duration::from_millis(9)) },
                ActivePeer { name: "phone", path: Path::Derp(HOME), latency: None },
            ]
        );
    }

    #[test]
    fn network_up_retries_derp_now() {
        let now = Instant::from_nanos(1_000_000_000);
        let mut e = engine(now);
        // Home DERP lost while offline, its backoff grown to 16 s.
        for _ in 0..4 {
            e.derp_backoff.next_delay();
        }
        e.derp_retry_at = Some(now + Duration::from_secs(16));
        derp_connects(&mut e);

        e.network_up(now);
        assert_eq!(derp_connects(&mut e), 1);
        assert_eq!(e.derp_retry_at, None);
        assert_eq!(e.derp_backoff.clone().next_delay(), Duration::from_secs(1));
        // Repeated calls don't open more connections.
        e.network_up(now);
        assert_eq!(derp_connects(&mut e), 0);
    }

    #[test]
    fn network_up_leaves_a_derp_connection_alone() {
        let now = Instant::from_nanos(1_000_000_000);
        let mut e = engine(now);
        e.ensure_derp(HOME);
        e.derp_backoff.next_delay();
        derp_connects(&mut e);

        e.network_up(now);
        assert_eq!(derp_connects(&mut e), 0);
        assert_eq!(e.derps.len(), 1);
        assert_eq!(e.derp_backoff.clone().next_delay(), Duration::from_secs(2));
    }

    #[test]
    fn control_events_follow_the_map_stream() {
        let now = Instant::from_nanos(1_000_000_000);
        let mut e = engine(now);
        let controls = |e: &mut Engine| -> Vec<bool> {
            core::iter::from_fn(|| e.poll_event()).filter_map(|ev| if let Event::Control(up) = ev { Some(up) } else { None }).collect()
        };
        e.flush(now);
        assert!(controls(&mut e).is_empty());

        e.control.force_polling(7);
        e.flush(now);
        assert_eq!(controls(&mut e), [true]);
        e.flush(now);
        assert!(controls(&mut e).is_empty());

        e.control.on_closed(7, now);
        e.flush(now);
        assert_eq!(controls(&mut e), [false]);
    }
}
