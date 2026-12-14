//! Userspace TCP/IP stack for the tailnet side, built on smoltcp.
//!
//! IP packets decrypted from WireGuard are injected here; packets the stack
//! emits are drained and sent through the tunnel. On top sits a small
//! BSD-like socket API (ids, non-blocking calls, readiness) that the socket
//! MITM layer maps intercepted `bsd:u` calls onto.

use alloc::collections::{BTreeMap, VecDeque};
use alloc::vec;
use alloc::vec::Vec;
use core::net::{IpAddr, SocketAddr};
use core::time::Duration;

use smoltcp::iface::{Config, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{self, Device, DeviceCapabilities, Medium};
use smoltcp::socket::tcp;
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr, IpEndpoint};

use crate::time::Instant;

/// Tailscale's tunnel MTU.
pub const MTU: usize = 1280;

// Overlay socket memory. On the Switch every byte comes out of the
// sysmodule's fixed heap, shared with the engine and with every app's
// sockets, so buffers are smaller there and all of them draw from one
// budget: past it, new TCP sockets are refused and datagrams dropped
// instead of the heap running out.
//
// A TCP buffer caps throughput at its size per round trip: the receive
// buffer is the window, and the send buffer holds what is in flight. So a
// connection starts with small buffers (`tcp_start_size`: TCP_RX / TCP_TX,
// less when the budget is crowded, down to TCP_MIN, instead of being
// refused), and a buffer that is used up every round trip is doubled, up to
// TCP_RX_MAX / TCP_TX_MAX, while the budget has room (`grow_buffers`). An
// idle or slow connection never grows, whoever opened it and whenever.
#[cfg(not(any(target_os = "horizon", feature = "switch-limits")))]
mod limits {
    /// Receive / send buffer of a new TCP connection.
    pub const TCP_RX: usize = 64 << 10;
    pub const TCP_TX: usize = 64 << 10;
    /// What they may grow to.
    pub const TCP_RX_MAX: usize = 256 << 10;
    pub const TCP_TX_MAX: usize = 256 << 10;
    /// Datagrams queued per UDP socket (bytes, counting allocation size).
    pub const UDP_RX: usize = 512 << 10;
    pub const BUDGET: usize = usize::MAX;
    /// Packets waiting for the tunnel (see `Queues`).
    pub const OUT_PKTS: usize = 256;
    /// See the Switch's.
    pub const FULL_FREE: usize = 0;
}
// Measured on the console: a Moonlight stream keeps 0-6 KB queued while the
// app reads; only a suspended app (HOME menu) fills a queue, and stale video
// is useless then anyway. Heap fragmentation, not the total, is the limit.
#[cfg(any(target_os = "horizon", feature = "switch-limits"))]
mod limits {
    pub const TCP_RX: usize = 32 << 10;
    pub const TCP_TX: usize = 32 << 10;
    // Measured on the console, an HTTPS download from a peer 62 ms away:
    // 8 Mbit/s with a 64 KB receive buffer, 16 with 128 KB (both the
    // window / round trip limit), then 17 with 192, 19 with 256 and 21 with
    // 400 KB, where the heap's largest free block was down to 64 KB.
    pub const TCP_RX_MAX: usize = 128 << 10;
    pub const TCP_TX_MAX: usize = 128 << 10;
    pub const UDP_RX: usize = 64 << 10;
    /// Default; the sysmodule's config can change it (`set_budget`).
    pub const BUDGET: usize = 320 << 10;
    pub const OUT_PKTS: usize = 64;
    /// A new connection gets TCP_RX and TCP_TX while this much of the
    /// budget is free, whatever else is open, and growing a buffer leaves
    /// as much free: a player opens its next stream before it closes the
    /// old one, so a grown connection must not starve the one after it.
    pub const FULL_FREE: usize = 96 << 10;
}
use limits::*;
/// Smallest TCP buffer (each direction): a few full-size segments.
const TCP_MIN: usize = 4 << 10;

/// A buffer is doubled when it was used up over this many round trips (and
/// GROW_MIN_WINDOW at least): GROW_USED_NUM / GROW_USED_DEN of it or more
/// received by the app, or acknowledged by the peer, per round trip. Several
/// round trips, because data comes in bursts one round trip apart: a window
/// as long as one would hold two of them at times and none at others.
const GROW_AFTER: u32 = 4;
const GROW_MIN_WINDOW: Duration = Duration::from_millis(100);
const GROW_USED_NUM: u64 = 3;
const GROW_USED_DEN: u64 = 4;
/// The round trip time taken for a connection that has none measured: one
/// whose handshake was sent twice, and that has sent nothing since (only
/// data of ours and its acknowledgement are timed).
const GROW_RTT_UNKNOWN: Duration = Duration::from_millis(100);
/// After the allocator refused a larger buffer, how long until the next try.
const GROW_RETRY: Duration = Duration::from_secs(5);

/// Buffer size for a crowded budget with `free` bytes left: a tenth of it,
/// rounded down to a power of two, between TCP_MIN and `max`.
fn tcp_buffer_size(free: usize, max: usize) -> usize {
    let tenth = free / 10;
    if tenth < TCP_MIN {
        return TCP_MIN;
    }
    (1usize << (usize::BITS - 1 - tenth.leading_zeros())).clamp(TCP_MIN, max)
}

/// Buffer size (`full` at best) for a new TCP connection when `free` budget
/// bytes are left: the full one while FULL_FREE is free, else as
/// `tcp_buffer_size`. With the Switch's 320 KB: four connections with 32 KB
/// each way, then eight with 4 KB (12 at once, before UDP queues and
/// growth).
fn tcp_start_size(free: usize, full: usize) -> usize {
    if free >= FULL_FREE.max(TCP_RX + TCP_TX) {
        full
    } else {
        tcp_buffer_size(free, full)
    }
}

/// What moved on a connection since `since`, for `grow_buffers`.
#[derive(Default)]
struct Meter {
    since: Option<Instant>,
    /// Bytes the app received, and bytes it sent, since `since`.
    rx_bytes: usize,
    tx_bytes: usize,
    /// The send queue at `since`.
    tx_queue: usize,
    /// No growing before this (see GROW_RETRY).
    retry_at: Option<Instant>,
}

/// Zero bytes: `len` of them, or half as many (as a power of two) and so on
/// down to TCP_MIN when the allocator can't provide that many in one piece.
fn zeroed_up_to(mut len: usize) -> Option<Vec<u8>> {
    loop {
        let mut v = Vec::new();
        if v.try_reserve_exact(len).is_ok() {
            v.resize(len, 0);
            return Some(v);
        }
        if len / 2 < TCP_MIN {
            return None;
        }
        len = (len / 2).next_power_of_two();
    }
}

const EPHEMERAL_PORTS: core::ops::RangeInclusive<u16> = 49152..=65535;

// A socket the app has closed is kept until TCP's goodbye is done, and with
// it its buffers. That must not take long: a download closed halfway (a
// player stopping or seeking) would otherwise fill the closed socket's
// receive buffer and then answer the sender's window probes for ever, and
// every such socket leaves later connections smaller buffers.
/// Longest wait for the peer's FIN once it has acknowledged ours.
const ORPHAN_FIN_WAIT: Duration = Duration::from_secs(10);
/// Longest a closed socket may take in all, e.g. to deliver what the app
/// sent before closing to a peer that has stopped reading; then it's reset.
const ORPHAN_MAX: Duration = Duration::from_secs(60);
/// Longest wait for a reset to be sent (the tunnel's queue can be full).
const RESET_GRACE: Duration = Duration::from_secs(2);

/// A closed TCP socket still saying goodbye.
struct Closing {
    handle: SocketHandle,
    /// When the app closed it.
    since: Instant,
    /// When it was found reset with the RST still to be sent.
    reset_at: Option<Instant>,
}

impl Closing {
    /// When `reap_closing` next has to look at it, absent packets.
    fn deadline(&self, now: Instant) -> Instant {
        match self.reset_at {
            Some(at) => at + RESET_GRACE,
            None if now < self.since + ORPHAN_FIN_WAIT => self.since + ORPHAN_FIN_WAIT,
            None => self.since + ORPHAN_MAX,
        }
    }
}

/// TCP sockets and what the closed ones still hold, for the log.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TcpStats {
    /// Sockets an app holds (connections and funded listeners).
    pub open: usize,
    /// Closed sockets still saying goodbye, and their buffers' bytes.
    pub closing: usize,
    pub closing_bytes: usize,
}

pub type SockId = u32;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NetError {
    WouldBlock,
    NotConnected,
    InvalidSocket,
    AddrInUse,
    ConnectionRefused,
    ConnectionReset,
    Invalid,
    /// The overlay memory budget is used up.
    NoBuffers,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Readiness {
    pub readable: bool,
    pub writable: bool,
    /// Peer closed / reset: reads return EOF or an error.
    pub hup: bool,
}

/// Packet queues that smoltcp reads from and writes to.
// The engine drains `outbound` every time it runs. While it doesn't (paused,
// or asleep) apps' datagrams would pile up without limit and exhaust the heap,
// so past OUT_PKTS new ones are dropped, as a full network card would, and TCP
// keeps its data in the socket's send buffer until the next poll.
#[derive(Default)]
struct Queues {
    inbound: VecDeque<Vec<u8>>,
    outbound: VecDeque<Vec<u8>>,
}

impl Queues {
    fn outbound_full(&self) -> bool {
        self.outbound.len() >= OUT_PKTS
    }
}

struct RxToken(Vec<u8>);
struct TxToken<'a>(&'a mut VecDeque<Vec<u8>>);

impl phy::RxToken for RxToken {
    fn consume<R, F: FnOnce(&[u8]) -> R>(self, f: F) -> R {
        f(&self.0)
    }
}

impl phy::TxToken for TxToken<'_> {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
        let mut buf = vec![0u8; len];
        let r = f(&mut buf);
        self.0.push_back(buf);
        r
    }
}

impl Device for Queues {
    type RxToken<'a> = RxToken;
    type TxToken<'a> = TxToken<'a>;

    fn receive(&mut self, _: smoltcp::time::Instant) -> Option<(RxToken, TxToken<'_>)> {
        let pkt = self.inbound.pop_front()?;
        Some((RxToken(pkt), TxToken(&mut self.outbound)))
    }

    fn transmit(&mut self, _: smoltcp::time::Instant) -> Option<TxToken<'_>> {
        if self.outbound_full() {
            return None;
        }
        Some(TxToken(&mut self.outbound))
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = MTU;
        caps
    }
}

enum Sock {
    Tcp(SocketHandle),
    /// A listener keeps one smoltcp socket listening at a time and moves
    /// connected ones to `ready` (smoltcp listeners accept a single peer).
    /// `listening` is funded only when a SYN arrives for the port and freed
    /// again if none is pending, so an idle listener costs no buffers.
    Listener { port: u16, listening: Option<SocketHandle>, ready: VecDeque<SocketHandle>, backlog: usize },
    /// UDP is handled here rather than by smoltcp: received datagrams are
    /// queued as they arrive, so an idle socket costs nothing.
    Udp { port: u16, rx: VecDeque<(SocketAddr, Vec<u8>)>, rx_bytes: usize },
}

pub struct Netstack {
    iface: Interface,
    sockets: SocketSet<'static>,
    dev: Queues,
    socks: BTreeMap<SockId, Sock>,
    /// Closed TCP sockets still finishing their shutdown handshake.
    closing: Vec<Closing>,
    /// Open TCP sockets (see `Meter`).
    meters: BTreeMap<SocketHandle, Meter>,
    next_id: SockId,
    next_port: u16,
    addrs: Vec<IpAddr>,
    /// Overlay buffer bytes currently allocated (see `limits`).
    used: usize,
    /// Most overlay buffer bytes that may be allocated at once.
    budget: usize,
    /// Rebuilds IPv4 datagrams that arrived fragmented (see `reasm`).
    reasm: reasm::Reassembler,
    /// The most recent time [`Self::poll`] saw, for ageing out fragments.
    last_now: Instant,
    /// IPv4 identification for the next datagram we fragment.
    next_ip_id: u16,
}

fn random_ephemeral_port() -> u16 {
    let mut b = [0u8; 2];
    let _ = crate::rng::fill(&mut b);
    let span = EPHEMERAL_PORTS.end() - EPHEMERAL_PORTS.start() + 1;
    EPHEMERAL_PORTS.start() + u16::from_le_bytes(b) % span
}

fn smol_now(now: Instant) -> smoltcp::time::Instant {
    smoltcp::time::Instant::from_micros((now.as_nanos() / 1000) as i64)
}

fn endpoint(addr: SocketAddr) -> IpEndpoint {
    IpEndpoint::new(addr.ip().into(), addr.port())
}

fn socket_addr(ep: IpEndpoint) -> SocketAddr {
    SocketAddr::new(ep.addr.into(), ep.port)
}

impl Netstack {
    pub fn new(now: Instant) -> Self {
        let mut dev = Queues::default();
        let config = Config::new(HardwareAddress::Ip);
        let mut iface = Interface::new(config, &mut dev, smol_now(now));
        // Everything not on-link goes "out the tunnel"; with Medium::Ip the
        // gateway is never resolved, it only has to exist.
        let _ = iface.routes_mut().add_default_ipv4_route(core::net::Ipv4Addr::new(100, 100, 100, 100));
        let _ = iface
            .routes_mut()
            .add_default_ipv6_route(core::net::Ipv6Addr::new(0xfd7a, 0x115c, 0xa1e0, 0, 0, 0, 0x6464, 0x6464));
        Self {
            iface,
            sockets: SocketSet::new(Vec::new()),
            dev,
            socks: BTreeMap::new(),
            closing: Vec::new(),
            next_id: 1,
            // Random start: after a restart with the same tailnet IP, reusing
            // the previous run's 4-tuples would collide with connections the
            // peer still considers established.
            next_port: random_ephemeral_port(),
            addrs: Vec::new(),
            meters: BTreeMap::new(),
            used: 0,
            budget: BUDGET,
            reasm: reasm::Reassembler::new(),
            last_now: now,
            next_ip_id: random_ephemeral_port(),
        }
    }

    /// Sets this node's tailnet addresses (from the netmap).
    pub fn set_addresses(&mut self, addrs: &[IpAddr]) {
        self.addrs = addrs.to_vec();
        self.iface.update_ip_addrs(|cidrs| {
            cidrs.clear();
            for a in addrs {
                let cidr = match a {
                    IpAddr::V4(v4) => IpCidr::new(IpAddress::Ipv4(*v4), 32),
                    IpAddr::V6(v6) => IpCidr::new(IpAddress::Ipv6(*v6), 128),
                };
                let _ = cidrs.push(cidr);
            }
        });
    }

    pub fn addresses(&self) -> &[IpAddr] {
        &self.addrs
    }

    /// Delivers an IP packet received from the tunnel.
    pub fn inject(&mut self, packet: Vec<u8>) {
        // A fragment is held until its datagram is whole; smoltcp and the UDP
        // parser both need the complete packet (Sunshine's video arrives
        // fragmented when the Switch reaches it through a subnet route).
        let packet = if reasm::is_fragment(&packet) {
            match self.reasm.accept(packet, self.last_now) {
                Some(whole) => whole,
                None => return,
            }
        } else {
            packet
        };
        if let Some(packet) = self.deliver_udp(packet) {
            if let Some(port) = self.syn_port(&packet) {
                self.arm_listener(port);
            }
            self.dev.inbound.push_back(packet);
        }
    }

    /// Overlay buffer bytes in use (TCP socket buffers, queued datagrams).
    pub fn buffer_usage(&self) -> usize {
        self.used
    }

    pub fn tcp_stats(&self) -> TcpStats {
        let open = self
            .socks
            .values()
            .map(|s| match s {
                Sock::Tcp(_) => 1,
                Sock::Listener { listening, ready, .. } => usize::from(listening.is_some()) + ready.len(),
                Sock::Udp { .. } => 0,
            })
            .sum();
        let closing_bytes = self.closing.iter().map(|c| tcp_buffers(self.sockets.get::<tcp::Socket>(c.handle))).sum();
        TcpStats { open, closing: self.closing.len(), closing_bytes }
    }

    /// Releases spare queue capacity (see [`crate::trim_vec`]).
    pub fn trim(&mut self) {
        self.dev.inbound.shrink_to_fit();
        self.dev.outbound.shrink_to_fit();
        crate::trim_vec(&mut self.closing);
        for s in self.socks.values_mut() {
            match s {
                Sock::Udp { rx, .. } => rx.shrink_to_fit(),
                Sock::Listener { ready, .. } => ready.shrink_to_fit(),
                Sock::Tcp(_) => {}
            }
        }
    }

    /// Sets the overlay buffer budget (bytes). Applies to new allocations;
    /// existing buffers are kept.
    pub fn set_budget(&mut self, bytes: usize) {
        self.budget = bytes;
    }

    /// Runs the stack. Returns true if socket state may have changed.
    pub fn poll(&mut self, now: Instant) -> bool {
        self.last_now = now;
        let changed = self.iface.poll(smol_now(now), &mut self.dev, &mut self.sockets)
            != smoltcp::iface::PollResult::None;
        self.service_listeners();
        self.reap_closing();
        self.grow_buffers(now);
        changed
    }

    /// Takes IP packets the stack wants to send into the tunnel.
    pub fn take_outbound(&mut self) -> impl Iterator<Item = Vec<u8>> + '_ {
        self.dev.outbound.drain(..)
    }

    /// When [`Self::poll`] should next run (absent new input).
    pub fn poll_at(&mut self, now: Instant) -> Option<Instant> {
        let stack = self
            .iface
            .poll_at(smol_now(now), &self.sockets)
            .map(|at| Instant::from_nanos(at.total_micros().max(0) as u64 * 1000));
        // Closed sockets are given up on by the clock, packets or none.
        let closing = self.closing.iter().map(|c| c.deadline(now)).min();
        match (stack, closing) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        }
    }

    // ---- socket API ------------------------------------------------------

    pub fn tcp_connect(&mut self, remote: SocketAddr) -> Result<SockId, NetError> {
        self.tcp_connect_from(0, remote)
    }

    /// Connects from `local_port`, the port the app bound the socket to
    /// (some servers, such as NFS with `secure`, only take clients from
    /// below 1024), or from an ephemeral port if it's 0. `AddrInUse` if a
    /// connection from that port to `remote` already exists.
    pub fn tcp_connect_from(&mut self, local_port: u16, remote: SocketAddr) -> Result<SockId, NetError> {
        if local_port != 0 {
            let taken = self.socks.values().any(|s| match s {
                Sock::Tcp(h) => {
                    let t = self.sockets.get::<tcp::Socket>(*h);
                    t.local_endpoint().is_some_and(|l| l.port == local_port) && t.remote_endpoint().map(socket_addr) == Some(remote)
                }
                _ => false,
            });
            if taken {
                return Err(NetError::AddrInUse);
            }
        }
        let handle = self.new_tcp()?;
        let port = if local_port != 0 { local_port } else { self.ephemeral_port() };
        let sock = self.sockets.get_mut::<tcp::Socket>(handle);
        if sock.connect(self.iface.context(), endpoint(remote), port).is_err() {
            self.remove_tcp(handle);
            return Err(NetError::Invalid);
        }
        Ok(self.insert(Sock::Tcp(handle)))
    }

    pub fn tcp_listen(&mut self, port: u16, backlog: usize) -> Result<SockId, NetError> {
        let in_use = self.socks.values().any(|s| matches!(s, Sock::Listener { port: p, .. } if *p == port));
        if in_use || port == 0 {
            return Err(NetError::AddrInUse);
        }
        Ok(self.insert(Sock::Listener { port, listening: None, ready: VecDeque::new(), backlog: backlog.max(1) }))
    }

    /// Accepts a pending connection on a listener.
    pub fn tcp_accept(&mut self, id: SockId) -> Result<(SockId, SocketAddr), NetError> {
        loop {
            let Some(Sock::Listener { ready, .. }) = self.socks.get_mut(&id) else {
                return Err(NetError::InvalidSocket);
            };
            let handle = ready.pop_front().ok_or(NetError::WouldBlock)?;
            match self.sockets.get::<tcp::Socket>(handle).remote_endpoint() {
                Some(peer) => return Ok((self.insert(Sock::Tcp(handle)), socket_addr(peer))),
                // Reset while queued: free it and try the next one, as a
                // kernel would (servers treat a failed accept after poll
                // said "ready" as fatal; sys-ftpd restarts itself).
                None => self.remove_tcp(handle),
            }
        }
    }

    pub fn send(&mut self, id: SockId, data: &[u8]) -> Result<usize, NetError> {
        let Some(&Sock::Tcp(h)) = self.socks.get(&id) else {
            return Err(NetError::InvalidSocket);
        };
        let sock = self.sockets.get_mut::<tcp::Socket>(h);
        if !sock.may_send() {
            return Err(if sock.state() == tcp::State::SynSent { NetError::WouldBlock } else { NetError::NotConnected });
        }
        match sock.send_slice(data) {
            Ok(0) if !data.is_empty() => Err(NetError::WouldBlock),
            Ok(n) => {
                if let Some(m) = self.meters.get_mut(&h) {
                    m.tx_bytes += n;
                }
                Ok(n)
            }
            Err(_) => Err(NetError::NotConnected),
        }
    }

    /// Reads stream data. `Ok(0)` means the peer closed (EOF).
    pub fn recv(&mut self, id: SockId, buf: &mut [u8]) -> Result<usize, NetError> {
        let Some(&Sock::Tcp(h)) = self.socks.get(&id) else {
            return Err(NetError::InvalidSocket);
        };
        let sock = self.sockets.get_mut::<tcp::Socket>(h);
        match sock.recv_slice(buf) {
            Ok(0) if sock.may_recv() || sock.state() == tcp::State::SynSent => Err(NetError::WouldBlock),
            Ok(n) => {
                if let Some(m) = self.meters.get_mut(&h) {
                    m.rx_bytes += n;
                }
                Ok(n)
            }
            Err(tcp::RecvError::Finished) => Ok(0),
            Err(tcp::RecvError::InvalidState) => {
                if sock.state() == tcp::State::Closed {
                    Err(NetError::ConnectionReset)
                } else {
                    Err(NetError::WouldBlock)
                }
            }
        }
    }

    /// Half-closes the sending side (FIN).
    pub fn shutdown_write(&mut self, id: SockId) -> Result<(), NetError> {
        self.tcp(id)?.close();
        Ok(())
    }

    pub fn udp_bind(&mut self, port: u16) -> Result<SockId, NetError> {
        let port = if port == 0 { self.ephemeral_port() } else { port };
        if self.udp_port_in_use(port) {
            return Err(NetError::AddrInUse);
        }
        Ok(self.insert(Sock::Udp { port, rx: VecDeque::new(), rx_bytes: 0 }))
    }

    pub fn udp_send_to(&mut self, id: SockId, data: &[u8], dst: SocketAddr) -> Result<(), NetError> {
        let Some(Sock::Udp { port, .. }) = self.socks.get(&id) else { return Err(NetError::InvalidSocket) };
        let src = self.addrs.iter().copied().find(|a| a.is_ipv4() == dst.is_ipv4()).ok_or(NetError::Invalid)?;
        let src = SocketAddr::new(src, *port);
        if let Some(pkt) = udp::build(src, dst, data, MTU) {
            if !self.dev.outbound_full() {
                self.dev.outbound.push_back(pkt);
            }
            return Ok(());
        }
        // Past the tunnel's MTU: send it in fragments, as any IP stack would
        // (games send datagrams a little over it; the far end reassembles).
        let id = self.next_ip_id;
        self.next_ip_id = id.wrapping_add(1);
        let frags = udp::fragments_v4(src, dst, data, MTU, id).ok_or(NetError::Invalid)?;
        // All or none: a datagram missing a fragment is lost anyway.
        if self.dev.outbound.len() + frags.len() <= OUT_PKTS {
            self.dev.outbound.extend(frags);
        }
        Ok(())
    }

    pub fn udp_recv_from(&mut self, id: SockId, buf: &mut [u8]) -> Result<(usize, SocketAddr), NetError> {
        let Some(Sock::Udp { rx, rx_bytes, .. }) = self.socks.get_mut(&id) else { return Err(NetError::InvalidSocket) };
        let (from, data) = rx.pop_front().ok_or(NetError::WouldBlock)?;
        let cost = data.capacity();
        *rx_bytes -= cost;
        self.used -= cost;
        // Like a truncating recv: a datagram larger than `buf` loses its tail.
        let n = data.len().min(buf.len());
        buf[..n].copy_from_slice(&data[..n]);
        Ok((n, from))
    }

    pub fn readiness(&self, id: SockId) -> Readiness {
        match self.socks.get(&id) {
            Some(Sock::Tcp(h)) => {
                let s = self.sockets.get::<tcp::Socket>(*h);
                let closed = matches!(s.state(), tcp::State::Closed | tcp::State::TimeWait);
                Readiness {
                    readable: s.can_recv() || (!s.may_recv() && s.state() != tcp::State::SynSent),
                    writable: s.can_send(),
                    hup: closed || !s.may_recv() && s.state() != tcp::State::SynSent,
                }
            }
            Some(Sock::Listener { ready, .. }) => Readiness { readable: !ready.is_empty(), ..Default::default() },
            Some(Sock::Udp { rx, .. }) => Readiness { readable: !rx.is_empty(), writable: true, hup: false },
            None => Readiness { hup: true, ..Default::default() },
        }
    }

    pub fn local_addr(&self, id: SockId) -> Option<SocketAddr> {
        match self.socks.get(&id)? {
            Sock::Tcp(h) => self.sockets.get::<tcp::Socket>(*h).local_endpoint().map(socket_addr),
            Sock::Listener { port, .. } => Some(SocketAddr::new(*self.addrs.first()?, *port)),
            Sock::Udp { port, .. } => Some(SocketAddr::new(*self.addrs.first()?, *port)),
        }
    }

    pub fn peer_addr(&self, id: SockId) -> Option<SocketAddr> {
        match self.socks.get(&id)? {
            Sock::Tcp(h) => self.sockets.get::<tcp::Socket>(*h).remote_endpoint().map(socket_addr),
            _ => None,
        }
    }

    /// Closes a TCP connection with a reset, dropping unsent and unread
    /// data (other sockets: same as [`Self::close`]).
    pub fn abort(&mut self, id: SockId) {
        if let Some(Sock::Tcp(h)) = self.socks.get(&id) {
            self.sockets.get_mut::<tcp::Socket>(*h).abort();
        }
        self.close(id);
    }

    /// Closes a socket for good. A connection is closed gracefully (what
    /// the app sent is still delivered, then FIN) unless received data is
    /// left unread, now or later: then the peer is told with a reset that
    /// nobody is reading, as BSD sockets do. An app that only wants to stop
    /// sending keeps the socket and calls [`Self::shutdown_write`].
    pub fn close(&mut self, id: SockId) {
        let since = self.last_now;
        match self.socks.remove(&id) {
            Some(Sock::Tcp(h)) => {
                let sock = self.sockets.get_mut::<tcp::Socket>(h);
                if sock.recv_queue() > 0 {
                    sock.abort();
                } else {
                    sock.close();
                }
                self.meters.remove(&h);
                self.closing.push(Closing { handle: h, since, reset_at: None });
            }
            Some(Sock::Listener { listening, ready, .. }) => {
                if let Some(h) = listening {
                    self.remove_tcp(h);
                }
                for h in ready {
                    self.sockets.get_mut::<tcp::Socket>(h).abort();
                    self.meters.remove(&h);
                    self.closing.push(Closing { handle: h, since, reset_at: None });
                }
            }
            Some(Sock::Udp { rx_bytes, .. }) => {
                self.used -= rx_bytes;
            }
            None => {}
        }
    }

    // ---- internals -------------------------------------------------------

    fn insert(&mut self, s: Sock) -> SockId {
        let id = self.next_id;
        self.next_id = self.next_id.wrapping_add(1).max(1);
        self.socks.insert(id, s);
        id
    }

    fn tcp(&mut self, id: SockId) -> Result<&mut tcp::Socket<'static>, NetError> {
        match self.socks.get(&id) {
            Some(Sock::Tcp(h)) => Ok(self.sockets.get_mut::<tcp::Socket>(*h)),
            _ => Err(NetError::InvalidSocket),
        }
    }

    /// A TCP socket with its buffers, if the budget allows. Closed sockets
    /// still finishing their shutdown give way first (oldest first): apps
    /// like Moonlight open and close many connections in a burst, and a
    /// live connection matters more than a polite goodbye on a dead one.
    fn new_tcp(&mut self) -> Result<SocketHandle, NetError> {
        while self.used.saturating_add(2 * TCP_MIN) > self.budget && !self.closing.is_empty() {
            let h = self.closing.remove(0).handle;
            // Dropped without its RST; the peer gets one if it sends again.
            self.remove_tcp(h);
        }
        if self.used.saturating_add(2 * TCP_MIN) > self.budget {
            return Err(NetError::NoBuffers);
        }
        let free = self.budget - self.used;
        // The budget doesn't see fragmentation: on the Switch's fixed heap a
        // buffer can fail to fit with budget to spare. Take smaller ones
        // then (a smaller window, a slower connection), and refuse the socket
        // only below TCP_MIN, rather than abort.
        let (Some(rx), Some(tx)) = (zeroed_up_to(tcp_start_size(free, TCP_RX)), zeroed_up_to(tcp_start_size(free, TCP_TX))) else {
            return Err(NetError::NoBuffers);
        };
        self.used += rx.len() + tx.len();
        let mut sock = tcp::Socket::new(tcp::SocketBuffer::new(rx), tcp::SocketBuffer::new(tx));
        // The window scale is settled by the handshake: ask for the one the
        // largest receive buffer needs.
        sock.set_rx_capacity_max(TCP_RX_MAX);
        sock.set_nagle_enabled(false);
        sock.set_keep_alive(Some(smoltcp::time::Duration::from_secs(30)));
        let handle = self.sockets.add(sock);
        self.meters.insert(handle, Meter::default());
        Ok(handle)
    }

    fn remove_tcp(&mut self, h: SocketHandle) {
        self.used -= tcp_buffers(self.sockets.get::<tcp::Socket>(h));
        self.sockets.remove(h);
        self.meters.remove(&h);
    }

    /// Doubles the buffers that limit their connection: a receive buffer the
    /// app empties, or a send buffer the peer acknowledges, about once per
    /// round trip is what holds the transfer back (window / round trip),
    /// where a connection held back by the link, the peer or the app moves
    /// less than that.
    fn grow_buffers(&mut self, now: Instant) {
        let mut grow = Vec::new();
        for (&h, m) in self.meters.iter_mut() {
            let sock = self.sockets.get::<tcp::Socket>(h);
            // The shortest round trip smoltcp measured (a segment of ours
            // and its acknowledgement). Not the handshake's alone: the SYN
            // to an idle peer also waits for the tunnel to come up, a second
            // on the console.
            let rtt = match sock.rtt_min_ms() {
                Some(ms) => Duration::from_millis(u64::from(ms.clamp(1, 1000))),
                None if sock.may_recv() || sock.may_send() => GROW_RTT_UNKNOWN,
                None => continue,
            };
            let Some(since) = m.since else {
                (m.since, m.rx_bytes, m.tx_bytes, m.tx_queue) = (Some(now), 0, 0, sock.send_queue());
                continue;
            };
            let elapsed = now.saturating_duration_since(since);
            if elapsed < (rtt * GROW_AFTER).max(GROW_MIN_WINDOW) {
                continue;
            }
            // What moved, per round trip.
            let per_rtt = |bytes: usize| bytes as u64 * rtt.as_micros() as u64 / elapsed.as_micros().max(1) as u64;
            let used_up = |bytes: usize, capacity: usize| per_rtt(bytes) * GROW_USED_DEN >= capacity as u64 * GROW_USED_NUM;
            let queue = sock.send_queue();
            let acked = (m.tx_queue + m.tx_bytes).saturating_sub(queue);
            let (rx, tx) = (used_up(m.rx_bytes, sock.recv_capacity()), used_up(acked, sock.send_capacity()));
            (m.since, m.rx_bytes, m.tx_bytes, m.tx_queue) = (Some(now), 0, 0, queue);
            if m.retry_at.is_some_and(|at| now < at) {
                continue;
            }
            if rx {
                grow.push((h, true, rtt));
            }
            if tx {
                grow.push((h, false, rtt));
            }
        }
        for (h, rx, rtt) in grow {
            let sock = self.sockets.get_mut::<tcp::Socket>(h);
            // Without window scaling (the peer's choice) a receive buffer
            // past 65,535 bytes would be memory the window can't offer.
            let (cur, max) = if rx { (sock.recv_capacity(), TCP_RX_MAX.min(sock.rx_window_max())) } else { (sock.send_capacity(), TCP_TX_MAX) };
            let new = cur.saturating_mul(2).min(max);
            if new <= cur || self.used.saturating_add(new - cur).saturating_add(FULL_FREE) > self.budget {
                continue;
            }
            // Old and new exist together for a moment; on the Switch's
            // fixed heap that can fail with budget to spare.
            let mut storage = Vec::new();
            if storage.try_reserve_exact(new).is_err() {
                if let Some(m) = self.meters.get_mut(&h) {
                    m.retry_at = Some(now + GROW_RETRY);
                }
                log::info!("tcp: no room for a {} KB buffer", new >> 10);
                continue;
            }
            storage.resize(new, 0);
            let grown = if rx { sock.grow_rx_buffer(storage) } else { sock.grow_tx_buffer(storage) };
            if grown.is_ok() {
                self.used += new - cur;
                log::info!(
                    "tcp: {} buffer {} -> {} KB (round trip {} ms)",
                    if rx { "receive" } else { "send" },
                    cur >> 10,
                    new >> 10,
                    rtt.as_millis()
                );
            }
        }
    }

    fn new_listening(&mut self, port: u16) -> Result<SocketHandle, NetError> {
        let handle = self.new_tcp()?;
        if self.sockets.get_mut::<tcp::Socket>(handle).listen(port).is_err() {
            self.remove_tcp(handle);
            return Err(NetError::Invalid);
        }
        Ok(handle)
    }

    fn udp_port_in_use(&self, port: u16) -> bool {
        self.socks.values().any(|s| matches!(s, Sock::Udp { port: p, .. } if *p == port))
    }

    /// Queues a UDP datagram for a bound socket. Returns the packet if it is
    /// not one (smoltcp then handles or drops it).
    fn deliver_udp(&mut self, packet: Vec<u8>) -> Option<Vec<u8>> {
        let Some(d) = udp::parse(&packet) else { return Some(packet) };
        if !self.addrs.contains(&d.dst.ip()) {
            return Some(packet);
        }
        let port = d.dst.port();
        let Some(Sock::Udp { rx, rx_bytes, .. }) = self.socks.values_mut().find(|s| matches!(s, Sock::Udp { port: p, .. } if *p == port))
        else {
            return Some(packet);
        };
        let (src, range) = (d.src, d.payload);
        let mut data = packet;
        data.truncate(range.end);
        data.drain(..range.start);
        let cost = data.capacity();
        // Full: drop the oldest datagrams of this socket (a reader that falls
        // behind wants fresh data; a stalled one shouldn't pin stale bytes).
        while !rx.is_empty() && (*rx_bytes + cost > UDP_RX || self.used.saturating_add(cost) > self.budget) {
            let (_, old) = rx.pop_front().expect("non-empty");
            *rx_bytes -= old.capacity();
            self.used -= old.capacity();
        }
        if *rx_bytes + cost > UDP_RX || self.used.saturating_add(cost) > self.budget {
            return None;  // still no room (other sockets hold the budget): drop
        }
        *rx_bytes += cost;
        self.used += cost;
        rx.push_back((src, data));
        None
    }

    fn ephemeral_port(&mut self) -> u16 {
        let p = self.next_port;
        self.next_port = if p == *EPHEMERAL_PORTS.end() { *EPHEMERAL_PORTS.start() } else { p + 1 };
        p
    }

    /// The destination port of a TCP SYN (connection attempt) to one of our
    /// addresses, if `packet` is one.
    fn syn_port(&self, packet: &[u8]) -> Option<u16> {
        let (dst, tcp): (IpAddr, &[u8]) = match packet.first()? >> 4 {
            4 => {
                let ihl = usize::from(packet.first()? & 0x0f) * 4;
                if *packet.get(9)? != 6 || ihl < 20 {
                    return None;
                }
                let d: [u8; 4] = packet.get(16..20)?.try_into().ok()?;
                (IpAddr::from(d), packet.get(ihl..)?)
            }
            6 => {
                if *packet.get(6)? != 6 {
                    return None;
                }
                let d: [u8; 16] = packet.get(24..40)?.try_into().ok()?;
                (IpAddr::from(d), packet.get(40..)?)
            }
            _ => return None,
        };
        let flags = *tcp.get(13)?;
        let syn_only = flags & 0x02 != 0 && flags & 0x10 == 0;
        (syn_only && self.addrs.contains(&dst)).then(|| u16::from_be_bytes([tcp[2], tcp[3]]))
    }

    /// Funds a listening socket for `port` (a SYN is about to arrive), if a
    /// listener there has none, room in its backlog, and budget.
    fn arm_listener(&mut self, port: u16) {
        let Some(id) = self.socks.iter().find_map(|(&id, s)| match s {
            Sock::Listener { port: p, listening: None, ready, backlog } if *p == port && ready.len() < *backlog => Some(id),
            _ => None,
        }) else {
            return;
        };
        if let Ok(h) = self.new_listening(port) {
            if let Some(Sock::Listener { listening, .. }) = self.socks.get_mut(&id) {
                *listening = Some(h);
            }
        }
    }

    /// Moves connected listener sockets to the accept queue, and frees
    /// listening sockets no connection attempt is pending for.
    fn service_listeners(&mut self) {
        let mut dead = Vec::new();
        let idle_ok = self.dev.inbound.is_empty();
        for s in self.socks.values_mut() {
            if let Sock::Listener { listening, ready, backlog, .. } = s {
                // Connections reset before being accepted: readiness must
                // only report live ones.
                ready.retain(|&h| {
                    let alive = self.sockets.get::<tcp::Socket>(h).remote_endpoint().is_some();
                    if !alive {
                        dead.push(h);
                    }
                    alive
                });
                let Some(h) = *listening else { continue };
                match self.sockets.get::<tcp::Socket>(h).state() {
                    tcp::State::SynReceived => {}
                    // Nothing pending (or the attempt was reset).
                    tcp::State::Listen => {
                        if idle_ok {
                            dead.push(h);
                            *listening = None;
                        }
                    }
                    _ if ready.len() < *backlog => {
                        ready.push_back(h);
                        *listening = None;
                    }
                    _ => {}
                }
            }
        }
        for h in dead {
            self.remove_tcp(h);
        }
    }

    /// Frees closed sockets that are done, and resets those that won't be
    /// (see `ORPHAN_FIN_WAIT`). Runs after smoltcp's poll, so a reset made
    /// here is sent by the next one: the socket stays until then.
    fn reap_closing(&mut self) {
        let sockets = &mut self.sockets;
        let now = self.last_now;
        let mut freed = 0;
        self.closing.retain_mut(|c| {
            let sock = sockets.get_mut::<tcp::Socket>(c.handle);
            let done = match sock.state() {
                // TIME_WAIT only guards against stray old segments; not worth
                // holding a socket's buffers for.
                tcp::State::TimeWait => true,
                // Closed and its 4-tuple forgotten: closed by the handshake,
                // by the peer's reset, or by ours once it has been sent.
                tcp::State::Closed if sock.remote_endpoint().is_none() => true,
                tcp::State::Closed => now >= *c.reset_at.get_or_insert(now) + RESET_GRACE,
                state => {
                    // Data nobody will read (only what arrived in order
                    // counts here; the clock covers the rest).
                    if sock.recv_queue() > 0
                        || (state == tcp::State::FinWait2 && now >= c.since + ORPHAN_FIN_WAIT)
                        || now >= c.since + ORPHAN_MAX
                    {
                        sock.abort();
                        c.reset_at = Some(now);
                    }
                    false
                }
            };
            if done {
                freed += tcp_buffers(sock);
                sockets.remove(c.handle);
            }
            !done
        });
        self.used -= freed;
    }
}

/// Overlay budget bytes a TCP socket's buffers take.
fn tcp_buffers(sock: &tcp::Socket) -> usize {
    sock.recv_capacity() + sock.send_capacity()
}

/// IPv4/IPv6 + UDP framing for the overlay's own UDP sockets.
mod udp {
    use alloc::vec::Vec;
    use core::net::{IpAddr, SocketAddr};
    use core::ops::Range;

    const PROTO_UDP: u8 = 17;

    pub struct Datagram {
        pub src: SocketAddr,
        pub dst: SocketAddr,
        /// Payload bytes within the packet.
        pub payload: Range<usize>,
    }

    /// Parses an unfragmented UDP packet (no IPv6 extension headers).
    pub fn parse(p: &[u8]) -> Option<Datagram> {
        let (src, dst, off) = match p.first()? >> 4 {
            4 => {
                let ihl = usize::from(p[0] & 0x0f) * 4;
                let total = usize::from(u16::from_be_bytes([*p.get(2)?, *p.get(3)?]));
                let frag = u16::from_be_bytes([*p.get(6)?, *p.get(7)?]);
                // More-fragments set, or a non-zero offset: not ours to take.
                if ihl < 20 || total > p.len() || *p.get(9)? != PROTO_UDP || frag & 0x3fff != 0 {
                    return None;
                }
                let src: [u8; 4] = p[12..16].try_into().ok()?;
                let dst: [u8; 4] = p[16..20].try_into().ok()?;
                (IpAddr::from(src), IpAddr::from(dst), ihl)
            }
            6 => {
                if p.len() < 40 || p[6] != PROTO_UDP {
                    return None;
                }
                let src: [u8; 16] = p[8..24].try_into().ok()?;
                let dst: [u8; 16] = p[24..40].try_into().ok()?;
                (IpAddr::from(src), IpAddr::from(dst), 40)
            }
            _ => return None,
        };
        let h = p.get(off..off + 8)?;
        let len = usize::from(u16::from_be_bytes([h[4], h[5]]));
        if len < 8 || off + len > p.len() {
            return None;
        }
        Some(Datagram {
            src: SocketAddr::new(src, u16::from_be_bytes([h[0], h[1]])),
            dst: SocketAddr::new(dst, u16::from_be_bytes([h[2], h[3]])),
            payload: off + 8..off + len,
        })
    }

    /// Builds an IP packet carrying one datagram (None if it exceeds `mtu`).
    pub fn build(src: SocketAddr, dst: SocketAddr, data: &[u8], mtu: usize) -> Option<Vec<u8>> {
        let ip_len = if src.is_ipv4() { 20 } else { 40 };
        let udp_len = 8 + data.len();
        if ip_len + udp_len > mtu || src.is_ipv4() != dst.is_ipv4() {
            return None;
        }
        let mut p = Vec::with_capacity(ip_len + udp_len);
        match (src.ip(), dst.ip()) {
            (IpAddr::V4(s), IpAddr::V4(d)) => {
                let total = (ip_len + udp_len) as u16;
                p.extend_from_slice(&[0x45, 0, 0, 0, 0, 0, 0x40, 0, 64, PROTO_UDP, 0, 0]);
                p[2..4].copy_from_slice(&total.to_be_bytes());
                p.extend_from_slice(&s.octets());
                p.extend_from_slice(&d.octets());
                let sum = !fold(sum_bytes(0, &p[..20]));
                p[10..12].copy_from_slice(&sum.to_be_bytes());
            }
            (IpAddr::V6(s), IpAddr::V6(d)) => {
                p.extend_from_slice(&[0x60, 0, 0, 0]);
                p.extend_from_slice(&(udp_len as u16).to_be_bytes());
                p.extend_from_slice(&[PROTO_UDP, 64]);
                p.extend_from_slice(&s.octets());
                p.extend_from_slice(&d.octets());
            }
            _ => return None,
        }
        p.extend_from_slice(&src.port().to_be_bytes());
        p.extend_from_slice(&dst.port().to_be_bytes());
        p.extend_from_slice(&(udp_len as u16).to_be_bytes());
        p.extend_from_slice(&[0, 0]);
        p.extend_from_slice(data);
        // Checksum over the pseudo-header, header and payload.
        let mut acc = match (src.ip(), dst.ip()) {
            (IpAddr::V4(s), IpAddr::V4(d)) => sum_bytes(sum_bytes(0, &s.octets()), &d.octets()),
            (IpAddr::V6(s), IpAddr::V6(d)) => sum_bytes(sum_bytes(0, &s.octets()), &d.octets()),
            _ => return None,
        };
        acc += u32::from(PROTO_UDP) + udp_len as u32;
        acc = sum_bytes(acc, &p[ip_len..]);
        let sum = match !fold(acc) {
            0 => 0xffff,  // 0 means "no checksum" in UDP
            s => s,
        };
        p[ip_len + 6..ip_len + 8].copy_from_slice(&sum.to_be_bytes());
        Some(p)
    }

    /// One IPv4 datagram too big for `mtu`, as fragments (RFC 791) that all
    /// carry `id`. None for IPv6 (we add no fragment header) or past what
    /// IPv4 can carry.
    pub fn fragments_v4(src: SocketAddr, dst: SocketAddr, data: &[u8], mtu: usize, id: u16) -> Option<Vec<Vec<u8>>> {
        const IHL: usize = 20;
        if !src.is_ipv4() || IHL + 8 + data.len() > usize::from(u16::MAX) || mtu < IHL + 8 {
            return None;
        }
        let full = build(src, dst, data, usize::MAX)?;
        let body = &full[IHL..];
        let per = (mtu - IHL) / 8 * 8;  // every fragment but the last carries a multiple of 8
        let mut out = Vec::with_capacity(body.len().div_ceil(per));
        let mut off = 0;
        while off < body.len() {
            let len = per.min(body.len() - off);
            let more = off + len < body.len();
            let mut f = Vec::with_capacity(IHL + len);
            f.extend_from_slice(&full[..IHL]);
            f[2..4].copy_from_slice(&((IHL + len) as u16).to_be_bytes());
            f[4..6].copy_from_slice(&id.to_be_bytes());
            let frag = ((off / 8) as u16) | if more { 0x2000 } else { 0 };  // no DF
            f[6..8].copy_from_slice(&frag.to_be_bytes());
            f[10..12].copy_from_slice(&[0, 0]);
            let sum = !fold(sum_bytes(0, &f[..IHL]));
            f[10..12].copy_from_slice(&sum.to_be_bytes());
            f.extend_from_slice(&body[off..off + len]);
            out.push(f);
            off += len;
        }
        Some(out)
    }

    fn sum_bytes(mut acc: u32, b: &[u8]) -> u32 {
        let mut chunks = b.chunks_exact(2);
        for c in &mut chunks {
            acc += u32::from(u16::from_be_bytes([c[0], c[1]]));
        }
        if let [last] = chunks.remainder() {
            acc += u32::from(*last) << 8;
        }
        acc
    }

    fn fold(mut acc: u32) -> u16 {
        while acc > 0xffff {
            acc = (acc & 0xffff) + (acc >> 16);
        }
        acc as u16
    }
}

/// IPv4 fragment reassembly.
///
/// The UDP fast path ([`udp::parse`]) and smoltcp both need a whole datagram.
/// A packet bigger than the tunnel's MTU is fragmented on the sender's side
/// (Sunshine sends 1392-byte video packets when the Switch reaches it at a
/// private address, through a subnet route); without reassembly every
/// fragment is dropped and Moonlight never receives video. We rebuild the original packet here before
/// delivery. Bounded in entries, bytes and age so a lost tail or a flood can't
/// grow the fixed heap. IPv6 has no in-header fragmentation, so this is v4
/// only; the engine's underlay is v4 regardless.
mod reasm {
    use alloc::vec::Vec;
    use core::time::Duration;

    use crate::time::Instant;

    /// Datagrams reassembled at once; past this the oldest is evicted. Sized
    /// to absorb a sender's startup/keyframe burst, where many fragmented
    /// packets are in flight at once (a too-small table evicts them
    /// incomplete, and a stream's opening keyframe arrives broken).
    const MAX_ENTRIES: usize = 128;
    /// Payload bytes buffered across all entries before the oldest is dropped.
    const BUDGET: usize = 192 << 10;
    /// An incomplete datagram is discarded this long after its first fragment.
    const TIMEOUT: Duration = Duration::from_secs(5);
    /// An IPv4 packet (header + payload) can be no larger than this.
    const IP_MAX: usize = u16::MAX as usize;

    #[derive(PartialEq, Eq, Clone, Copy)]
    struct Key {
        src: [u8; 4],
        dst: [u8; 4],
        id: u16,
        proto: u8,
    }

    struct Entry {
        key: Key,
        /// IP header (IHL bytes) from the offset-0 fragment; empty until seen.
        header: Vec<u8>,
        /// Payload, each fragment written at its offset.
        data: Vec<u8>,
        /// Covered payload byte ranges, kept merged and sorted.
        have: Vec<(usize, usize)>,
        /// Payload length, known once the last fragment (MF=0) is in.
        total: Option<usize>,
        /// Monotonic time this datagram is abandoned at.
        deadline: Instant,
    }

    impl Entry {
        fn bytes(&self) -> usize {
            self.header.len() + self.data.len()
        }
        /// The payload length if every byte [0, total) has arrived with a
        /// header, else `None`.
        fn complete(&self) -> Option<usize> {
            let total = self.total?;
            (!self.header.is_empty() && self.have.as_slice() == [(0, total)]).then_some(total)
        }
    }

    pub struct Reassembler {
        entries: Vec<Entry>,
    }

    /// True if `p` is an IPv4 fragment (more-fragments set, or a non-zero
    /// offset): the only packets [`Reassembler::accept`] should be given.
    pub fn is_fragment(p: &[u8]) -> bool {
        p.len() >= 20 && p[0] >> 4 == 4 && u16::from_be_bytes([p[6], p[7]]) & 0x3fff != 0
    }

    impl Reassembler {
        pub fn new() -> Self {
            Self { entries: Vec::new() }
        }

        fn used(&self) -> usize {
            self.entries.iter().map(Entry::bytes).sum()
        }

        /// Drops datagrams whose deadline has passed.
        fn expire(&mut self, now: Instant) {
            self.entries.retain(|e| e.deadline.as_nanos() > now.as_nanos());
        }

        /// Takes one IPv4 fragment (as classified by [`is_fragment`]). Returns
        /// the rebuilt packet once the last hole is filled, else `None`.
        pub fn accept(&mut self, p: Vec<u8>, now: Instant) -> Option<Vec<u8>> {
            self.expire(now);

            let ihl = usize::from(p[0] & 0x0f) * 4;
            let total_len = usize::from(u16::from_be_bytes([p[2], p[3]]));
            let frag = u16::from_be_bytes([p[6], p[7]]);
            let more = frag & 0x2000 != 0;
            let offset = usize::from(frag & 0x1fff) * 8;
            // Trust the IP total-length field, but never read past the buffer.
            if ihl < 20 || total_len < ihl || total_len > p.len() {
                return None;
            }
            let payload_len = total_len - ihl;
            let end = offset + payload_len;
            // A non-final fragment with no payload, or one that would overflow
            // an IP packet, is bogus.
            if (more && payload_len == 0) || end + ihl > IP_MAX {
                return None;
            }
            let key = Key {
                src: p[12..16].try_into().unwrap(),
                dst: p[16..20].try_into().unwrap(),
                id: u16::from_be_bytes([p[4], p[5]]),
                proto: p[9],
            };

            let idx = match self.entries.iter().position(|e| e.key == key) {
                Some(i) => i,
                None => {
                    if self.entries.len() >= MAX_ENTRIES {
                        self.evict_oldest(key);
                    }
                    self.entries.push(Entry {
                        key,
                        header: Vec::new(),
                        data: Vec::new(),
                        have: Vec::new(),
                        total: None,
                        deadline: now + TIMEOUT,
                    });
                    self.entries.len() - 1
                }
            };

            {
                let e = &mut self.entries[idx];
                if offset == 0 && e.header.is_empty() {
                    e.header = p[..ihl].to_vec();
                }
                if !more {
                    e.total = Some(end);
                }
                let grow = end.saturating_sub(e.data.len());
                if grow > 0 && e.data.try_reserve(grow).is_err() {
                    // Out of memory: abandon this datagram, don't abort.
                    self.entries.swap_remove(idx);
                    return None;
                }
                if e.data.len() < end {
                    e.data.resize(end, 0);
                }
                e.data[offset..end].copy_from_slice(&p[ihl..total_len]);
                insert_range(&mut e.have, offset, end);
            }

            if let Some(total) = self.entries[idx].complete() {
                let e = &mut self.entries[idx];
                let mut out = core::mem::take(&mut e.header);
                out.extend_from_slice(&e.data[..total]);
                self.entries.swap_remove(idx);
                let pkt = rebuild(out, total);
                // A mis-reassembled datagram (fragments aliased under a burst)
                // would fail its UDP checksum; drop it rather than feed the app
                // garbage, leaving the sender's FEC/retransmit to recover it.
                if udp_cksum_bad(&pkt) {
                    return None;
                }
                return Some(pkt);
            }

            // Hold the byte budget by dropping the oldest *other* datagrams.
            while self.used() > BUDGET {
                if !self.evict_oldest(key) {
                    break;
                }
            }
            None
        }

        /// Removes the entry nearest its deadline whose key is not `keep`.
        /// Returns false if none qualifies.
        fn evict_oldest(&mut self, keep: Key) -> bool {
            let Some(victim) = self
                .entries
                .iter()
                .enumerate()
                .filter(|(_, e)| e.key != keep)
                .min_by_key(|(_, e)| e.deadline.as_nanos())
                .map(|(i, _)| i)
            else {
                return false;
            };
            self.entries.swap_remove(victim);
            true
        }
    }

    /// True if `pkt` is a UDP/IPv4 packet carrying a non-zero UDP checksum
    /// that fails to verify. A zero checksum (verification disabled by the
    /// sender) is accepted.
    fn udp_cksum_bad(pkt: &[u8]) -> bool {
        const PROTO_UDP: u8 = 17;
        if pkt.len() < 20 || pkt[0] >> 4 != 4 || pkt[9] != PROTO_UDP {
            return false;
        }
        let ihl = usize::from(pkt[0] & 0x0f) * 4;
        if pkt.len() < ihl + 8 {
            return false;
        }
        let udp = &pkt[ihl..];
        if u16::from_be_bytes([udp[6], udp[7]]) == 0 {
            return false; // checksum not in use
        }
        let mut acc = 0u32;
        for c in pkt[12..20].chunks(2) {
            acc += u32::from(u16::from_be_bytes([c[0], c[1]]));
        }
        acc += u32::from(PROTO_UDP) + udp.len() as u32; // pseudo-header
        let mut chunks = udp.chunks_exact(2);
        for c in &mut chunks {
            acc += u32::from(u16::from_be_bytes([c[0], c[1]]));
        }
        if let [last] = chunks.remainder() {
            acc += u32::from(*last) << 8;
        }
        while acc > 0xffff {
            acc = (acc & 0xffff) + (acc >> 16);
        }
        (acc as u16) != 0xffff
    }

    /// Rebuilds a whole IPv4 packet from its reassembled header+payload:
    /// `pkt` is the IHL-byte header followed by `payload_total` payload bytes.
    /// Fixes total length, clears the fragment fields and recomputes the
    /// header checksum.
    fn rebuild(mut pkt: Vec<u8>, payload_total: usize) -> Vec<u8> {
        let ihl = pkt.len() - payload_total;
        let total = pkt.len() as u16;
        pkt[2..4].copy_from_slice(&total.to_be_bytes());
        pkt[6] = 0;
        pkt[7] = 0;
        pkt[10] = 0;
        pkt[11] = 0;
        let sum = header_checksum(&pkt[..ihl]);
        pkt[10..12].copy_from_slice(&sum.to_be_bytes());
        pkt
    }

    fn header_checksum(h: &[u8]) -> u16 {
        let mut acc = 0u32;
        let mut chunks = h.chunks_exact(2);
        for c in &mut chunks {
            acc += u32::from(u16::from_be_bytes([c[0], c[1]]));
        }
        if let [last] = chunks.remainder() {
            acc += u32::from(*last) << 8;
        }
        while acc > 0xffff {
            acc = (acc & 0xffff) + (acc >> 16);
        }
        !(acc as u16)
    }

    /// Inserts `[start, end)` into a sorted, merged range set.
    fn insert_range(ranges: &mut Vec<(usize, usize)>, start: usize, end: usize) {
        if start >= end {
            return;
        }
        ranges.push((start, end));
        ranges.sort_unstable();
        let mut merged: Vec<(usize, usize)> = Vec::with_capacity(ranges.len());
        for &(s, e) in ranges.iter() {
            match merged.last_mut() {
                Some(last) if s <= last.1 => last.1 = last.1.max(e),
                _ => merged.push((s, e)),
            }
        }
        *ranges = merged;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::net::Ipv4Addr;

    /// A burst loss early in a bulk transfer (DERP drops when a client's send
    /// queue overflows) must be recovered by retransmission.
    #[test]
    fn tcp_recovers_from_burst_loss() {
        let a_ip = IpAddr::V4(Ipv4Addr::new(100, 64, 0, 1));
        let b_ip = IpAddr::V4(Ipv4Addr::new(100, 64, 0, 2));
        let mut now = Instant::from_millis(0);
        let mut a = Netstack::new(now);
        let mut b = Netstack::new(now);
        a.set_addresses(&[a_ip]);
        b.set_addresses(&[b_ip]);
        let listener = b.tcp_listen(5201, 4).unwrap();
        let client = a.tcp_connect(SocketAddr::new(b_ip, 5201)).unwrap();
        let total = 300_000usize;
        let (mut sent, mut got, mut server) = (0usize, 0usize, None);
        let mut a_to_b = 0usize;
        for _ in 0..20_000 {
            now = now + core::time::Duration::from_millis(1);
            if a.readiness(client).writable && sent < total {
                let chunk = alloc::vec![0x5au8; (total - sent).min(65536)];
                if let Ok(n) = a.send(client, &chunk) {
                    sent += n;
                }
            }
            a.poll(now);
            let out: Vec<_> = a.take_outbound().collect();
            for p in out {
                a_to_b += 1;
                // Drop data packets 4..=22 of the connection (a burst).
                if (4..=22).contains(&a_to_b) {
                    continue;
                }
                b.inject(p);
            }
            b.poll(now);
            if server.is_none() {
                server = b.tcp_accept(listener).ok().map(|(s, _)| s);
            }
            if let Some(s) = server {
                let mut buf = [0u8; 65536];
                while let Ok(n) = b.recv(s, &mut buf) {
                    if n == 0 {
                        break;
                    }
                    got += n;
                }
            }
            b.poll(now);
            let back: Vec<_> = b.take_outbound().collect();
            back.into_iter().for_each(|p| a.inject(p));
            if got == total {
                break;
            }
        }
        assert_eq!(got, total, "transfer stalled after burst loss (sent {sent})");
    }

    /// The stack answers pings to its own addresses (peers' `tailscale ping
    /// --icmp` and plain ping rely on it).
    #[test]
    fn answers_icmp_echo() {
        let mut net = Netstack::new(Instant::from_millis(0));
        net.set_addresses(&[IpAddr::V4(Ipv4Addr::new(100, 64, 0, 4))]);
        // 100.64.0.1 -> 100.64.0.4 ICMP echo request, id 1 seq 1, no payload.
        let mut pkt = alloc::vec![
            0x45, 0, 0, 28, 0, 0, 0, 0, 64, 1, 0, 0, 100, 64, 0, 1, 100, 64, 0, 4, //
            8, 0, 0, 0, 0, 1, 0, 1,
        ];
        let csum = |b: &[u8]| {
            let mut s: u32 = b.chunks(2).map(|c| u16::from_be_bytes([c[0], *c.get(1).unwrap_or(&0)]) as u32).sum();
            while s > 0xffff {
                s = (s & 0xffff) + (s >> 16);
            }
            !(s as u16)
        };
        let ip = csum(&pkt[..20]).to_be_bytes();
        pkt[10..12].copy_from_slice(&ip);
        let icmp = csum(&pkt[20..]).to_be_bytes();
        pkt[22..24].copy_from_slice(&icmp);
        net.inject(pkt);
        net.poll(Instant::from_millis(1));
        let out: Vec<_> = net.take_outbound().collect();
        assert_eq!(out.len(), 1, "expected an echo reply");
        assert_eq!(out[0][20], 0, "ICMP type 0 = echo reply");
        assert_eq!(&out[0][16..20], &[100, 64, 0, 1]);
    }

    /// While nothing drains the outbound queue (the engine is paused), an
    /// app's datagrams are dropped past OUT_PKTS instead of exhausting the
    /// heap, and TCP waits in its send buffer.
    #[test]
    fn outbound_queue_is_bounded() {
        let a_ip = IpAddr::V4(Ipv4Addr::new(100, 64, 0, 1));
        let b = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(100, 64, 0, 2)), 47998);
        let mut net = Netstack::new(Instant::from_millis(0));
        net.set_addresses(&[a_ip]);
        let udp = net.udp_bind(0).unwrap();
        for _ in 0..10 * OUT_PKTS {
            net.udp_send_to(udp, &[0u8; 1000], b).unwrap();
        }
        let tcp = net.tcp_connect(SocketAddr::new(b.ip(), 48010)).unwrap();
        net.poll(Instant::from_millis(1));
        assert_eq!(net.take_outbound().count(), OUT_PKTS);
        let _ = tcp;
        // Drained: the TCP SYN that waited goes out on the next poll.
        net.poll(Instant::from_millis(2));
        assert_eq!(net.take_outbound().count(), 1);
    }

    /// Two stacks wired back to back exchange a TCP stream and a datagram.
    #[test]
    fn tcp_and_udp_between_two_stacks() {
        let a_ip = IpAddr::V4(Ipv4Addr::new(100, 64, 0, 1));
        let b_ip = IpAddr::V4(Ipv4Addr::new(100, 64, 0, 2));
        let mut now = Instant::from_millis(0);
        let mut a = Netstack::new(now);
        let mut b = Netstack::new(now);
        a.set_addresses(&[a_ip]);
        b.set_addresses(&[b_ip]);

        let listener = b.tcp_listen(7, 4).unwrap();
        let client = a.tcp_connect(SocketAddr::new(b_ip, 7)).unwrap();
        let ua = a.udp_bind(5000).unwrap();
        let ub = b.udp_bind(6000).unwrap();
        a.udp_send_to(ua, b"datagram", SocketAddr::new(b_ip, 6000)).unwrap();

        let mut server = None;
        let mut sent = false;
        let mut got = Vec::new();
        let mut dgram = None;
        for _ in 0..200 {
            now = now + core::time::Duration::from_millis(10);
            a.poll(now);
            let to_b: Vec<_> = a.take_outbound().collect();
            to_b.into_iter().for_each(|p| b.inject(p));
            b.poll(now);
            let to_a: Vec<_> = b.take_outbound().collect();
            to_a.into_iter().for_each(|p| a.inject(p));
            a.poll(now);

            if server.is_none() {
                if let Ok((s, peer)) = b.tcp_accept(listener) {
                    assert_eq!(peer.ip(), a_ip);
                    server = Some(s);
                }
            }
            if !sent && a.readiness(client).writable {
                assert_eq!(a.send(client, b"hello over smoltcp").unwrap(), 18);
                sent = true;
            }
            if let Some(s) = server {
                let mut buf = [0u8; 64];
                if let Ok(n) = b.recv(s, &mut buf) {
                    got.extend_from_slice(&buf[..n]);
                }
            }
            let mut buf = [0u8; 64];
            if let Ok((n, from)) = b.udp_recv_from(ub, &mut buf) {
                dgram = Some((buf[..n].to_vec(), from));
            }
        }
        assert_eq!(got, b"hello over smoltcp");
        assert_eq!(dgram, Some((b"datagram".to_vec(), SocketAddr::new(a_ip, 5000))));
    }

    #[test]
    fn udp_checksums_are_valid() {
        use smoltcp::wire::{IpAddress, Ipv4Packet, Ipv6Packet, UdpPacket};
        let v4 = udp::build("100.64.0.1:5000".parse().unwrap(), "100.64.0.2:53".parse().unwrap(), b"hello", MTU).unwrap();
        let ip = Ipv4Packet::new_checked(&v4[..]).unwrap();
        assert!(ip.verify_checksum());
        let u = UdpPacket::new_checked(ip.payload()).unwrap();
        assert!(u.verify_checksum(&IpAddress::Ipv4(ip.src_addr()), &IpAddress::Ipv4(ip.dst_addr())));
        assert_eq!(u.payload(), b"hello");

        let v6 = udp::build("[fd7a:115c:a1e0::1]:5000".parse().unwrap(), "[fd7a:115c:a1e0::2]:7".parse().unwrap(), b"odd", MTU).unwrap();
        let ip = Ipv6Packet::new_checked(&v6[..]).unwrap();
        let u = UdpPacket::new_checked(ip.payload()).unwrap();
        assert!(u.verify_checksum(&IpAddress::Ipv6(ip.src_addr()), &IpAddress::Ipv6(ip.dst_addr())));

        let d = udp::parse(&v4).unwrap();
        assert_eq!(d.dst, "100.64.0.2:53".parse().unwrap());
        assert_eq!(&v4[d.payload], b"hello");
        assert!(udp::build("100.64.0.1:1".parse().unwrap(), "100.64.0.2:1".parse().unwrap(), &[0; MTU], MTU).is_none());
    }

    #[test]
    fn tcp_connects_from_the_bound_port() {
        let mut n = Netstack::new(Instant::from_nanos(0));
        n.set_addresses(&["100.64.0.1".parse().unwrap()]);
        let nfs: SocketAddr = "100.64.0.2:2049".parse().unwrap();
        let t = n.tcp_connect_from(1000, nfs).unwrap();
        assert_eq!(n.local_addr(t).unwrap().port(), 1000);
        // Not twice to the same place; anywhere else is fine.
        assert_eq!(n.tcp_connect_from(1000, nfs), Err(NetError::AddrInUse));
        assert!(n.tcp_connect_from(1000, "100.64.0.3:2049".parse().unwrap()).is_ok());
        assert!(n.tcp_connect_from(1001, nfs).is_ok());
        // Free again once closed.
        n.close(t);
        assert!(n.tcp_connect_from(1000, nfs).is_ok());
        let e = n.tcp_connect_from(0, nfs).unwrap();
        assert!(EPHEMERAL_PORTS.contains(&n.local_addr(e).unwrap().port()));
    }

    #[test]
    fn buffers_are_accounted_and_released() {
        let ip: IpAddr = "100.64.0.1".parse().unwrap();
        let mut n = Netstack::new(Instant::from_nanos(0));
        n.set_addresses(&[ip]);
        let t = n.tcp_connect("100.64.0.2:80".parse().unwrap()).unwrap();
        assert_eq!(n.buffer_usage(), TCP_RX + TCP_TX);
        let u = n.udp_bind(9).unwrap();
        let pkt = udp::build("100.64.0.2:1234".parse().unwrap(), SocketAddr::new(ip, 9), b"ping", MTU).unwrap();
        n.inject(pkt);
        assert!(n.readiness(u).readable);
        assert!(n.buffer_usage() > TCP_RX + TCP_TX);
        let mut buf = [0u8; 16];
        assert_eq!(n.udp_recv_from(u, &mut buf).unwrap(), (4, "100.64.0.2:1234".parse().unwrap()));
        assert_eq!(n.buffer_usage(), TCP_RX + TCP_TX);
        n.close(u);
        n.close(t);
        // An unanswered SYN: abort-close frees the buffers once reaped.
        for i in 0..200 {
            n.poll(Instant::from_nanos(i * 1_000_000_000));
        }
        let l = n.tcp_listen(80, 1).unwrap();
        n.close(l);
        assert_eq!(n.buffer_usage(), 0, "everything released");
    }

    /// Runs two stacks back to back for `ms` milliseconds.
    fn exchange(a: &mut Netstack, b: &mut Netstack, now: &mut Instant, ms: u64) {
        for _ in 0..ms / 10 {
            *now = *now + core::time::Duration::from_millis(10);
            a.poll(*now);
            let to_b: Vec<_> = a.take_outbound().collect();
            to_b.into_iter().for_each(|p| b.inject(p));
            b.poll(*now);
            let to_a: Vec<_> = b.take_outbound().collect();
            to_a.into_iter().for_each(|p| a.inject(p));
        }
    }

    /// A gracefully closed connection frees its buffers once the FIN
    /// exchange is done, without sitting out TIME_WAIT.
    #[test]
    fn closed_connection_frees_buffers_promptly() {
        let (a_ip, b_ip) = (IpAddr::V4(Ipv4Addr::new(100, 64, 0, 1)), IpAddr::V4(Ipv4Addr::new(100, 64, 0, 2)));
        let mut now = Instant::from_millis(0);
        let (mut a, mut b) = (Netstack::new(now), Netstack::new(now));
        a.set_addresses(&[a_ip]);
        b.set_addresses(&[b_ip]);
        let listener = b.tcp_listen(7, 4).unwrap();
        let client = a.tcp_connect(SocketAddr::new(b_ip, 7)).unwrap();
        exchange(&mut a, &mut b, &mut now, 200);
        let (server, _) = b.tcp_accept(listener).unwrap();
        a.close(client);
        exchange(&mut a, &mut b, &mut now, 200);
        b.close(server);
        exchange(&mut a, &mut b, &mut now, 500);
        assert_eq!(a.buffer_usage(), 0, "client side released before TIME_WAIT ends");
    }

    fn pair() -> (Netstack, Netstack, IpAddr, Instant) {
        let (a_ip, b_ip) = (IpAddr::V4(Ipv4Addr::new(100, 64, 0, 1)), IpAddr::V4(Ipv4Addr::new(100, 64, 0, 2)));
        let now = Instant::from_millis(0);
        let (mut a, mut b) = (Netstack::new(now), Netstack::new(now));
        a.set_addresses(&[a_ip]);
        b.set_addresses(&[b_ip]);
        (a, b, b_ip, now)
    }

    /// A client of `b`'s port 443 and the server's end of the connection.
    fn connected(a: &mut Netstack, b: &mut Netstack, b_ip: IpAddr, now: &mut Instant) -> (SockId, SockId) {
        let listener = b.tcp_listen(443, 4).unwrap();
        let client = a.tcp_connect(SocketAddr::new(b_ip, 443)).unwrap();
        exchange(a, b, now, 200);
        let (server, _) = b.tcp_accept(listener).unwrap();
        (client, server)
    }

    /// A download closed halfway (a player stopping, or seeking: the server
    /// is still sending) frees its buffers at once and tells the server.
    /// The closed socket used to fill up and answer window probes for ever.
    #[test]
    fn download_closed_midway_is_reset_and_freed() {
        let (mut a, mut b, b_ip, mut now) = pair();
        let (client, server) = connected(&mut a, &mut b, b_ip, &mut now);
        let chunk = vec![7u8; 65536];
        let mut buf = vec![0u8; 65536];
        for _ in 0..100 {
            let _ = b.send(server, &chunk);
            exchange(&mut a, &mut b, &mut now, 10);
            while a.recv(client, &mut buf).is_ok_and(|n| n > 0) {}
        }
        // Closed with nothing unread; the next segments arrive afterwards.
        a.close(client);
        for _ in 0..20 {
            let _ = b.send(server, &chunk);
            exchange(&mut a, &mut b, &mut now, 10);
        }
        assert_eq!(a.buffer_usage(), 0, "freed within 200 ms");
        assert_eq!(a.tcp_stats(), TcpStats::default());
        assert!(b.readiness(server).hup, "the server was reset");
        assert!(b.send(server, &chunk).is_err());
        // The same with data unread at the time of the close.
        let (client, server) = {
            let listener = b.tcp_listen(444, 4).unwrap();
            let client = a.tcp_connect(SocketAddr::new(b_ip, 444)).unwrap();
            exchange(&mut a, &mut b, &mut now, 200);
            (client, b.tcp_accept(listener).unwrap().0)
        };
        let _ = b.send(server, &chunk);
        exchange(&mut a, &mut b, &mut now, 100);
        assert!(a.readiness(client).readable);
        a.close(client);
        exchange(&mut a, &mut b, &mut now, 50);
        assert_eq!(a.buffer_usage(), 0);
        assert!(b.readiness(server).hup, "the server was reset");
    }

    /// Closing right after sending still delivers everything, then EOF.
    #[test]
    fn close_delivers_what_was_sent() {
        let (mut a, mut b, b_ip, mut now) = pair();
        let (client, server) = connected(&mut a, &mut b, b_ip, &mut now);
        let data = vec![3u8; 20_000];
        assert_eq!(a.send(client, &data).unwrap(), data.len());
        a.close(client);
        let (mut got, mut eof) = (0, false);
        let mut buf = vec![0u8; 65536];
        for _ in 0..100 {
            exchange(&mut a, &mut b, &mut now, 10);
            loop {
                match b.recv(server, &mut buf) {
                    Ok(0) => eof = true,
                    Ok(n) => {
                        got += n;
                        continue;
                    }
                    Err(_) => {}
                }
                break;
            }
        }
        assert_eq!((got, eof), (data.len(), true), "all of it, then a clean end");
        b.close(server);
        exchange(&mut a, &mut b, &mut now, 200);
        assert_eq!((a.buffer_usage(), b.buffer_usage()), (0, 0));
    }

    /// An app that only stops sending keeps its socket: the answer may come
    /// much later than a closed socket would be given.
    #[test]
    fn half_closed_socket_waits_for_the_answer() {
        let (mut a, mut b, b_ip, mut now) = pair();
        let (client, server) = connected(&mut a, &mut b, b_ip, &mut now);
        a.send(client, b"request").unwrap();
        a.shutdown_write(client).unwrap();
        exchange(&mut a, &mut b, &mut now, 3 * 60_000);
        assert!(a.buffer_usage() > 0);
        b.send(server, b"answer").unwrap();
        exchange(&mut a, &mut b, &mut now, 200);
        let mut buf = [0u8; 16];
        assert_eq!(a.recv(client, &mut buf).unwrap(), 6);
    }

    /// A closed socket whose peer never finishes the goodbye is given up on
    /// by the clock, and the stack asks to be run for it.
    #[test]
    fn closed_sockets_are_given_up_on() {
        // The peer acknowledges our FIN and then says nothing more.
        let (mut a, mut b, b_ip, mut now) = pair();
        let (client, server) = connected(&mut a, &mut b, b_ip, &mut now);
        a.close(client);
        exchange(&mut a, &mut b, &mut now, 200);
        assert!(a.buffer_usage() > 0, "waiting for the peer's FIN");
        let at = a.poll_at(now).expect("a time to look again");
        assert!(at <= Instant::from_millis(0) + ORPHAN_FIN_WAIT + Duration::from_millis(500));
        exchange(&mut a, &mut b, &mut now, 11_000);
        assert_eq!(a.buffer_usage(), 0, "given up after ORPHAN_FIN_WAIT");
        assert!(b.readiness(server).hup, "and the peer was told");

        // The peer is gone: not even our FIN is acknowledged.
        let (mut a, mut b, b_ip, mut now) = pair();
        let (client, _server) = connected(&mut a, &mut b, b_ip, &mut now);
        a.send(client, b"last words").unwrap();
        a.close(client);
        for _ in 0..58 {
            now = now + Duration::from_secs(1);
            a.poll(now);
            a.take_outbound().for_each(drop);
        }
        assert!(a.buffer_usage() > 0, "still trying to deliver");
        for _ in 0..6 {
            now = now + Duration::from_secs(1);
            a.poll(now);
            a.take_outbound().for_each(drop);
        }
        assert_eq!(a.buffer_usage(), 0, "given up after ORPHAN_MAX");
        assert_eq!(a.poll_at(now), None, "nothing left to wait for");
    }

    /// A reset isn't lost when the tunnel's queue is full: the socket stays
    /// until it's sent, or RESET_GRACE has passed.
    #[test]
    fn reset_waits_for_room_in_the_queue() {
        let (mut a, mut b, b_ip, mut now) = pair();
        let (client, server) = connected(&mut a, &mut b, b_ip, &mut now);
        b.send(server, b"unread").unwrap();
        exchange(&mut a, &mut b, &mut now, 100);
        // The tunnel isn't being drained (the engine is busy, or paused).
        let filler = (a.dev.outbound.len()..OUT_PKTS).map(|_| Vec::new()).collect::<Vec<_>>();
        a.dev.outbound.extend(filler);
        a.close(client);
        for _ in 0..100 {
            now = now + Duration::from_millis(10);
            a.poll(now);
        }
        assert_eq!(a.tcp_stats().closing, 1, "kept while its reset can't be sent");
        a.dev.outbound.clear();
        now = now + Duration::from_millis(10);
        a.poll(now);
        let out: Vec<_> = a.take_outbound().collect();
        assert_eq!(out.len(), 1, "the reset");
        out.into_iter().for_each(|p| b.inject(p));
        b.poll(now);
        assert!(b.readiness(server).hup);
        a.poll(now);
        assert_eq!(a.buffer_usage(), 0);

        // Never drained: freed all the same.
        let (mut a, mut b, b_ip, mut now) = pair();
        let (client, server) = connected(&mut a, &mut b, b_ip, &mut now);
        b.send(server, b"unread").unwrap();
        exchange(&mut a, &mut b, &mut now, 100);
        let filler = (a.dev.outbound.len()..OUT_PKTS).map(|_| Vec::new()).collect::<Vec<_>>();
        a.dev.outbound.extend(filler);
        a.close(client);
        for _ in 0..250 {
            now = now + Duration::from_millis(10);
            a.poll(now);
        }
        assert_eq!(a.buffer_usage(), 0, "after RESET_GRACE");
    }

    /// What a download of `a` from `b` came to (see `download`).
    struct Download {
        mbit: f64,
        /// The client's receive buffer and the server's send buffer, at the end.
        rx: usize,
        tx: usize,
        /// Budget bytes the client's stack holds at the end.
        #[cfg_attr(not(any(target_os = "horizon", feature = "switch-limits")), allow(dead_code))]
        held: usize,
    }

    /// The byte at `pos` of the stream the server sends.
    fn stream_byte(pos: usize) -> u8 {
        (pos.wrapping_mul(2654435761) >> 13) as u8
    }

    /// `a` downloads from `b` for 13 s (the first 3 not measured) over a link
    /// with `rtt_ms` of round trip, on a connection opened while `others`
    /// more are open. The server sends at most `pace` bytes per millisecond,
    /// and every `lose`th data packet to the client is lost. Panics if the
    /// client reads anything but the stream the server sent.
    fn download(rtt_ms: u64, others: usize, pace: Option<usize>, lose: Option<u32>) -> Download {
        let (mut a, mut b, b_ip, mut now) = pair();
        for i in 0..others {
            a.tcp_connect(SocketAddr::new(b_ip, 9000 + i as u16)).unwrap();
        }
        a.poll(now);
        a.take_outbound().for_each(drop);
        let listener = b.tcp_listen(443, 4).unwrap();
        let client = a.tcp_connect(SocketAddr::new(b_ip, 443)).unwrap();
        let (mut to_a, mut to_b) = (VecDeque::new(), VecDeque::new());
        let (mut server, mut got, mut sent, mut read, mut data_pkts) = (None, 0usize, 0usize, 0usize, 0u32);
        let mut chunk = vec![0u8; 65536];
        let mut buf = vec![0u8; 65536];
        let (warm_up_ms, measured_ms) = (3_000u64, 10_000u64);
        for ms in 0..warm_up_ms + measured_ms {
            now = now + Duration::from_millis(1);
            let due = |q: &mut VecDeque<(u64, Vec<u8>)>| {
                let mut out = Vec::new();
                while q.front().is_some_and(|(at, _)| *at <= ms) {
                    out.push(q.pop_front().unwrap().1);
                }
                out
            };
            due(&mut to_a).into_iter().for_each(|p| a.inject(p));
            due(&mut to_b).into_iter().for_each(|p| b.inject(p));
            if server.is_none() {
                server = b.tcp_accept(listener).ok().map(|(s, _)| s);
            }
            if let Some(s) = server {
                let len = pace.unwrap_or(chunk.len()).min(chunk.len());
                for (i, byte) in chunk[..len].iter_mut().enumerate() {
                    *byte = stream_byte(sent + i);
                }
                sent += b.send(s, &chunk[..len]).unwrap_or(0);
            }
            b.poll(now);
            for p in b.take_outbound() {
                if p.len() > 100 {
                    data_pkts += 1;
                    if lose.is_some_and(|n| data_pkts % n == 0) {
                        continue;
                    }
                }
                to_a.push_back((ms + rtt_ms / 2, p));
            }
            a.poll(now);
            while let Ok(n) = a.recv(client, &mut buf) {
                if n == 0 {
                    break;
                }
                for (i, &byte) in buf[..n].iter().enumerate() {
                    assert_eq!(byte, stream_byte(read + i), "byte {} of the stream", read + i);
                }
                read += n;
                if ms >= warm_up_ms {
                    got += n;
                }
            }
            a.poll(now);
            to_b.extend(a.take_outbound().map(|p| (ms + rtt_ms / 2, p)));
        }
        Download {
            mbit: got as f64 * 8.0 / 1e6 / (measured_ms as f64 / 1e3),
            rx: a.tcp(client).unwrap().recv_capacity(),
            tx: b.tcp(server.unwrap()).unwrap().send_capacity(),
            held: a.buffer_usage(),
        }
    }

    /// A stream from a distant peer gets a window for its bitrate, also as
    /// the third connection open (a 2.3 Mbit/s film 62 ms away stuttered on
    /// 16 KB, which the second connection used to get).
    #[test]
    fn distant_download_is_fast_enough_in_any_order() {
        for others in 0..3 {
            let d = download(62, others, None, None);
            assert!(d.mbit > 3.0, "{:.1} Mbit/s with {others} other connections open", d.mbit);
        }
    }

    /// A transfer held back by its buffers gets larger ones, on both ends:
    /// the receiver's window and what the sender may have in flight.
    #[test]
    fn buffers_grow_for_a_transfer_they_limit() {
        let d = download(62, 0, None, None);
        assert_eq!((d.rx, d.tx), (TCP_RX_MAX, TCP_TX_MAX));
        // Grown within the 3 s that aren't measured: the rest ran at the
        // full size's window / round trip (the Switch's sizes; with the
        // host's 256 KB the simulation reaches three quarters of that).
        #[cfg(any(target_os = "horizon", feature = "switch-limits"))]
        {
            let full = TCP_RX_MAX.min(TCP_TX_MAX) as f64 * 8.0 / 1e6 / 0.062;
            assert!(d.mbit > 0.9 * full, "{:.1} of {full:.1} Mbit/s", d.mbit);
        }
        // Window / round trip with the starting buffers.
        let before = TCP_RX.min(TCP_TX) as f64 * 8.0 / 1e6 / 0.062;
        assert!(d.mbit > 1.8 * before, "{:.1} Mbit/s, {before:.1} without growing", d.mbit);
    }

    /// Buffers that don't limit their connection stay as they are: an idle
    /// one, a stream slower than its window allows, and a peer so near that
    /// the window is never used up in a round trip.
    #[test]
    fn buffers_stay_small_when_they_are_not_the_limit() {
        // 2.3 Mbit/s, the film: 288 bytes per millisecond.
        for (what, rtt_ms, pace) in [("idle", 62, 0), ("film", 62, 288), ("near", 4, 2500)] {
            let d = download(rtt_ms, 0, Some(pace), None);
            assert_eq!((d.rx, d.tx), (TCP_RX, TCP_TX), "{what}");
            if pace > 0 {
                let asked = pace as f64 * 8.0 / 1e3;
                assert!(d.mbit > 0.95 * asked, "{what}: {:.2} of {asked:.2} Mbit/s", d.mbit);
            }
        }
    }

    /// Growing leaves room for the next connection's buffers, and a buffer
    /// swapped mid-transfer loses nothing, with packets lost on the way too.
    #[test]
    fn grown_buffers_keep_the_data_and_the_budget() {
        for lose in [None, Some(97)] {
            let d = download(62, 0, None, lose);
            assert!(d.rx > TCP_RX, "grew with loss {lose:?}");
        }
        #[cfg(any(target_os = "horizon", feature = "switch-limits"))]
        for (others, rx) in [
            // A player's stream next to its probe connection.
            (1, TCP_RX_MAX),
            // Room for one doubling, then none, then a crowded start.
            (2, 2 * TCP_RX),
            (3, TCP_RX),
            (4, TCP_MIN),
        ] {
            let d = download(62, others, None, None);
            assert_eq!(d.rx, rx, "{others} other connections open, {} KB held", d.held >> 10);
            assert!(d.held <= BUDGET);
        }
    }

    /// A budget smaller than a full pair of buffers isn't overdrawn (on the
    /// host, where nothing is kept free for other connections, too).
    #[test]
    fn start_buffers_fit_a_small_budget() {
        for budget in [16usize << 10, 32 << 10, 100 << 10] {
            let (mut a, _b, b_ip, _now) = pair();
            a.set_budget(budget);
            a.tcp_connect(SocketAddr::new(b_ip, 443)).unwrap();
            assert!(a.used <= budget, "{} of {budget}", a.used);
        }
    }

    /// A connection whose SYN had to be sent twice has no round trip time
    /// measured (and measures none while it only receives): its receive
    /// buffer grows all the same.
    #[test]
    fn buffer_grows_after_a_lost_handshake_packet() {
        let (mut a, mut b, b_ip, mut now) = pair();
        let listener = b.tcp_listen(443, 4).unwrap();
        let client = a.tcp_connect(SocketAddr::new(b_ip, 443)).unwrap();
        a.poll(now);
        assert!(a.take_outbound().count() > 0, "the first SYN, lost");
        exchange(&mut a, &mut b, &mut now, 5000);
        let (server, _) = b.tcp_accept(listener).unwrap();
        let start = a.tcp(client).unwrap().recv_capacity();
        let (chunk, mut buf) = (vec![7u8; 16 << 10], vec![0u8; 64 << 10]);
        for _ in 0..400 {
            let _ = b.send(server, &chunk);
            exchange(&mut a, &mut b, &mut now, 10);
            while matches!(a.recv(client, &mut buf), Ok(n) if n > 0) {}
        }
        assert!(a.tcp(client).unwrap().recv_capacity() > start);
    }

    /// A buffer swapped for a larger one keeps what it held where that wraps
    /// around the end of the old one: unread data in a receive buffer,
    /// unsent data in a send buffer.
    #[test]
    fn swapped_buffers_keep_wrapped_data() {
        let (mut a, mut b, b_ip, mut now) = pair();
        let (client, server) = connected(&mut a, &mut b, b_ip, &mut now);
        let stream = |from: usize, len: usize| (from..from + len).map(stream_byte).collect::<Vec<u8>>();
        let handle = |n: &Netstack, id: SockId| match n.socks.get(&id) {
            Some(Sock::Tcp(h)) => *h,
            _ => unreachable!(),
        };
        let read = |n: &mut Netstack, id: SockId, len: usize| {
            let mut buf = vec![0u8; len];
            let mut got = 0;
            while got < len {
                got += n.recv(id, &mut buf[got..]).unwrap();
            }
            buf
        };
        let cap = a.tcp(client).unwrap().recv_capacity();
        assert_eq!(cap, b.tcp(server).unwrap().send_capacity());
        // Fill the client's receive buffer, then queue 5/8 more: it stays
        // in the server's send buffer, from the start of the ring.
        assert_eq!(b.send(server, &stream(0, cap)).unwrap(), cap);
        exchange(&mut a, &mut b, &mut now, 300);
        assert_eq!(b.send(server, &stream(cap, cap * 5 / 8)).unwrap(), cap * 5 / 8);
        exchange(&mut a, &mut b, &mut now, 300);
        // The app reads half: both rings now start in the middle. The half
        // that arrives wraps the receive buffer, the 5/8 queued next wraps
        // the send buffer (1/8 left over + 5/8 from the middle on).
        assert_eq!(read(&mut a, client, cap / 2), stream(0, cap / 2));
        exchange(&mut a, &mut b, &mut now, 300);
        assert_eq!(a.tcp(client).unwrap().recv_queue(), cap);
        assert_eq!(b.tcp(server).unwrap().send_queue(), cap / 8);
        assert_eq!(b.send(server, &stream(cap * 13 / 8, cap * 5 / 8)).unwrap(), cap * 5 / 8);

        let h = handle(&a, client);
        assert!(a.sockets.get_mut::<tcp::Socket>(h).grow_rx_buffer(vec![0u8; 2 * cap]).is_ok());
        a.used += cap;
        let h = handle(&b, server);
        assert!(b.sockets.get_mut::<tcp::Socket>(h).grow_tx_buffer(vec![0u8; 2 * cap]).is_ok());
        b.used += cap;
        let (mut got, total) = (stream(0, cap / 2), cap * 18 / 8);
        for _ in 0..200 {
            let mut buf = vec![0u8; total];
            if let Ok(n) = a.recv(client, &mut buf) {
                got.extend_from_slice(&buf[..n]);
            }
            exchange(&mut a, &mut b, &mut now, 20);
            if got.len() == total {
                break;
            }
        }
        assert!(got == stream(0, total), "{} of {total} bytes, or not the ones sent", got.len());
        assert_eq!((a.tcp(client).unwrap().recv_capacity(), b.tcp(server).unwrap().send_capacity()), (2 * cap, 2 * cap));
    }

    /// With the budget used up by closing sockets, a new connection still
    /// gets buffers (the Switch's limits; `--features switch-limits`).
    #[cfg(any(target_os = "horizon", feature = "switch-limits"))]
    #[test]
    fn closing_sockets_give_way_to_new_ones() {
        let ip: IpAddr = "100.64.0.1".parse().unwrap();
        let mut n = Netstack::new(Instant::from_nanos(0));
        n.set_addresses(&[ip]);
        let peer = |port| SocketAddr::new("100.64.0.2".parse().unwrap(), port);
        // Unanswered connects hold their buffers until the budget runs out.
        let mut open = Vec::new();
        while let Ok(s) = n.tcp_connect(peer(80 + open.len() as u16)) {
            open.push(s);
        }
        assert_eq!(open.len(), 12, "connections that fit in the Switch's budget");
        for &s in &open[..2] {
            n.close(s);
        }
        n.tcp_connect(peer(2)).expect("a closing socket gave way");
        while n.tcp_connect(peer(3)).is_ok() {}
        for &s in &open[2..] {
            assert!(n.peer_addr(s).is_some(), "open ones are never evicted");
        }
        assert!(n.buffer_usage() <= BUDGET);
    }

    #[test]
    fn idle_listeners_hold_no_buffers() {
        let (a_ip, b_ip): (IpAddr, IpAddr) = ("100.64.0.1".parse().unwrap(), "100.64.0.2".parse().unwrap());
        let mut now = Instant::from_millis(0);
        let (mut a, mut b) = (Netstack::new(now), Netstack::new(now));
        a.set_addresses(&[a_ip]);
        b.set_addresses(&[b_ip]);
        let listener = b.tcp_listen(80, 4).unwrap();
        b.poll(now);
        assert_eq!(b.buffer_usage(), 0, "listening alone costs nothing");
        for round in 0..3 {
            let client = a.tcp_connect(SocketAddr::new(b_ip, 80)).unwrap();
            exchange(&mut a, &mut b, &mut now, 200);
            let (server, _) = b.tcp_accept(listener).unwrap_or_else(|_| panic!("round {round}: accepted"));
            assert_eq!(a.send(client, b"hi").unwrap(), 2);
            exchange(&mut a, &mut b, &mut now, 200);
            let mut buf = [0u8; 8];
            assert_eq!(b.recv(server, &mut buf).unwrap(), 2);
            b.close(server);
            a.close(client);
            exchange(&mut a, &mut b, &mut now, 200);
            assert_eq!(b.buffer_usage(), 0, "round {round}: back to nothing once closed");
        }
        // No listener on the port: refused, nothing allocated.
        let refused = a.tcp_connect(SocketAddr::new(b_ip, 81)).unwrap();
        exchange(&mut a, &mut b, &mut now, 200);
        assert!(a.readiness(refused).hup);
        assert_eq!(b.buffer_usage(), 0);
    }

    /// New connections get the starting buffers while FULL_FREE is free, in
    /// any order: a player's next stream is opened while the last one is
    /// still open (the Switch's limits; `--features switch-limits`).
    #[cfg(any(target_os = "horizon", feature = "switch-limits"))]
    #[test]
    fn start_buffers_at_each_budget() {
        // (budget KB, receive buffers of the first connections, how many fit)
        for (budget, first, fit) in [
            (128, &[32768, 4096, 4096][..], 9),
            (320, &[32768, 32768, 32768, 32768, 4096][..], 12),
            (384, &[32768, 32768, 32768, 32768, 32768, 4096][..], 13),
        ] {
            let mut n = Netstack::new(Instant::from_nanos(0));
            n.set_addresses(&["100.64.0.1".parse().unwrap()]);
            n.set_budget(budget << 10);
            let mut rx = Vec::new();
            while let Ok(id) = n.tcp_connect(SocketAddr::new("100.64.0.2".parse().unwrap(), 80 + rx.len() as u16)) {
                let sock = n.tcp(id).unwrap();
                assert_eq!(sock.recv_capacity(), sock.send_capacity());
                rx.push(sock.recv_capacity());
            }
            assert_eq!(&rx[..first.len()], first, "budget {budget} KB");
            assert_eq!(rx.len(), fit, "budget {budget} KB");
            assert!(n.buffer_usage() <= budget << 10);
        }
    }

    #[test]
    fn tcp_buffers_shrink_as_the_budget_fills() {
        let k = 1024;
        assert_eq!(tcp_buffer_size(320 * k, 32 * k), 32 * k);
        assert_eq!(tcp_buffer_size(256 * k, 32 * k), 16 * k);
        assert_eq!(tcp_buffer_size(100 * k, 32 * k), 8 * k);
        assert_eq!(tcp_buffer_size(50 * k, 32 * k), 4 * k);
        assert_eq!(tcp_buffer_size(9 * k, 32 * k), 4 * k);
        assert_eq!(tcp_buffer_size(usize::MAX, 64 * k), 64 * k);
    }

    #[test]
    fn full_udp_queue_keeps_the_newest() {
        let ip: IpAddr = "100.64.0.1".parse().unwrap();
        let mut n = Netstack::new(Instant::from_nanos(0));
        n.set_addresses(&[ip]);
        let u = n.udp_bind(9).unwrap();
        let mut sent = 0u32;
        // Far more than fits: the queue holds only the most recent ones.
        while sent < 2000 {
            let payload = sent.to_be_bytes();
            n.inject(udp::build("100.64.0.2:1".parse().unwrap(), SocketAddr::new(ip, 9), &payload, MTU).unwrap());
            sent += 1;
        }
        assert!(n.buffer_usage() <= UDP_RX);
        let mut buf = [0u8; 4];
        let mut last = None;
        while let Ok((4, _)) = n.udp_recv_from(u, &mut buf) {
            last = Some(u32::from_be_bytes(buf));
        }
        assert_eq!(last, Some(1999), "the newest datagram survives");
        assert_eq!(n.buffer_usage(), 0);
    }

    /// Splits a complete IPv4/UDP packet into `chunk`-sized IP fragments
    /// (each but the last a multiple of 8 payload bytes).
    fn fragment(full: &[u8], chunk: usize) -> Vec<Vec<u8>> {
        let ihl = 20usize;
        let body = &full[ihl..];
        let mut out = Vec::new();
        let mut off = 0;
        while off < body.len() {
            let len = chunk.min(body.len() - off);
            let more = off + len < body.len();
            let mut f = full[..ihl].to_vec();
            f[2..4].copy_from_slice(&((ihl + len) as u16).to_be_bytes());
            let frag = ((off / 8) as u16) | if more { 0x2000 } else { 0 };
            f[6..8].copy_from_slice(&frag.to_be_bytes());
            f.extend_from_slice(&body[off..off + len]);
            out.push(f);
            off += len;
        }
        out
    }

    fn recv_one(net: &mut Netstack, sock: SockId) -> Option<(Vec<u8>, SocketAddr)> {
        let mut buf = [0u8; 8192];
        net.udp_recv_from(sock, &mut buf).ok().map(|(n, from)| (buf[..n].to_vec(), from))
    }

    /// A datagram larger than the tunnel MTU arrives in fragments and is
    /// reassembled and delivered whole (the Moonlight video case).
    #[test]
    fn reassembles_fragmented_udp() {
        let src = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(100, 64, 0, 1)), 48000);
        let dst_ip = IpAddr::V4(Ipv4Addr::new(100, 64, 0, 2));
        let mut net = Netstack::new(Instant::from_millis(0));
        net.set_addresses(&[dst_ip]);
        let sock = net.udp_bind(47998).unwrap();
        let payload: Vec<u8> = (0..3000u32).map(|i| i as u8).collect();
        // Build past the MTU cap (usize::MAX): a real sender just fragments it.
        let full = udp::build(src, SocketAddr::new(dst_ip, 47998), &payload, usize::MAX).unwrap();
        let frags = fragment(&full, 1400);
        assert_eq!(frags.len(), 3, "3000 bytes over 1400 = three fragments");
        for f in &frags {
            assert!(super::reasm::is_fragment(f));
            net.inject(f.clone());
        }
        let (got, from) = recv_one(&mut net, sock).expect("datagram delivered");
        assert_eq!(got, payload);
        assert_eq!(from, src);
    }

    /// A datagram over the MTU leaves as valid IPv4 fragments that the far
    /// end reassembles; IPv6 has no fragmenting here and fails.
    #[test]
    fn sends_large_udp_as_fragments() {
        use smoltcp::wire::Ipv4Packet;
        let a_ip = IpAddr::V4(Ipv4Addr::new(100, 64, 0, 1));
        let b_ip = IpAddr::V4(Ipv4Addr::new(100, 64, 0, 2));
        let mut a = Netstack::new(Instant::from_millis(0));
        a.set_addresses(&[a_ip]);
        let mut b = Netstack::new(Instant::from_millis(0));
        b.set_addresses(&[b_ip]);
        let tx = a.udp_bind(5000).unwrap();
        let rx = b.udp_bind(6000).unwrap();
        // 1431 bytes: a game's datagram, past our MTU.
        for size in [1431usize, 4000] {
            let payload: Vec<u8> = (0..size as u32).map(|i| (i * 13) as u8).collect();
            a.udp_send_to(tx, &payload, SocketAddr::new(b_ip, 6000)).unwrap();
            let pkts: Vec<Vec<u8>> = a.take_outbound().collect();
            assert!(pkts.len() > 1);
            let id = Ipv4Packet::new_checked(&pkts[0][..]).unwrap().ident();
            for p in &pkts {
                assert!(p.len() <= MTU);
                let ip = Ipv4Packet::new_checked(&p[..]).unwrap();
                assert!(ip.verify_checksum());
                assert_eq!(ip.ident(), id);
                assert!(!ip.dont_frag());
                b.inject(p.clone());
            }
            let (got, from) = recv_one(&mut b, rx).expect("datagram reassembled");
            assert_eq!(got, payload);
            assert_eq!(from, SocketAddr::new(a_ip, 5000));
        }

        let v6 = IpAddr::V6("fd7a:115c:a1e0::1".parse().unwrap());
        let mut c = Netstack::new(Instant::from_millis(0));
        c.set_addresses(&[v6]);
        let s6 = c.udp_bind(5000).unwrap();
        let dst6 = SocketAddr::new(IpAddr::V6("fd7a:115c:a1e0::2".parse().unwrap()), 6000);
        assert!(c.udp_send_to(s6, &[0; 2000], dst6).is_err());
    }

    /// Fragments reassemble regardless of arrival order.
    #[test]
    fn reassembles_out_of_order() {
        let src = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(100, 64, 0, 1)), 48000);
        let dst_ip = IpAddr::V4(Ipv4Addr::new(100, 64, 0, 2));
        let mut net = Netstack::new(Instant::from_millis(0));
        net.set_addresses(&[dst_ip]);
        let sock = net.udp_bind(47998).unwrap();
        let payload: Vec<u8> = (0..2600u32).map(|i| (i * 7) as u8).collect();
        let full = udp::build(src, SocketAddr::new(dst_ip, 47998), &payload, usize::MAX).unwrap();
        let mut frags = fragment(&full, 1024);
        frags.reverse();
        for f in frags {
            net.inject(f);
        }
        assert_eq!(recv_one(&mut net, sock).unwrap().0, payload);
    }

    /// A missing fragment never delivers a partial datagram, and a stale
    /// partial is aged out without blocking a later, whole one.
    #[test]
    fn incomplete_is_not_delivered() {
        let src = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(100, 64, 0, 1)), 48000);
        let dst_ip = IpAddr::V4(Ipv4Addr::new(100, 64, 0, 2));
        let mut net = Netstack::new(Instant::from_millis(0));
        net.set_addresses(&[dst_ip]);
        let sock = net.udp_bind(47998).unwrap();
        let payload: Vec<u8> = (0..3000u32).map(|i| i as u8).collect();
        let full = udp::build(src, SocketAddr::new(dst_ip, 47998), &payload, usize::MAX).unwrap();
        let frags = fragment(&full, 1400);
        // Drop the middle fragment.
        net.inject(frags[0].clone());
        net.inject(frags[2].clone());
        assert!(recv_one(&mut net, sock).is_none(), "no partial delivery");
        // Age the partial out, then send a fresh whole datagram.
        net.poll(Instant::from_millis(10_000));
        for f in fragment(&full, 1400) {
            net.inject(f);
        }
        assert_eq!(recv_one(&mut net, sock).unwrap().0, payload);
    }

    /// Many distinct datagrams, their fragments fully interleaved (all first
    /// fragments, then all second), still all reassemble — the table absorbs
    /// a burst instead of evicting them incomplete.
    #[test]
    fn reassembles_interleaved_burst() {
        let src = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(100, 64, 0, 1)), 48000);
        let dst_ip = IpAddr::V4(Ipv4Addr::new(100, 64, 0, 2));
        let mut net = Netstack::new(Instant::from_millis(0));
        net.set_addresses(&[dst_ip]);
        let sock = net.udp_bind(47998).unwrap();
        let n: u16 = 50;
        let (mut firsts, mut seconds) = (Vec::new(), Vec::new());
        for i in 0..n {
            let payload: Vec<u8> = (0..2000u32).map(|x| (x + u32::from(i) * 7) as u8).collect();
            let mut full = udp::build(src, SocketAddr::new(dst_ip, 47998), &payload, usize::MAX).unwrap();
            full[4..6].copy_from_slice(&(i + 1).to_be_bytes()); // a distinct IP id
            let frags = fragment(&full, 1400);
            assert_eq!(frags.len(), 2);
            firsts.push(frags[0].clone());
            seconds.push(frags[1].clone());
        }
        // Hold every first fragment at once (stresses the table to 50 live
        // entries), then complete and drain one at a time so the socket's own
        // receive queue never overflows (that cap is tested elsewhere).
        for f in firsts {
            net.inject(f);
        }
        let mut got = 0;
        for f in seconds {
            net.inject(f);
            if recv_one(&mut net, sock).is_some() {
                got += 1;
            }
        }
        assert_eq!(got, usize::from(n), "every interleaved datagram reassembled");
    }

    /// A datagram whose fragments carry corrupt bytes (a bad UDP checksum)
    /// is dropped, never handed to the app.
    #[test]
    fn corrupt_reassembly_is_dropped() {
        let src = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(100, 64, 0, 1)), 48000);
        let dst_ip = IpAddr::V4(Ipv4Addr::new(100, 64, 0, 2));
        let mut net = Netstack::new(Instant::from_millis(0));
        net.set_addresses(&[dst_ip]);
        let sock = net.udp_bind(47998).unwrap();
        let payload: Vec<u8> = (0..2000u32).map(|i| i as u8).collect();
        let full = udp::build(src, SocketAddr::new(dst_ip, 47998), &payload, usize::MAX).unwrap();
        let mut frags = fragment(&full, 1400);
        frags[0][40] ^= 0xff; // flip a payload byte -> UDP checksum now wrong
        for f in frags {
            net.inject(f);
        }
        assert!(recv_one(&mut net, sock).is_none(), "corrupt datagram must be dropped");
    }

    /// A whole (unfragmented) datagram is untouched by the reassembly path.
    #[test]
    fn whole_datagram_passes_through() {
        let src = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(100, 64, 0, 1)), 48000);
        let dst_ip = IpAddr::V4(Ipv4Addr::new(100, 64, 0, 2));
        let mut net = Netstack::new(Instant::from_millis(0));
        net.set_addresses(&[dst_ip]);
        let sock = net.udp_bind(47998).unwrap();
        let pkt = udp::build(src, SocketAddr::new(dst_ip, 47998), b"hello", MTU).unwrap();
        assert!(!super::reasm::is_fragment(&pkt));
        net.inject(pkt);
        assert_eq!(recv_one(&mut net, sock).unwrap().0, b"hello");
    }
}
