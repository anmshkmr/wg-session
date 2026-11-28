//! Sessions on demand for plain WireGuard, over [`wirefeather`].
//!
//! wirefeather is the protocol core: handshakes, encryption, replay
//! protection, WireGuard's timers. It deliberately leaves two decisions to
//! its caller, because they depend on the application: *when* to start
//! handshakes with a peer, and where each peer is. [`Sessions`] makes the
//! first decision the way a client that talks to few peers wants it, and
//! takes the second as a type parameter:
//!
//! - **Handshakes only with peers in use**: a peer is "in use" while it has
//!   traffic (a packet we tried to send it, or one it sent us) in the last
//!   [`IN_USE_FOR_MS`]. Only then do we start handshakes and rekeys with it;
//!   an idle session lapses after 3 minutes, and the next packet starts a
//!   new one. The peer can always start one with us.
//! - **Two ends that both want a session don't cross** (two wg-session
//!   nodes, say): crossed initiations cancel out in wirefeather, and its
//!   retries have no jitter, so in step they'd cross for ever. So, as in
//!   WireGuard, only the end that initiated a session rekeys it on time
//!   (the other starts one only once it's gone); and the end with the
//!   larger public key holds back its initiations for 2.5 s when it starts
//!   without a session and after the peer's initiation, so the other's
//!   handshake goes first and their retries stay apart.
//! - **No held packets** (as tailfeather's `set_initiate_on_demand`): a
//!   packet for a peer with no session yet is refused ([`Sent::NoSession`])
//!   and marks the peer in use, so the handshake starts on the next
//!   [`Sessions::poll`]; the application's own retry carries the data.
//! - **Allowed addresses**: a decrypted packet is delivered only if its
//!   source address is in the peer's [`Allowed`] range (WireGuard's
//!   "allowed IPs"), IPv4 or IPv6.
//! - **Stalls**: a peer whose handshakes have had no reply for 90 s is
//!   reported ([`Out::Stalled`]), and again every 90 s while it stays
//!   unanswered, so the application can react (look the peer up again,
//!   say), and retry if that didn't help. The 90 s run from the first
//!   unanswered initiation, across gaps in traffic longer than the in-use
//!   window and while an old session is still usable (a failing rekey),
//!   and start over when the peer answers or after 90 s with no traffic.
//!   wirefeather keeps retrying while the peer is in use.
//! - **Where a peer is** is the application's: `E` (a UDP endpoint, a
//!   node ID on a link). Messages come in *from* an `E` and go out *to* one.
//!
//! Sans-I/O: no sockets, clock or randomness of its own. The caller passes
//! the time (ms, wirefeather's unit), the handshake timestamp (TAI64N,
//! which must keep growing across restarts) and randomness in, and gets
//! [`Out`]s back through an `emit` callback. [`Sessions::next_deadline`]
//! says when to call [`Sessions::poll`] next, so the caller can sleep until
//! then ("poll at"); it's at most a second away, because wirefeather keeps
//! its own timers (retries, rekeys, keepalives) without saying when they
//! fall due.
//!
//! A shell should be ready to send a burst: one `send`, `receive` or `poll`
//! and the `poll` after it can emit up to `1 + 2 × PEERS` datagrams (the
//! event's own, then a handshake and a timer message per peer). A
//! non-blocking socket that queues fewer will drop some; [`staged`] holds
//! them until the call returns, so the shell can wait for room for each.
//!
//! [`tai64n`] encodes the handshake timestamp; feature `testing` adds
//! `wg_session::testing`, helpers for tests with real handshakes between nodes.

#![cfg_attr(not(test), no_std)]

use wirefeather::{Action, PeerId};

pub use wirefeather::{Error, MAX_DATAGRAM_LEN, Rng, Tai64n};

pub mod staged;
#[cfg(feature = "testing")]
pub mod testing;

/// The handshake timestamp (TAI64N, whitepaper §5.1) for a time counted
/// from the Unix epoch: 8 bytes big-endian seconds from TAI64's label for
/// 1970 (`2^62 + 10`, as every WireGuard does), then 4 bytes big-endian
/// nanoseconds with the low 24 bits cleared (§5.1 allows it; Linux does
/// it, so the value doesn't leak a precise clock).
///
/// A peer accepts a handshake only if its timestamp is later than the last
/// it accepted from us, and never compares it with a real clock: the time
/// needn't be real, only always growing, across restarts too. How to make
/// it grow (a counter in flash, a boot count) is the application's.
pub fn tai64n(unix_secs: u64, nanos: u32) -> Tai64n {
    const UNIX_LABEL: u64 = (1 << 62) + 10;
    let mut t = [0u8; 12];
    t[..8].copy_from_slice(&UNIX_LABEL.saturating_add(unix_secs).to_be_bytes());
    t[8..].copy_from_slice(&((nanos % 1_000_000_000) & !0x00ff_ffff).to_be_bytes());
    t
}

/// A peer counts as in use this long after its last traffic.
pub const IN_USE_FOR_MS: u64 = 10_000;

/// How long handshakes go unanswered before a peer is reported stalled
/// (wirefeather's `REKEY_ATTEMPT_TIME`).
const STALL_AFTER_MS: u64 = wirefeather::timers::REKEY_ATTEMPT_TIME_MS;

/// How long the end with the larger key holds back its initiations, so
/// two ends that start at once don't cross: half the retry interval, so
/// the two ends' retries also stay that far apart.
const HOLD_MS: u64 = wirefeather::timers::REKEY_TIMEOUT_MS / 2;

/// The longest [`Sessions::next_deadline`] asks the caller to wait:
/// wirefeather's timers are checked this often.
pub const MAX_POLL_INTERVAL_MS: u64 = 1_000;

/// The output buffer a tunnel of this MTU needs: a full packet padded to
/// 16, plus WireGuard's 16-byte header and 16-byte tag.
pub const fn message_len(mtu: usize) -> usize {
    16 + mtu.next_multiple_of(16) + 16
}

/// A WireGuard public key.
pub type Key = [u8; 32];

/// The source addresses a peer may send from (WireGuard's "allowed IPs").
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Allowed {
    /// Any source, IPv4 or IPv6 (a peer that routes for others: a server).
    Any,
    V4 {
        addr: [u8; 4],
        prefix_len: u8,
    },
    V6 {
        addr: [u8; 16],
        prefix_len: u8,
    },
}

impl Allowed {
    /// Exactly this one IPv6 address.
    pub const fn v6_host(addr: [u8; 16]) -> Self {
        Allowed::V6 {
            addr,
            prefix_len: 128,
        }
    }

    /// Exactly this one IPv4 address.
    pub const fn v4_host(addr: [u8; 4]) -> Self {
        Allowed::V4 {
            addr,
            prefix_len: 32,
        }
    }

    /// Whether an IP packet's source address is allowed.
    pub fn permits(&self, packet: &[u8]) -> bool {
        fn within(src: &[u8], net: &[u8], len: u8) -> bool {
            let full = (len / 8) as usize;
            let rest = len % 8;
            src[..full] == net[..full]
                && (rest == 0 || (src[full] ^ net[full]) & (0xFFu8 << (8 - rest)) == 0)
        }
        match (self, packet.first().map(|b| b >> 4)) {
            (Allowed::Any, Some(4 | 6)) => true,
            (Allowed::V4 { addr, prefix_len }, Some(4)) if packet.len() >= 20 => {
                within(&packet[12..16], addr, (*prefix_len).min(32))
            }
            (Allowed::V6 { addr, prefix_len }, Some(6)) if packet.len() >= 40 => {
                within(&packet[8..24], addr, (*prefix_len).min(128))
            }
            _ => false,
        }
    }
}

/// What to do.
#[derive(Debug, PartialEq, Eq)]
pub enum Out<'a, E> {
    /// Send this WireGuard message to the peer at `to`.
    Send { to: E, data: &'a [u8] },
    /// A decrypted IP packet from the peer with key `from`, for the stack.
    Deliver { from: Key, packet: &'a [u8] },
    /// The peer at `at` hasn't answered a handshake for 90 s (reported
    /// again every 90 s while it stays unanswered).
    Stalled { at: E, key: Key },
}

/// The outcome of [`Sessions::send`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Sent {
    /// Encrypted and handed to `emit`.
    Sent,
    /// No session yet: the packet was dropped and a handshake will start.
    NoSession,
    /// No such peer.
    UnknownPeer,
    /// wirefeather refused it for another reason.
    Failed(Error),
}

/// Running totals, for the logs.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Counts {
    pub handshakes_sent: u32,
    pub sent: u32,
    pub received: u32,
    /// Packets refused for want of a session (each starts a handshake).
    pub no_session: u32,
    pub auth_failures: u32,
    pub wrong_source: u32,
}

#[derive(Clone, Copy)]
struct Peer<E> {
    key: Key,
    at: E,
    allowed: Allowed,
    last_traffic_ms: Option<u64>,
    initiating: bool,
    /// When our handshakes with it began going unanswered: the stall clock.
    /// Kept here, not in wirefeather, whose clock restarts each time the
    /// peer stops being in use.
    /// Restarted on each report, so reports repeat every 90 s.
    trying_since_ms: Option<u64>,
    /// The newest session came from the peer's initiation (we answered).
    /// Then the peer rekeys it on time, not us: WireGuard rekeys after
    /// `REKEY_AFTER_TIME` only as the initiator, so two ends with traffic
    /// don't both start a handshake at 120 s and cross.
    responder: bool,
    /// We hold back our initiations until then (we're the end with the
    /// larger key, and are just starting, or the peer just initiated).
    /// Crossed initiations cancel out in wirefeather: each end answers the
    /// other's and drops its own, so neither answer finds its handshake.
    hold_until_ms: Option<u64>,
}

/// Up to `PEERS` WireGuard peers, reached at `E`, with sessions on demand;
/// `OUT` is the output buffer size ([`message_len`] of the MTU).
pub struct Sessions<E, const PEERS: usize, const OUT: usize> {
    wg: wirefeather::Device<PEERS>,
    peers: heapless::Vec<Peer<E>, PEERS>,
    out: [u8; OUT],
    pub counts: Counts,
}

/// Whether we're the end that holds back (the larger key): a fixed order
/// both ends agree on.
fn follows(us: &Key, peer: &Key) -> bool {
    us > peer
}

/// Where a wirefeather peer is, and its key.
fn locate<E: Copy, const PEERS: usize>(
    wg: &wirefeather::Device<PEERS>,
    peers: &[Peer<E>],
    id: PeerId,
) -> Option<(E, Key)> {
    let key = wg.peer_public_key(id)?;
    peers.iter().find(|p| p.key == key).map(|p| (p.at, key))
}

impl<E: Copy + PartialEq, const PEERS: usize, const OUT: usize> Sessions<E, PEERS, OUT> {
    pub fn new(private: [u8; 32]) -> Self {
        Sessions {
            wg: wirefeather::Device::new(private),
            peers: heapless::Vec::new(),
            out: [0; OUT],
            counts: Counts::default(),
        }
    }

    /// Our public key.
    pub fn public_key(&self) -> Key {
        self.wg.public_key()
    }

    /// Adds a peer, or updates where it is and what it may send.
    pub fn set_peer(
        &mut self,
        key: Key,
        preshared: Option<[u8; 32]>,
        at: E,
        allowed: Allowed,
    ) -> Result<(), Error> {
        if let Some(p) = self.peers.iter_mut().find(|p| p.key == key) {
            p.at = at;
            p.allowed = allowed;
            return Ok(());
        }
        if self.peers.is_full() {
            return Err(Error::TooManyPeers);
        }
        self.wg.add_peer(key, preshared)?;
        let _ = self.peers.push(Peer {
            key,
            at,
            allowed,
            last_traffic_ms: None,
            initiating: false,
            trying_since_ms: None,
            responder: false,
            hold_until_ms: None,
        });
        Ok(())
    }

    /// Keeps only the peers `keep` accepts (by key).
    pub fn retain(&mut self, mut keep: impl FnMut(&Key) -> bool) {
        self.wg.retain_peers(&mut keep);
        self.peers.retain(|p| keep(&p.key));
    }

    pub fn has_peer(&self, key: &Key) -> bool {
        self.peers.iter().any(|p| p.key == *key)
    }

    pub fn peer_count(&self) -> usize {
        self.peers.len()
    }

    /// Whether `key` has a session usable for sending.
    pub fn is_connected(&self, key: &Key, now_ms: u64) -> bool {
        self.wg
            .peer_by_public_key(key)
            .is_some_and(|id| self.wg.is_connected(id, wirefeather::Instant(now_ms)))
    }

    /// How many peers have a session usable for sending.
    pub fn sessions(&self, now_ms: u64) -> usize {
        self.peers
            .iter()
            .filter(|p| self.is_connected(&p.key, now_ms))
            .count()
    }

    fn touch(&mut self, key: &Key, now_ms: u64) {
        if let Some(p) = self.peers.iter_mut().find(|p| p.key == *key) {
            p.last_traffic_ms = Some(now_ms);
        }
    }

    /// Encrypts an IP packet for the peer `key`.
    pub fn send(
        &mut self,
        key: &Key,
        packet: &[u8],
        now_ms: u64,
        mut emit: impl FnMut(Out<E>),
    ) -> Sent {
        let Some(id) = self.wg.peer_by_public_key(key) else {
            return Sent::UnknownPeer;
        };
        self.touch(key, now_ms);
        let Some((to, _)) = locate(&self.wg, &self.peers, id) else {
            return Sent::UnknownPeer;
        };
        match self
            .wg
            .encapsulate(id, packet, wirefeather::Instant(now_ms), &mut self.out)
        {
            Ok(Action::Send { data, .. }) => {
                self.counts.sent += 1;
                emit(Out::Send { to, data });
                Sent::Sent
            }
            Ok(_) => Sent::Sent,
            Err(Error::NoSession | Error::Unconfirmed | Error::SessionExpired) => {
                self.counts.no_session += 1;
                Sent::NoSession
            }
            Err(e) => Sent::Failed(e),
        }
    }

    /// A WireGuard message that arrived from `from`.
    pub fn receive(
        &mut self,
        from: E,
        message: &[u8],
        now_ms: u64,
        rng: &mut impl Rng,
        mut emit: impl FnMut(Out<E>),
    ) {
        let Some(peer) = self.peers.iter().find(|p| p.at == from).copied() else {
            return;
        };
        let Some(id) = self.wg.peer_by_public_key(&peer.key) else {
            return;
        };
        let now = wirefeather::Instant(now_ms);
        let result = self
            .wg
            .handle_udp_from_peer(id, message, now, rng, &mut self.out);
        // The peer answers: a reply to our handshake, or any authenticated
        // data or keepalive. Its own initiation doesn't count (our reply may
        // not reach it).
        let answered = match result {
            Ok(Action::Send { .. }) => {
                message.first() == Some(&wirefeather::messages::TYPE_RESPONSE)
            }
            Ok(Action::Receive { .. } | Action::Authenticated { .. }) => true,
            _ => false,
        };
        if let Some(p) = self.peers.iter_mut().find(|p| p.key == peer.key) {
            if answered {
                p.trying_since_ms = None;
            }
            if let Ok(Action::Send { .. }) = result {
                match message.first() {
                    Some(&wirefeather::messages::TYPE_INITIATION) => {
                        p.responder = true;
                        if follows(&self.wg.public_key(), &p.key) {
                            p.hold_until_ms = Some(now_ms + HOLD_MS);
                        }
                    }
                    Some(&wirefeather::messages::TYPE_RESPONSE) => p.responder = false,
                    _ => {}
                }
            }
        }
        match result {
            // A handshake reply, or the keepalive that confirms a session.
            Ok(Action::Send { data, .. }) => {
                self.counts.sent += 1;
                emit(Out::Send { to: from, data });
            }
            Ok(Action::Receive { packet, .. }) => {
                if !peer.allowed.permits(packet) {
                    self.counts.wrong_source += 1;
                    return;
                }
                self.counts.received += 1;
                emit(Out::Deliver {
                    from: peer.key,
                    packet,
                });
                self.touch(&peer.key, now_ms);
            }
            Ok(Action::Authenticated { .. } | Action::None) => {}
            Err(Error::Decryption | Error::InvalidMac | Error::PeerMismatch) => {
                self.counts.auth_failures += 1
            }
            Err(_) => {}
        }
    }

    /// When [`Sessions::poll`] should next be called: when a peer's "in use"
    /// window ends, or [`MAX_POLL_INTERVAL_MS`] from now, whichever is
    /// first. Also call it after every `send` and `receive`.
    pub fn next_deadline(&self, now_ms: u64) -> u64 {
        self.peers
            .iter()
            .flat_map(|p| {
                [
                    p.last_traffic_ms.map(|t| t + IN_USE_FOR_MS),
                    p.hold_until_ms,
                ]
            })
            .flatten()
            .filter(|&t| t > now_ms)
            .fold(now_ms + MAX_POLL_INTERVAL_MS, u64::min)
    }

    /// Time passed: call by [`Sessions::next_deadline`], and after `send` or
    /// `receive`. Starts handshakes with peers in use, sends WireGuard's
    /// keepalives, and reports stalls. `timestamp` must be later than any
    /// this node used before, across restarts too.
    pub fn poll(
        &mut self,
        now_ms: u64,
        timestamp: &Tai64n,
        rng: &mut impl Rng,
        mut emit: impl FnMut(Out<E>),
    ) {
        let now = wirefeather::Instant(now_ms);
        let Sessions {
            wg,
            peers,
            out,
            counts,
        } = self;
        for p in peers.iter_mut() {
            let Some(id) = wg.peer_by_public_key(&p.key) else {
                continue;
            };
            let in_use = p
                .last_traffic_ms
                .is_some_and(|t| now_ms.saturating_sub(t) < IN_USE_FOR_MS);
            // As the responder of a working session, leave its rekey to
            // the peer; start one only once it's gone.
            let connected = wg.is_connected(id, now);
            let mut wanted = in_use && !(p.responder && connected);
            // Starting without a session, the end with the larger key
            // waits, so the other's handshake goes first.
            if wanted && !p.initiating && !connected && follows(&wg.public_key(), &p.key) {
                p.hold_until_ms.get_or_insert(now_ms + HOLD_MS);
            }
            if p.hold_until_ms.is_some_and(|h| now_ms >= h) {
                p.hold_until_ms = None;
            }
            wanted &= p.hold_until_ms.is_none();
            if wanted != p.initiating {
                let _ = wg.set_initiating(id, wanted);
                p.initiating = wanted;
            }
        }
        for _ in 0..PEERS {
            let Action::Send { peer, data } = wg.poll_handshakes(now, timestamp, rng, out) else {
                break;
            };
            counts.handshakes_sent += 1;
            counts.sent += 1;
            if let Some(key) = wg.peer_public_key(peer)
                && let Some(p) = peers.iter_mut().find(|p| p.key == key)
            {
                p.trying_since_ms.get_or_insert(now_ms);
                emit(Out::Send { to: p.at, data });
            }
        }
        // Stalls, on our own clock: it runs from the first unanswered
        // initiation, across gaps in traffic and while an old session is
        // still usable (a failing rekey), and stops when the peer answers
        // (`receive`) or after a silence as long as a stall (the next try
        // starts fresh). Each report restarts it.
        for p in peers.iter_mut() {
            let long_idle = p
                .last_traffic_ms
                .is_none_or(|t| now_ms.saturating_sub(t) >= STALL_AFTER_MS);
            if long_idle {
                p.trying_since_ms = None;
                continue;
            }
            let stalled = p
                .trying_since_ms
                .is_some_and(|t| now_ms.saturating_sub(t) >= STALL_AFTER_MS);
            if stalled {
                emit(Out::Stalled {
                    at: p.at,
                    key: p.key,
                });
                p.trying_since_ms = Some(now_ms);
            }
        }
        for _ in 0..PEERS {
            let Action::Send { peer, data } = wg.poll_timers(now, out) else {
                break;
            };
            counts.sent += 1;
            if let Some((to, _)) = locate(wg, peers, peer) {
                emit(Out::Send { to, data });
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tai64n_is_big_endian_from_the_unix_label() {
        let t = tai64n(1_795_203_802, 123_456_789);
        assert_eq!(
            t[..8],
            (0x4000_0000_0000_000a_u64 + 1_795_203_802).to_be_bytes()
        );
        assert_eq!(
            u32::from_be_bytes(t[8..].try_into().unwrap()),
            123_456_789 & !0x00ff_ffff,
            "low 24 bits of the nanoseconds cleared"
        );
    }

    #[test]
    fn tai64n_orders_by_time() {
        assert!(tai64n(100, 999_999_999) < tai64n(101, 0));
        assert!(tai64n(100, 0) < tai64n(100, 500_000_000));
    }

    #[test]
    fn allowed_prefixes() {
        let mut v6 = [0u8; 40];
        v6[0] = 0x60;
        v6[8..24].copy_from_slice(&[0xfd, 0x94, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 7]);
        let net = [0xfd, 0x94, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        assert!(
            Allowed::V6 {
                addr: net,
                prefix_len: 64
            }
            .permits(&v6)
        );
        assert!(!Allowed::v6_host(net).permits(&v6));
        assert!(Allowed::Any.permits(&v6));
        let mut v4 = [0u8; 20];
        v4[0] = 0x45;
        v4[12..16].copy_from_slice(&[10, 13, 13, 1]);
        assert!(
            Allowed::V4 {
                addr: [10, 13, 13, 0],
                prefix_len: 24
            }
            .permits(&v4)
        );
        assert!(
            Allowed::V4 {
                addr: [10, 13, 12, 0],
                prefix_len: 23
            }
            .permits(&v4)
        );
        assert!(
            !Allowed::V4 {
                addr: [10, 13, 12, 0],
                prefix_len: 24
            }
            .permits(&v4)
        );
        assert!(
            !Allowed::V6 {
                addr: net,
                prefix_len: 64
            }
            .permits(&v4),
            "an IPv4 packet isn't in an IPv6 range"
        );
        assert!(!Allowed::Any.permits(&[0u8; 3]));
    }
}
