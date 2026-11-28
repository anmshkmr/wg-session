//! Test helpers (feature `testing`, needs `std`): deterministic randomness,
//! keys from a seed, timestamps from the time, and nodes of [`Sessions`]
//! that pass messages to each other by hand, with real handshakes and
//! encryption.
//!
//! ```
//! use wg_session::testing::{TestRng, ipv6_packet, pair};
//!
//! let (mut nodes, mut rng) = pair::<4, { wg_session::message_len(1280) }>();
//! let b = nodes[1].key;
//! let p = ipv6_packet(nodes[0].addr, nodes[1].addr, b"hi");
//! nodes[0].send(&b, &p, 0); // no session yet: starts the handshake
//! wg_session::testing::settle(&mut nodes, 0, &mut rng, &[]);
//! nodes[0].send(&b, &p, 100);
//! wg_session::testing::settle(&mut nodes, 100, &mut rng, &[]);
//! assert_eq!(nodes[1].delivered, vec![p]);
//! ```

extern crate std;

use std::vec::Vec;

use crate::{Allowed, Key, Out, Rng, Sent, Sessions, Tai64n, tai64n};

/// Deterministic randomness (xorshift64), so runs repeat exactly. Not for
/// real keys.
#[derive(Clone, Debug)]
pub struct TestRng(pub u64);

impl Default for TestRng {
    fn default() -> Self {
        TestRng(0x2545_F491_4F6C_DD1D)
    }
}

impl Rng for TestRng {
    fn fill_bytes(&mut self, dest: &mut [u8]) {
        for b in dest {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            *b = self.0 as u8;
        }
    }
}

/// A private key from a seed: different seeds, different keys.
pub fn private_key(seed: u8) -> [u8; 32] {
    let mut k = [0u8; 32];
    k[8] = seed;
    k[9] = 0x5A;
    k
}

/// The public key for a private key.
pub fn public_key(private: &[u8; 32]) -> Key {
    wirefeather::Device::<1>::new(*private).public_key()
}

/// A handshake timestamp that grows with `now_ms` (the Unix epoch at 0).
pub fn stamp(now_ms: u64) -> Tai64n {
    tai64n(now_ms / 1000, ((now_ms % 1000) * 1_000_000) as u32)
}

/// A minimal IPv6/UDP packet; no real upper layer, nothing looks.
pub fn ipv6_packet(src: [u8; 16], dst: [u8; 16], payload: &[u8]) -> Vec<u8> {
    let mut p = std::vec![0u8; 40];
    p[0] = 0x60;
    p[4..6].copy_from_slice(&(payload.len() as u16).to_be_bytes());
    p[6] = 17;
    p[7] = 64;
    p[8..24].copy_from_slice(&src);
    p[24..40].copy_from_slice(&dst);
    p.extend_from_slice(payload);
    p
}

/// A [`Sessions`] at endpoint `at` (a `u8`), with its own IPv6 address and
/// what it emitted.
pub struct Node<const PEERS: usize, const OUT: usize> {
    pub at: u8,
    pub key: Key,
    /// `fd00::<at>`.
    pub addr: [u8; 16],
    pub s: Sessions<u8, PEERS, OUT>,
    /// Messages it wants sent: (to, message).
    pub outbox: Vec<(u8, Vec<u8>)>,
    /// Packets it delivered to its stack.
    pub delivered: Vec<Vec<u8>>,
    /// Endpoints it reported stalled, in order.
    pub stalls: Vec<u8>,
}

impl<const PEERS: usize, const OUT: usize> Node<PEERS, OUT> {
    /// A node at `at`, its key from [`private_key`]`(at)`.
    pub fn new(at: u8) -> Self {
        let s = Sessions::new(private_key(at));
        let mut addr = [0u8; 16];
        addr[0] = 0xfd;
        addr[15] = at;
        Node {
            at,
            key: s.public_key(),
            addr,
            s,
            outbox: Vec::new(),
            delivered: Vec::new(),
            stalls: Vec::new(),
        }
    }

    /// Makes `other` our peer, allowed to send from its own address.
    pub fn introduce(&mut self, other: &Self) {
        self.s
            .set_peer(other.key, None, other.at, Allowed::v6_host(other.addr))
            .unwrap();
    }

    fn handler<'a>(
        outbox: &'a mut Vec<(u8, Vec<u8>)>,
        delivered: &'a mut Vec<Vec<u8>>,
        stalls: &'a mut Vec<u8>,
    ) -> impl FnMut(Out<u8>) + 'a {
        move |o| match o {
            Out::Send { to, data } => outbox.push((to, data.to_vec())),
            Out::Deliver { packet, .. } => delivered.push(packet.to_vec()),
            Out::Stalled { at, .. } => stalls.push(at),
        }
    }

    pub fn send(&mut self, to: &Key, packet: &[u8], now_ms: u64) -> Sent {
        let h = Self::handler(&mut self.outbox, &mut self.delivered, &mut self.stalls);
        self.s.send(to, packet, now_ms, h)
    }

    pub fn receive(&mut self, from: u8, message: &[u8], now_ms: u64, rng: &mut impl Rng) {
        let h = Self::handler(&mut self.outbox, &mut self.delivered, &mut self.stalls);
        self.s.receive(from, message, now_ms, rng, h)
    }

    /// Polls with [`stamp`]`(now_ms)`.
    pub fn poll(&mut self, now_ms: u64, rng: &mut impl Rng) {
        let h = Self::handler(&mut self.outbox, &mut self.delivered, &mut self.stalls);
        self.s.poll(now_ms, &stamp(now_ms), rng, h)
    }
}

/// Two nodes (at 1 and 2) that know each other, and the randomness.
pub fn pair<const PEERS: usize, const OUT: usize>() -> (Vec<Node<PEERS, OUT>>, TestRng) {
    let mut a = Node::new(1);
    let mut b = Node::new(2);
    a.introduce(&b);
    b.introduce(&a);
    (std::vec![a, b], TestRng::default())
}

/// Polls every node and carries messages until nothing moves. Messages to
/// endpoints in `lost` vanish.
pub fn settle<const PEERS: usize, const OUT: usize>(
    nodes: &mut [Node<PEERS, OUT>],
    now_ms: u64,
    rng: &mut TestRng,
    lost: &[u8],
) {
    loop {
        for n in nodes.iter_mut() {
            n.poll(now_ms, rng);
        }
        let mut moved = false;
        for i in 0..nodes.len() {
            let from = nodes[i].at;
            for (to, msg) in std::mem::take(&mut nodes[i].outbox) {
                moved = true;
                if lost.contains(&to) {
                    continue;
                }
                if let Some(n) = nodes.iter_mut().find(|n| n.at == to) {
                    n.receive(from, &msg, now_ms, rng);
                }
            }
        }
        if !moved {
            return;
        }
    }
}
