//! Two or three `Sessions` talking directly: real WireGuard handshakes and
//! encryption (wirefeather), messages carried by hand.

use wg_session::{Allowed, Key, Out, Rng, Sent, Sessions, Tai64n, message_len};

const MTU: usize = 1280;
type S = Sessions<u8, 4, { message_len(MTU) }>;

/// Deterministic randomness, so runs repeat exactly.
struct TestRng(u64);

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

/// A growing TAI64N timestamp from the time.
fn stamp(now_ms: u64) -> Tai64n {
    let mut t = [0u8; 12];
    t[..8].copy_from_slice(&((1u64 << 62) + now_ms / 1000).to_be_bytes());
    t[8..].copy_from_slice(&(((now_ms % 1000) * 1_000_000) as u32).to_be_bytes());
    t
}

/// A node at endpoint `at`, with its own address and its peers' outbox.
struct Node {
    at: u8,
    key: Key,
    addr: [u8; 16],
    s: S,
    outbox: Vec<(u8, Vec<u8>)>,
    delivered: Vec<Vec<u8>>,
    stalls: Vec<u8>,
}

fn private(seed: u8) -> [u8; 32] {
    let mut k = [0u8; 32];
    k[8] = seed;
    k[9] = 0x5A;
    k
}

fn node(at: u8) -> Node {
    let s = S::new(private(at));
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

fn introduce(a: &mut Node, b: &Node) {
    a.s.set_peer(b.key, None, b.at, Allowed::v6_host(b.addr))
        .unwrap();
}

fn packet(src: [u8; 16], dst: [u8; 16], payload: &[u8]) -> Vec<u8> {
    let mut p = vec![0u8; 40];
    p[0] = 0x60;
    p[4..6].copy_from_slice(&(payload.len() as u16).to_be_bytes());
    p[6] = 17;
    p[8..24].copy_from_slice(&src);
    p[24..40].copy_from_slice(&dst);
    p.extend_from_slice(payload);
    p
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

/// Polls everyone and carries messages until nothing moves. `lost` lists
/// endpoints whose incoming messages vanish.
fn settle(nodes: &mut [Node], now_ms: u64, rng: &mut TestRng, lost: &[u8]) {
    loop {
        for n in nodes.iter_mut() {
            let Node {
                s,
                outbox,
                delivered,
                stalls,
                ..
            } = n;
            s.poll(
                now_ms,
                &stamp(now_ms),
                rng,
                handler(outbox, delivered, stalls),
            );
        }
        let mut moved = false;
        for i in 0..nodes.len() {
            let from = nodes[i].at;
            for (to, msg) in std::mem::take(&mut nodes[i].outbox) {
                moved = true;
                if lost.contains(&to) {
                    continue;
                }
                let Some(n) = nodes.iter_mut().find(|n| n.at == to) else {
                    continue;
                };
                let Node {
                    s,
                    outbox,
                    delivered,
                    stalls,
                    ..
                } = n;
                s.receive(from, &msg, now_ms, rng, handler(outbox, delivered, stalls));
            }
        }
        if !moved {
            return;
        }
    }
}

fn send(n: &mut Node, to: &Key, p: &[u8], now_ms: u64) -> Sent {
    let Node {
        s,
        outbox,
        delivered,
        stalls,
        ..
    } = n;
    s.send(to, p, now_ms, handler(outbox, delivered, stalls))
}

fn pair() -> (Vec<Node>, TestRng) {
    let mut a = node(1);
    let mut b = node(2);
    introduce(&mut a, &b);
    introduce(&mut b, &a);
    (vec![a, b], TestRng(0x2545_F491_4F6C_DD1D))
}

#[test]
fn the_first_packet_starts_a_handshake_and_a_retry_gets_through() {
    let (mut n, mut rng) = pair();
    let p = packet(n[0].addr, n[1].addr, b"hello");
    let b_key = n[1].key;
    assert_eq!(send(&mut n[0], &b_key, &p, 1_000), Sent::NoSession);
    assert!(n[0].outbox.is_empty(), "not held, not sent");
    settle(&mut n, 1_000, &mut rng, &[]);
    assert!(n[1].delivered.is_empty(), "the first packet is gone");
    assert!(n[0].s.is_connected(&b_key, 1_000));
    // The application's retry.
    assert_eq!(send(&mut n[0], &b_key, &p, 1_100), Sent::Sent);
    settle(&mut n, 1_100, &mut rng, &[]);
    assert_eq!(n[1].delivered, vec![p]);
    assert_eq!(n[0].s.counts.handshakes_sent, 1);
}

#[test]
fn an_idle_pair_starts_no_handshakes() {
    let (mut n, mut rng) = pair();
    for t in 0..30 {
        settle(&mut n, t * 1_000, &mut rng, &[]);
    }
    assert_eq!(
        n[0].s.counts.handshakes_sent + n[1].s.counts.handshakes_sent,
        0
    );
}

#[test]
fn a_peer_in_use_is_rekeyed_and_an_idle_one_lapses() {
    let (mut n, mut rng) = pair();
    let p = packet(n[0].addr, n[1].addr, b"x");
    let b_key = n[1].key;
    send(&mut n[0], &b_key, &p, 0);
    // Steady traffic for 5 minutes: sessions keep being renewed.
    let mut t = 0;
    while t < 300_000 {
        settle(&mut n, t, &mut rng, &[]);
        assert_ne!(
            send(&mut n[0], &b_key, &p, t),
            Sent::Failed(wg_session::Error::SessionExpired)
        );
        t += 1_000;
    }
    assert!(
        n[0].s.counts.handshakes_sent >= 2,
        "rekeyed every 2 minutes"
    );
    assert!(n[0].s.is_connected(&b_key, t));
    // Then silence: no more handshakes, and the session lapses.
    let before = n[0].s.counts.handshakes_sent;
    while t < 600_000 {
        settle(&mut n, t, &mut rng, &[]);
        t += 1_000;
    }
    assert_eq!(n[0].s.counts.handshakes_sent, before);
    assert!(!n[0].s.is_connected(&b_key, t));
}

#[test]
fn a_packet_from_outside_the_allowed_range_is_dropped() {
    let (mut n, mut rng) = pair();
    let b_key = n[1].key;
    let a_key = n[0].key;
    let p = packet(n[0].addr, n[1].addr, b"x");
    send(&mut n[0], &b_key, &p, 0);
    settle(&mut n, 0, &mut rng, &[]);
    // A lies about its source address.
    let mut lie = n[0].addr;
    lie[14] = 0x77;
    let spoof = packet(lie, n[1].addr, b"spoof");
    send(&mut n[0], &b_key, &spoof, 100);
    settle(&mut n, 100, &mut rng, &[]);
    assert!(n[1].delivered.is_empty());
    assert_eq!(n[1].s.counts.wrong_source, 1);
    // With Allowed::Any (a server routing for others), it would pass.
    n[1].s.set_peer(a_key, None, 1, Allowed::Any).unwrap();
    let routed = packet(lie, n[1].addr, b"routed");
    send(&mut n[0], &b_key, &routed, 200);
    settle(&mut n, 200, &mut rng, &[]);
    assert_eq!(n[1].delivered.len(), 1);
}

#[test]
fn an_unanswered_handshake_is_reported_as_stalled_after_90_s() {
    let (mut n, mut rng) = pair();
    let b_key = n[1].key;
    let p = packet(n[0].addr, n[1].addr, b"x");
    let mut t = 0;
    while t < 100_000 {
        send(&mut n[0], &b_key, &p, t); // keeps it in use
        settle(&mut n, t, &mut rng, &[2]); // nothing reaches B
        t += 1_000;
    }
    assert_eq!(n[0].stalls, vec![2]);
}

#[test]
fn messages_from_unknown_endpoints_are_ignored() {
    let (mut n, mut rng) = pair();
    let mut c = node(3);
    introduce(&mut c, &n[1]);
    let p = packet(c.addr, n[1].addr, b"let me in");
    let b_key = n[1].key;
    send(&mut c, &b_key, &p, 0);
    let Node {
        s,
        outbox,
        delivered,
        stalls,
        ..
    } = &mut c;
    s.poll(0, &stamp(0), &mut rng, handler(outbox, delivered, stalls));
    for (_, msg) in c.outbox.drain(..) {
        let Node {
            s,
            outbox,
            delivered,
            stalls,
            ..
        } = &mut n[1];
        s.receive(3, &msg, 0, &mut rng, handler(outbox, delivered, stalls));
    }
    assert!(n[1].outbox.is_empty() && n[1].delivered.is_empty());
}

#[test]
fn the_next_deadline_follows_the_in_use_window() {
    let (mut n, _) = pair();
    assert_eq!(n[0].s.next_deadline(5_000), 6_000, "idle: once a second");
    let b_key = n[1].key;
    let p = packet(n[0].addr, n[1].addr, b"x");
    send(&mut n[0], &b_key, &p, 5_000);
    assert_eq!(n[0].s.next_deadline(5_000), 6_000);
    assert_eq!(
        n[0].s.next_deadline(14_500),
        15_000,
        "the window ends at 15 s"
    );
}

#[test]
fn peers_can_move_and_be_removed() {
    let (mut n, _) = pair();
    let b_key = n[1].key;
    n[0].s.set_peer(b_key, None, 9, Allowed::Any).unwrap();
    assert_eq!(n[0].s.peer_count(), 1, "updated, not added");
    n[0].s.retain(|k| *k != b_key);
    assert!(!n[0].s.has_peer(&b_key));
    let p = packet(n[0].addr, n[1].addr, b"x");
    assert_eq!(send(&mut n[0], &b_key, &p, 0), Sent::UnknownPeer);
}

/// Runs A from `from` to `to` (ms, a second at a time) with nothing
/// reaching B, sending a packet whenever `sends_at` says so.
fn run_unanswered(
    n: &mut [Node],
    rng: &mut TestRng,
    from: u64,
    to: u64,
    sends_at: impl Fn(u64) -> bool,
) {
    let b_key = n[1].key;
    let p = packet(n[0].addr, n[1].addr, b"x");
    let mut t = from;
    while t < to {
        if sends_at(t) {
            send(&mut n[0], &b_key, &p, t);
        }
        settle(n, t, rng, &[2]);
        t += 1_000;
    }
}

#[test]
fn intermittent_traffic_stalls_at_90_s_and_every_90_s_after() {
    // A packet every 13 s (longer than the in-use window): the board's DNS
    // retries during an outage. The shell re-addresses the peer on each
    // report, as esp32 does; that changes nothing here, it's still lost.
    let (mut n, mut rng) = pair();
    let b_key = n[1].key;
    let b_addr = n[1].addr;
    let p = packet(n[0].addr, b_addr, b"x");
    let mut at = Vec::new();
    for t in (0..300_000).step_by(1_000) {
        if t % 13_000 == 0 {
            send(&mut n[0], &b_key, &p, t);
        }
        let before = n[0].stalls.len();
        settle(&mut n, t, &mut rng, &[2]);
        if n[0].stalls.len() > before {
            at.push(t);
            n[0].s
                .set_peer(b_key, None, 2, Allowed::v6_host(b_addr))
                .unwrap();
        }
    }
    assert_eq!(at, vec![90_000, 180_000, 270_000]);
}

#[test]
fn a_packet_after_a_long_idle_starts_the_stall_clock_afresh() {
    let (mut n, mut rng) = pair();
    // One unanswered try, then 100 s of silence.
    run_unanswered(&mut n, &mut rng, 0, 100_000, |t| t == 0);
    assert!(n[0].stalls.is_empty());
    run_unanswered(&mut n, &mut rng, 100_000, 110_000, |t| t == 100_000);
    assert!(n[0].stalls.is_empty(), "no stall on the first new try");
    // Still unanswered: it stalls 90 s after the new try.
    run_unanswered(&mut n, &mut rng, 110_000, 189_000, |_| true);
    assert!(n[0].stalls.is_empty());
    run_unanswered(&mut n, &mut rng, 189_000, 192_000, |_| true);
    assert_eq!(n[0].stalls, vec![2]);
}

#[test]
fn an_answer_before_90_s_clears_the_stall_clock() {
    let (mut n, mut rng) = pair();
    let b_key = n[1].key;
    run_unanswered(&mut n, &mut rng, 0, 60_000, |t| t % 13_000 == 0);
    // B is reachable again at 60 s.
    let p = packet(n[0].addr, n[1].addr, b"x");
    let mut t = 60_000;
    while t < 70_000 {
        send(&mut n[0], &b_key, &p, t);
        settle(&mut n, t, &mut rng, &[]);
        t += 1_000;
    }
    assert!(n[0].s.is_connected(&b_key, t));
    // Lost again: the clock starts over, so nothing at 90 s from the start.
    run_unanswered(&mut n, &mut rng, 70_000, 150_000, |t| t % 13_000 == 0);
    assert!(n[0].stalls.is_empty());
}

#[test]
fn a_failing_rekey_stalls_90_s_after_its_first_initiation() {
    // A session, then everything lost both ways while a packet goes every
    // 13 s. The old session stays usable until 180 s after its handshake;
    // the stall must count from the first unanswered rekey, not from then.
    let (mut n, mut rng) = pair();
    let b_key = n[1].key;
    let p = packet(n[0].addr, n[1].addr, b"x");
    send(&mut n[0], &b_key, &p, 0);
    settle(&mut n, 0, &mut rng, &[]);
    assert!(n[0].s.is_connected(&b_key, 0));
    let established = n[0].s.counts.handshakes_sent;
    let mut first_try = None;
    let mut stalled_at = Vec::new();
    let mut t = 1_000;
    while t < 400_000 {
        if t % 13_000 == 0 {
            send(&mut n[0], &b_key, &p, t);
        }
        settle(&mut n, t, &mut rng, &[1, 2]);
        if first_try.is_none() && n[0].s.counts.handshakes_sent > established {
            first_try = Some(t);
        }
        if n[0].stalls.len() > stalled_at.len() {
            stalled_at.push(t);
        }
        t += 1_000;
    }
    let first_try = first_try.expect("a rekey was tried");
    assert!(
        first_try < 180_000,
        "the rekey starts before the old session expires"
    );
    assert_eq!(
        stalled_at,
        vec![first_try + 90_000, first_try + 180_000, first_try + 270_000],
        "from the first unanswered rekey, then every 90 s"
    );
}
