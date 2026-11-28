//! Two or three `Sessions` talking directly: real WireGuard handshakes and
//! encryption (wirefeather), messages carried by hand (`wg_session::testing`).

use wg_session::testing::{self, TestRng, settle};
use wg_session::{Allowed, Key, Sent, message_len};

const MTU: usize = 1280;
type Node = testing::Node<4, { message_len(MTU) }>;

fn node(at: u8) -> Node {
    Node::new(at)
}

fn introduce(a: &mut Node, b: &Node) {
    a.introduce(b);
}

fn packet(src: [u8; 16], dst: [u8; 16], payload: &[u8]) -> Vec<u8> {
    testing::ipv6_packet(src, dst, payload)
}

fn send(n: &mut Node, to: &Key, p: &[u8], now_ms: u64) -> Sent {
    n.send(to, p, now_ms)
}

fn pair() -> (Vec<Node>, TestRng) {
    testing::pair()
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
    c.poll(0, &mut rng);
    for (_, msg) in c.outbox.drain(..) {
        n[1].receive(3, &msg, 0, &mut rng);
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

/// Both ends wg-session, delivered in lock step (100 ms steps). Each end
/// sends a packet a second in its own phase (`None`: never). Returns the
/// steps with no session outside the start, an outage and the retry after
/// it, and the handshakes each end sent.
fn both_ends(
    a: Option<u64>,
    b: Option<u64>,
    outage: Option<(u64, u64)>,
    until: u64,
) -> (u32, (u32, u32)) {
    let (mut n, mut rng) = pair();
    let (a_key, b_key) = (n[0].key, n[1].key);
    let ab = packet(n[0].addr, n[1].addr, b"a");
    let ba = packet(n[1].addr, n[0].addr, b"b");
    let mut down = 0;
    for t in (0..until).step_by(100) {
        let phase = Some(t / 100 % 10);
        if phase == a {
            send(&mut n[0], &b_key, &ab, t);
        }
        if phase == b {
            send(&mut n[1], &a_key, &ba, t);
        }
        let lost: &[u8] = match outage {
            Some((s, e)) if (s..e).contains(&t) => &[1, 2],
            _ => &[],
        };
        settle(&mut n, t, &mut rng, lost);
        // A start held back 2.5 s, then 5 s of retry after an outage.
        let excused = t < 4_000 || outage.is_some_and(|(s, e)| (s..e + 6_000).contains(&t));
        let up = n[0].s.is_connected(&b_key, t) || n[1].s.is_connected(&a_key, t);
        if !up && !excused {
            down += 1;
        }
    }
    let hs = (n[0].s.counts.handshakes_sent, n[1].s.counts.handshakes_sent);
    (down, hs)
}

#[test]
fn two_ends_with_traffic_rekey_once_not_crossing() {
    // Both send, in the same step. Before: both rekeyed at 120 s, the
    // handshakes crossed and cancelled out, and from 180 s nothing worked.
    let (down, (a, b)) = both_ends(Some(0), Some(0), None, 600_000);
    assert_eq!(down, 0, "a session all along");
    assert_eq!(
        a + b,
        5,
        "one handshake at the start and one per 2 min: {a} + {b}"
    );
}

#[test]
fn two_ends_keep_a_session_however_their_traffic_falls() {
    let mut bad = Vec::new();
    for a in [None, Some(0), Some(3)] {
        for b in [None, Some(0), Some(3), Some(7)] {
            if a.is_none() && b.is_none() {
                continue;
            }
            for outage in [
                None,
                Some((30_000, 130_000)),
                Some((100_000, 400_000)),
                Some((200_000, 205_000)),
            ] {
                let (down, (ha, hb)) = both_ends(a, b, outage, 800_000);
                // During an outage, retries every 5 s from each end that
                // wants a session (both, once the old one has expired).
                let budget = 12 + outage.map_or(0, |(s, e)| 2 * (e - s) / 5_000) as u32;
                if down > 0 || ha + hb > budget {
                    bad.push((a, b, outage, down, (ha, hb)));
                }
            }
        }
    }
    assert!(bad.is_empty(), "{bad:?}");
}
