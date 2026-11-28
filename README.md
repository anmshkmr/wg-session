# wg-session

Sessions on demand for plain [WireGuard](https://www.wireguard.com), on top of
[wirefeather](https://crates.io/crates/wirefeather): `no_std`, allocation-free
and sans-I/O.

wirefeather is a WireGuard protocol core (handshakes, encryption, replay
protection, WireGuard's timers). It deliberately leaves two decisions to its
caller: **when to start handshakes with a peer**, and **where each peer is**.
`wg-session` makes the first one the way a device that talks to a few of its
peers wants it, and takes the second as a type parameter:

- **Handshakes only with peers in use.** A peer is in use while it has traffic
  (a packet we tried to send it, or one it sent us) in the last 10 s. Only then
  are handshakes started and sessions rekeyed; an idle session lapses, and the
  next packet starts a new one. Peers can always start a handshake with us.
- **Both ends can be `wg-session`.** Only the end that started a session rekeys
  it on time (as in WireGuard), and the end with the larger key holds back 2.5 s
  when both start at once, so their handshakes don't cross and cancel out.
- **No held packets.** A packet for a peer without a session is refused
  (`Sent::NoSession`) and starts the handshake; the application's own retry
  carries the data. No packet buffers to size.
- **Allowed IPs.** A decrypted packet is delivered only if its source address is
  in the peer's range: an IPv4 or IPv6 prefix, or any address for a peer that
  routes for others.
- **Stall reports.** A peer that hasn't answered a handshake for 90 s is reported,
  and again every 90 s while it stays unanswered, so the application can look it
  up again (and retry). The 90 s count from the first unanswered initiation, even
  through gaps in traffic or a failing rekey.
- **Your endpoints.** `Sessions<E, PEERS, OUT>` is generic over `E`, however you
  reach a peer: a UDP socket address, a node ID on a serial link, a relay.

It never touches a socket, clock or random number generator: you pass the time,
a growing TAI64N timestamp and randomness in, and get what to send and deliver
back through a callback. `next_deadline()` says when to call `poll()` next, so
an async task can sleep until then.

Also in the crate:

- **`staged::Staged`** holds the messages one call emits (up to `1 + 2 × PEERS`)
  so an async shell can send them afterwards, waiting for room for each, instead
  of dropping what a non-blocking socket won't queue.
- **`tai64n(unix_secs, nanos)`** encodes the handshake timestamp. Making it keep
  growing across restarts (a flash counter, a boot count) stays yours.
- **Feature `testing`**: `wg_session::testing`, deterministic randomness, keys
  from a seed, and `Sessions` nodes that pass messages to each other by hand,
  for tests with real handshakes.

```rust
use wg_session::{Allowed, Out, Sent, Sessions, message_len};

// Up to 4 peers reached at a u16 "endpoint", for a 1280-byte MTU.
let mut sessions: Sessions<u16, 4, { message_len(1280) }> = Sessions::new(my_private_key);
sessions.set_peer(peer_public_key, None, 7, Allowed::v6_host(peer_address))?;

// An IP packet from your stack:
match sessions.send(&peer_public_key, &packet, now_ms, |out| handle(out)) {
    Sent::Sent => {}
    Sent::NoSession => {} // a handshake starts on the next poll; retry the packet later
    _ => {}
}

// A message from the network, and the timers:
sessions.receive(7, &message, now_ms, &mut rng, |out| handle(out));
sessions.poll(now_ms, &tai64n_timestamp, &mut rng, |out| handle(out));

fn handle(out: Out<u16>) {
    match out {
        Out::Send { to, data } => { /* send `data` to endpoint `to` */ }
        Out::Deliver { from, packet } => { /* hand `packet` to the IP stack */ }
        Out::Stalled { at, key } => { /* look the peer up again */ }
    }
}
```

## Relation to other crates

- **wirefeather** is the protocol core this builds on; it implements no session
  policy, by design.
- **tailfeather** (same authors as wirefeather) has the same on-demand policy
  inside a full Tailscale-compatible node (control plane, DERP, NAT traversal).
  `wg-session` is the same idea for plain WireGuard, without a coordination
  server.

## Status

Experimental, used on microcontrollers (RP2040, ESP32-C3) in the author's
projects. Not an audited VPN product. The handshake timestamp is yours to keep
growing across restarts (WireGuard peers reject older ones): a flash counter, or
a boot count in the top bits, works.

## License

[MIT](LICENSE).
