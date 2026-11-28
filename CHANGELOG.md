# Changelog

All notable changes are listed here. The project follows [Semantic Versioning](https://semver.org/); while the
version is below 1.0, a minor release may include breaking changes, and they are marked **Breaking**.

## [Unreleased]

## [0.1.0] - 2026-11-28

First release.

- `Sessions<E, PEERS, OUT>`: WireGuard peers reached at `E`, with handshakes only for peers in use (traffic in the
  last 10 s), no held packets, allowed-IP checks (IPv4/IPv6 prefixes or any), stall reports and `next_deadline()`.
- `staged::Staged<E, BYTES, ITEMS>`: holds a call's `Out::Send` messages so a shell can send them afterwards, waiting
  for room; `worst_items(peers)` and `worst_bytes(peers, out)` size it for the worst burst.
- `tai64n(unix_secs, nanos)`: the handshake timestamp's encoding.
- Two `wg-session` ends with traffic both ways keep their session: only a session's initiator rekeys it on time, and
  the end with the larger key holds back 2.5 s when both start at once (crossed handshakes cancel out in wirefeather).
- Feature `testing`: `wg_session::testing`, with a deterministic `TestRng`, keys from a seed, timestamps, and `Sessions`
  nodes that pass messages by hand (`pair`, `settle`).
