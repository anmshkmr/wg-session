# Decisions

What was decided, and why. Each came from the owner or from a bug seen on
the boards; the tests in `tests/sessions.rs` hold most of them in place.

## Session policy

- **Sessions on demand.** A peer is in use for 10 s after traffic either way
  (`IN_USE_FOR_MS`). Only then are handshakes started and sessions rekeyed;
  idle sessions lapse. Devices talk to few peers, now and then.
- **No held packets.** A packet without a session is refused
  (`Sent::NoSession`) and starts a handshake; the application retries. No
  buffers to size, nothing stale delivered late.
- **Allowed IPs check the source only.** Routing (the destination) is the
  caller's, through which peer it sends to.

## Stall reports

- **The clock starts at the first unanswered initiation and stops only when
  the peer answers** (a response, or a packet from it). Not when
  `is_connected` is true: during a failing rekey the old session is still
  up, and clearing on it delayed the report to ~151 s instead of 90 s.
- **After a long idle (≥ 90 s without traffic) the clock starts afresh.** With
  `>` a single try followed by silence was reported as stalled.
- **Reports repeat every 90 s while unanswered**, instead of once until the
  next `set_peer`: the RP2040 ring calls `set_peer` on every view change, so
  a once-only report could be re-armed or lost.

## Two wg-session ends

wirefeather cancels crossed initiations (responding clears our own pending
handshake) and has no retry jitter, so two ends with traffic both ways could
rekey at once forever and never keep a session (seen on the RP2040 ring).

- **Only the session's initiator rekeys it on time**, as in WireGuard (Linux
  checks `i_am_the_initiator`). The responder starts a handshake only when it
  has no session.
- **When both start at once, the end with the larger public key holds back
  2.5 s** (half of `REKEY_TIMEOUT`), so one initiation lands first.

## Shell support

- **`staged::Staged`** holds one call's sends so an async shell can wait for
  room after the call. One event plus the poll after it emit at most
  `1 + 2 × PEERS` messages, and only one is a full data message.
- **`tai64n()` only encodes.** Keeping the timestamp growing across restarts
  is the caller's (a flash counter, a boot count in the top bits).

## Process (owner)

- Public on GitHub; commits go straight to `main` (no PRs for the owner's own
  work); author is the owner's GitHub noreply address.
- A standard crates.io crate. **Publish only after the build has run cleanly
  on the boards.** 0.1.0 went out after a 41-minute clean ESP32 run.
- Also mirrored to the owner's private Forgejo (remote `forgejo`, when set up
  on the machine): every push to GitHub goes there too, tags included.
