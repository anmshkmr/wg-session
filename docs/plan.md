# Plan

Current state, newest first. Update it when work starts, stops or waits.

## Now

- Nothing in flight. 0.1.0 is released (crates.io, tag `v0.1.0`).

## Waiting

- **Upstream:** RUSTSEC-2026-0620 (curve25519-dalek, AVX-512 backend) is
  ignored in `deny.toml` (owner, 2026-12-13): inapplicable here, no fixed
  version yet. Drop the ignore once wirefeather uses a fixed curve25519-dalek.
- **RP2040 ring:** its boards run the path build of the same code as 0.1.0;
  the crates.io build goes on with its next firmware flash.

## Next (not started)

- Nothing queued. Ideas only, ask the owner first: a release once
  wirefeather moves to a fixed curve25519-dalek, dropping the advisory ignore.
