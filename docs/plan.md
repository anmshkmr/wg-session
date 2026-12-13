# Plan

Current state, newest first. Update it when work starts, stops or waits.

## Now

- Nothing in flight. 0.1.0 is released (crates.io, tag `v0.1.0`).

## Waiting

- **Owner:** decide on RUSTSEC-2026-0620 (curve25519-dalek, AVX-512 backend).
  `cargo deny` fails on it, so `scripts/check` and GitHub CI's deny job fail.
  It looks inapplicable (the backend is chosen only on nightly on an AVX-512
  CPU, and x25519's x-only multiplication is unaffected), and no fixed version
  exists yet. Options: ignore it in `deny.toml` with that reason, or wait for
  a fixed curve25519-dalek through wirefeather.
- **RP2040 ring:** its boards run the path build of the same code as 0.1.0;
  the crates.io build goes on with its next firmware flash.

## Next (not started)

- Nothing queued. Ideas only, ask the owner first: a fix release once
  wirefeather moves to a fixed curve25519-dalek.
