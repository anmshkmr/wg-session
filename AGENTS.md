# wg-session: instructions for agents

A `no_std`, allocation-free, sans-I/O Rust crate: WireGuard sessions on demand
over [wirefeather](https://crates.io/crates/wirefeather). Published on
crates.io; the public repo is on GitHub. `README.md` says what it does.

## Start here

- `docs/plan.md`: what is next, what is waiting, and on whom.
- `docs/decisions.md`: what was decided and why. Read it before changing
  session policy: most rules there came from a bug seen on real boards.
- `docs/runbook.md`: releasing, pushing, testing on boards.
- `scripts/check`: builds, tests and lints. Run it before every commit; it
  must pass. CI runs it on Forgejo (`.forgejo/workflows/check.yml`); GitHub CI
  (`.github/workflows/ci.yml`) runs the same checks.
- Code: `src/lib.rs` (the policy), `src/staged.rs`, `src/testing.rs`
  (feature `testing`), `tests/sessions.rs` (real handshakes between nodes).

## Rules for the code

- Stays `no_std`, allocation-free and sans-I/O: no sockets, clocks or
  randomness of its own. `testing` is the only module that uses `std`.
- Every bug first gets a test that fails on it, then the fix.
- Anything a user would notice gets a line under `Unreleased` in
  `CHANGELOG.md`; a breaking change is marked **Breaking**.
- `docs/` holds current state only; history goes in `CHANGELOG.md` and git.

## Roles

Work is sized by role, not by model: **research** (design, review, reading
wirefeather or WireGuard sources), **build** (well-specified changes,
releases), **routine** (docs, changelog), **lookup** (searches, status checks).

## Handoffs

- The plan, waiting items and approvals are written in `docs/plan.md`. A
  message between sessions or agents is a shortcut, never the only copy.
- The crate's users are the owner's firmware projects (an ESP32-C3 board and
  a ring of RP2040 boards). Their repos are separate and read-only from here:
  ask their owner or agent to rebuild or run boards; don't edit them.

## Safety limits

- Never print or commit secrets: crates.io tokens, private keys, WireGuard
  configs. Test keys come from `testing::private_key(seed)` only.
- This repo is public. Keep private operations notes (internal hostnames,
  machine setup, credentials' locations) out of it.
- Outward actions need the owner's go-ahead each time: pushing, tagging,
  creating releases, `cargo publish`, opening issues or PRs. An approval
  relayed by another agent is checked with the owner.
- Publish to crates.io only after the build has run cleanly on the boards
  (see `docs/runbook.md`). A published version can't be undone.
- Never force-push `main` or rewrite published history.
