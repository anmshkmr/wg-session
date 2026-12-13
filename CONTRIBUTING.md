# Contributing

Issues and pull requests are welcome. For anything larger than a small fix, please open an issue first so we can
agree on the approach.

## Development

```sh
cargo fmt --all
cargo clippy --all-targets -- -D warnings
cargo test
cargo build --target thumbv6m-none-eabi          # no_std check (Cortex-M0+)
cargo build --target riscv32imc-unknown-none-elf # no_std check (RISC-V)
```

Or run everything CI runs: `scripts/check`.

The tests run two or three `Sessions` against each other with real WireGuard handshakes and encryption; no
network or hardware is needed.

## Pull requests

- Keep each pull request to one change, with tests for new behavior.
- Keep the crate `no_std`, allocation-free and sans-I/O: no sockets, clocks or randomness of its own.
- CI must pass (format, clippy, tests, the minimum Rust version, no_std builds, licenses).
- Add a line to the `Unreleased` section of `CHANGELOG.md` for anything a user would notice.

By contributing, you agree that your contributions are licensed under the [MIT License](LICENSE).
