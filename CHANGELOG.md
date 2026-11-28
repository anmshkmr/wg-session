# Changelog

All notable changes are listed here. The project follows [Semantic Versioning](https://semver.org/); while the
version is below 1.0, a minor release may include breaking changes, and they are marked **Breaking**.

## [Unreleased]

## [0.1.0] - unreleased

First release.

- `Sessions<E, PEERS, OUT>`: WireGuard peers reached at `E`, with handshakes only for peers in use (traffic in the
  last 10 s), no held packets, allowed-IP checks (IPv4/IPv6 prefixes or any), stall reports and `next_deadline()`.
