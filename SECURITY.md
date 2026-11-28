# Security policy

wg-session decides which WireGuard packets are delivered and when sessions are made, so please report security
problems privately.

## Reporting a vulnerability

Use GitHub's private vulnerability reporting: on the repository's **Security** tab, choose **Report a
vulnerability**. Please don't open a public issue, pull request or discussion for it.

Include what you found, how to reproduce it, and the version affected. You should get an answer within a week.
Fixes are released as a new version and announced in a GitHub Security Advisory.

## Supported versions

Only the latest release gets security fixes.

## Scope

In scope: this crate's own logic (session policy, allowed-IP checks, peer bookkeeping). Problems in the WireGuard
protocol core belong to [wirefeather](https://crates.io/crates/wirefeather), though a heads-up here is welcome if
wg-session is affected.
