# Runbook

## Check

`scripts/check` runs fmt, clippy, tests (default and no default features),
docs, the two `no_std` targets, MSRV 1.88 and `cargo deny`. The last two are
skipped with a note when the 1.88 toolchain or cargo-deny isn't installed.
It can't cover real boards or real networks: those are the release run below.

CI runs it on every push to `main`: GitHub on its own runners, Forgejo on the
owner's runner (label `host`), which picks jobs up only while it is running.
A push made while that runner is down waits in Forgejo's queue.

## Push (owner's go-ahead each time)

```sh
git push origin main
git push forgejo main      # if the forgejo remote exists
```

If HTTPS push to GitHub can't find credentials, use the `gh` login for this
command only: `git -c credential.helper= -c credential.helper='!gh auth git-credential' push origin main`.
Changing `.github/workflows/` needs the `workflow` scope (`gh auth refresh -s workflow`).

## Release

1. `scripts/check` passes; `CHANGELOG.md`: move `Unreleased` to the new
   version and date; bump `version` in `Cargo.toml`.
2. Have the downstream boards build against the local tree (a
   `[patch.crates-io]` path override in their workspace) and run. The bar for
   0.1.0: tens of minutes with sessions rekeying every ~2 min, no stall
   reports, no failed or dropped sends.
3. With the owner's go-ahead: `cargo publish --dry-run`, then
   `cargo publish`; tag `vX.Y.Z`, push the tag to both remotes, create the
   GitHub release from the changelog section.
4. Ask the downstream projects to move to the new version.
