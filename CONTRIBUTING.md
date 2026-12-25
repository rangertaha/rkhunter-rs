# Contributing

Thanks for taking a look. Bug reports and small focused pull requests are welcome.

## Build and test

```bash
make build        # cargo build --release
make test         # unit, fixture and e2e tests
make e2e          # end-to-end tests on this host, unprivileged
make cov          # line coverage (needs cargo-llvm-cov)
make check        # everything CI runs
```

The unit and fixture tests build small system images in temporary
directories and run the checks on them with `--root`. The e2e tests run the
binary on the host as the current user: they start a child process and open
loopback sockets and expect the hidden process and port checks not to report
them. They need no root and no network. The hardening results of a full run
depend on the host, so the e2e tests do not assert them.

Try it on a demo image:

```bash
cargo run --example fixture -- /tmp/image clean
cargo run -- baseline --root /tmp/image --state /tmp/image.json
cargo run --example fixture -- /tmp/image plant
cargo run -- check --root /tmp/image --state /tmp/image.json
```

## Rules for checks

* Read only. A check never writes to the audited system; only `baseline`
  writes, and only its state file. Tests use `--state` in a temporary
  directory.
* Nothing leaves the host. Port probes bind on 127.0.0.1 and ::1 and close
  the socket; no check listens, connects or sends.
* Work unprivileged. When a file or process cannot be read, skip with the
  reason, or say in the message how much was not readable.
* Every check gets a unit test on a fixture tree, for both the OK and the
  Warning case.

## Clean-room rule

rkhunter, chkrootkit, unhide and lynis are GPL. Do not copy or translate
their code, signature databases or test lists. New entries in
data/rootkits.toml need a public source (vendor research, an advisory, or
the malware's own repository) that names the path or module; add the row to
data/README.md as well.

## Code style

Run these before opening a pull request:

```bash
cargo fmt
cargo clippy --all-targets -- -D warnings
```

Keep pull requests small and focused on one change. Update CHANGELOG.md when the
change is user-facing.

## Releases

1. Bump `version` in `Cargo.toml` and add a section to `CHANGELOG.md`.
2. Commit.
3. Tag `vX.Y.Z` (matching the Cargo.toml version) and push the tag.
4. Start the release: `gh workflow run release.yml --ref vX.Y.Z`

The release workflow builds the `.deb`, `.rpm` and a
static tarball and attaches them to a GitHub Release.

## Code of conduct

This project follows the [Code of Conduct](CODE_OF_CONDUCT.md).
