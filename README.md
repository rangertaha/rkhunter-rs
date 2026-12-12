# rkhunter-rs

A Rust rewrite of rkhunter, chkrootkit, unhide and the host checks in lynis. Audits a Linux host for rootkits, tampering and weak settings.

This is a placeholder. Nothing works yet.

## Build

```
cargo build --release
```

## TODO

* File hash and permission baseline checks
* Hidden process and port detection (unhide style)
* Known rootkit file and module checks
* Hardening checks (ssh, sudo, kernel params)
* JSON output for automation
