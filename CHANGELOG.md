# Changelog

All notable changes to this project are kept here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and this project uses
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.0] - 2026-12-15

### Added

- `check`, `baseline` and `list-checks` subcommands, with `--root DIR` to
  audit a mounted image or chroot, `--config` and `--state`.
- 65 checks in eight categories, each with an id, category, severity,
  result (OK, Warning, or Skipped with the reason) and remediation.
- File baseline: SHA-256, mode, owner, size, mtime, inode and link target of
  the critical system tools and config files, and the SUID/SGID inventory,
  written to /var/lib/rkhunter-rs/baseline.json and compared by `check`.
  `package-verify` parses `dpkg --verify` and `rpm -Va` (off by default).
- Hidden processes (kill, getpriority, getpgid, getsid and
  sched_getaffinity probes over the PID range, and ps against /proc),
  hidden ports (bind probes on 127.0.0.1 and ::1 against /proc/net and
  sock_diag) and hidden kernel modules (/sys/module against /proc/modules).
- Known rootkit files, directories and kernel modules from
  data/rootkits.toml, with a public source for every entry.
- System checks: regular files in /dev, dot names in system directories,
  world-writable files, SUID/SGID files, /etc/ld.so.preload and LD_PRELOAD,
  kernel taint, modules without a file, promiscuous interfaces, deleted and
  memfd executables, and recently changed or suspicious startup files.
- Hardening checks: ten sshd settings (`sshd -T`, or sshd_config with its
  includes), sudoers rules and defaults, 21 kernel parameters (from
  /proc/sys, or the sysctl configuration in an image), passwd, group,
  shadow and gshadow permissions, home directories, UID 0, duplicate UIDs,
  empty passwords, the umask and core dumps.
- A readable report with [ OK ], [ Warning ] and [ Skipped ] per check and
  a summary, `--quiet`, `--verbose`, `--json` and `--report-file`. Exit
  status 0 without warnings, 1 with warnings, 2 on errors.
- /etc/rkhunter-rs/config.toml for skipped and extra checks, baseline
  files, allowed paths, memfd names, preloads and taint letters.
- Unit tests per check on fixture trees, baseline and JSON schema tests,
  and e2e tests on this host for the process and port checks.
- .deb, .rpm and tarballs for x86_64 and aarch64, all with a static musl
  binary, a man page, bash, zsh and fish completions, the default config
  and an example systemd service and timer and cron entry (not enabled).

[Unreleased]: https://github.com/rangertaha/rkhunter-rs/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/rangertaha/rkhunter-rs/releases/tag/v0.1.0
