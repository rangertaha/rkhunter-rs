# rkhunter-rs

[![Build](https://github.com/rangertaha/rkhunter-rs/actions/workflows/release.yml/badge.svg)](https://github.com/rangertaha/rkhunter-rs/actions/workflows/release.yml)
[![Coverage](https://img.shields.io/endpoint?url=https://rangertaha.github.io/rkhunter-rs/coverage.json)](https://rangertaha.github.io/rkhunter-rs/)
[![Release](https://img.shields.io/github/v/release/rangertaha/rkhunter-rs)](https://github.com/rangertaha/rkhunter-rs/releases/latest)
[![crates.io](https://img.shields.io/crates/v/rkhunter-rs.svg)](https://crates.io/crates/rkhunter-rs)
[![Docs](https://img.shields.io/badge/docs-site-blue.svg)](https://rangertaha.github.io/rkhunter-rs/)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Rust 1.88+](https://img.shields.io/badge/rust-1.88%2B-orange.svg)](https://www.rust-lang.org)
[![Dependencies](https://deps.rs/repo/github/rangertaha/rkhunter-rs/status.svg)](https://deps.rs/repo/github/rangertaha/rkhunter-rs)
[![Downloads](https://img.shields.io/github/downloads/rangertaha/rkhunter-rs/total)](https://github.com/rangertaha/rkhunter-rs/releases)
[![Stars](https://img.shields.io/github/stars/rangertaha/rkhunter-rs)](https://github.com/rangertaha/rkhunter-rs/stargazers)

Audits a Linux host for rootkits, tampering and weak settings. It covers
the ground of rkhunter, chkrootkit, unhide and the host checks in lynis in
one static binary: 65 checks, each with an id, a category, a severity, a
result (OK, Warning or Skipped with the reason) and the fix.

* A baseline of SHA-256, mode, owner, size, mtime and inode of the critical
  system tools and config files, and of every SUID/SGID file, compared on
  each run; `dpkg --verify` or `rpm -Va` on request
* Processes hidden from /proc (kill, getpriority, getpgid, getsid and
  sched_getaffinity probes over the whole PID range, and ps against /proc),
  ports hidden from /proc/net and sock_diag (bind probes on 127.0.0.1 and
  ::1), and kernel modules hidden from /proc/modules
* Files, directories and kernel modules of known rootkits from a list with
  a public source for every entry ([data/README.md](data/README.md))
* Files in /dev, dot names in system directories, world-writable files,
  /etc/ld.so.preload and LD_PRELOAD, kernel taint, modules loaded from
  outside /lib/modules, promiscuous interfaces, deleted or memfd
  executables, and cron jobs, units and rc files that changed recently or
  pipe downloads into a shell
* sshd settings (`sshd -T` or sshd_config with its includes), sudoers,
  21 kernel parameters, /etc/passwd and /etc/shadow permissions, UID 0 and
  empty passwords, home directories, the umask and core dumps
* `--root DIR` audits a mounted image or chroot; `--json` and
  `--report-file` for automation; exit status 1 when anything warned

![rkhunter-rs checking an image with planted rootkit files](docs/images/check.png)

## Requirements

* Linux with /proc and /sys
* [Rust](https://www.rust-lang.org/tools/install) 1.88 or newer (edition 2024) to build it

It works unprivileged and skips what it cannot read, with the reason:
/etc/shadow, /etc/sudoers and the environment, executable and memory maps
of other users' processes need root. Run it as root for the full picture.
It only reads the system; the `baseline` subcommand writes its state file
and nothing else. The port probes bind sockets on loopback and close them;
nothing is sent over the network.

## Installation

Download the `.deb`, `.rpm` or tarball for x86_64 or aarch64 from the
[Releases](https://github.com/rangertaha/rkhunter-rs/releases) page. All of
them hold a static binary, so they install on any distribution release.

```bash
sudo dpkg -i rkhunter-rs_0.1.0-1_amd64.deb      # or _arm64.deb
# or
sudo rpm -i rkhunter-rs-0.1.0-1.x86_64.rpm      # or .aarch64.rpm
```

The packages install the default config as /etc/rkhunter-rs/config.toml and
a systemd service and timer and a cron entry under
/usr/share/doc/rkhunter-rs/examples. Neither is enabled.

From crates.io:

```bash
cargo install rkhunter-rs
```

From source:

```bash
git clone https://github.com/rangertaha/rkhunter-rs
cd rkhunter-rs
cargo build --release
```

## Usage

```
rkhunter-rs [--root DIR] [--config FILE] [--state FILE] [--no-colour] <COMMAND>

Commands:
  check        Run the checks
  baseline     Record hashes and attributes of system files and the SUID/SGID inventory
  list-checks  List the checks with their category and severity
```

Record a baseline once, on a system you trust, then check against it:

```bash
sudo rkhunter-rs baseline
sudo rkhunter-rs check
```

The examples below run against a test image built with
`cargo run --example fixture -- /tmp/image clean`, baselined, and then given
planted rootkit files and weak settings with `fixture /tmp/image plant`.

```
$ rkhunter-rs baseline --root /tmp/image --state /tmp/image.json
Recorded 23 files and 1 SUID/SGID files in /tmp/image.json
```

A category at a time:

```
$ rkhunter-rs check --root /tmp/image --state /tmp/image.json --category kernel
rkhunter-rs 0.1.0 checking /tmp/image (--root), unprivileged

Kernel parameters
  Kernel pointers are hidden from users (kernel.kptr_restrict)                  [ Warning ]
      kernel.kptr_restrict = 0 (configured), want >= 1
      Fix: Set kernel.kptr_restrict = 1 (or 2) in /etc/sysctl.d/ and run sysctl --system.
  The kernel log is readable by root only (kernel.dmesg_restrict)               [ OK ]
  Full address space layout randomisation (kernel.randomize_va_space)           [ Warning ]
      kernel.randomize_va_space = 0 (configured), want 2
      Fix: Set kernel.randomize_va_space = 2.
  Processes can only ptrace their own children (kernel.yama.ptrace_scope)       [ OK ]
  ...
  Ports below 1024 need privileges (net.ipv4.ip_unprivileged_port_start)        [ OK ]

Summary
  Checks run:    21
  OK:            19
  Warnings:       2
  Skipped:        0
  Time:           0.0 s

  Warnings:
    [medium] sysctl-kptr-restrict  Kernel pointers are hidden from users (kernel.kptr_restrict)
    [high]   sysctl-aslr           Full address space layout randomisation (kernel.randomize_va_space)
```

In an image without /proc the kernel parameters come from /etc/sysctl.conf
and the sysctl.d directories, marked `(configured)`; on the running system
they are read from /proc/sys.

Only the warnings, for cron and scripts:

![rkhunter-rs --quiet listing ssh, sudo and kernel warnings](docs/images/hardening.png)

Single checks by id, as JSON:

```
$ rkhunter-rs check --root /tmp/image --state /tmp/image.json --only uid0,sysctl-aslr --json
{
  "tool": "rkhunter-rs",
  "version": "0.1.0",
  "schema": 1,
  "root": "/tmp/image",
  "started": "2026-12-15T16:49:45Z",
  "duration_ms": 0,
  "privileged": false,
  "summary": {
    "total": 2,
    "ok": 0,
    "warning": 2,
    "skipped": 0
  },
  "results": [
    {
      "id": "sysctl-aslr",
      "category": "kernel",
      "severity": "high",
      "description": "Full address space layout randomisation (kernel.randomize_va_space)",
      "status": "warning",
      "message": "kernel.randomize_va_space = 0 (configured), want 2",
      "details": [],
      "remediation": "Set kernel.randomize_va_space = 2."
    },
    {
      "id": "uid0",
      ...
```

The JSON keys and their order are fixed for `schema` 1 and covered by a
test. `--report-file FILE` writes the same JSON while the text report goes
to the terminal.

Options of `check`:

| Option | |
|---|---|
| `--category X,Y` | only these categories: baseline, hidden, rootkit, system, ssh, sudo, kernel, accounts |
| `--only ID,..` | only these checks (also runs checks that are off by default) |
| `--skip ID,..` | leave these checks out |
| `--json` | the full report as JSON on stdout |
| `--report-file FILE` | also write the JSON report to FILE |
| `-q`, `--quiet` | print only warnings |
| `-v`, `--verbose` | details of every check, not only of warnings |
| `--all-ports` | probe ports below net.ipv4.ip_unprivileged_port_start too (root only) |
| `--no-colour` | no colours (also with NO_COLOR set or when stdout is not a terminal) |

The exit status is 0 when no check warned, 1 when at least one did, and 2
on errors (bad arguments, an unreadable config, a state or report file that
could not be written).

`--root DIR` reads every file under DIR, resolving links inside it, so an
absolute link in the image never points at the host. The hidden process and
port checks are skipped there. The checks that read /proc and /sys (taint,
modules, deleted executables, interfaces) use DIR/proc and DIR/sys when
they exist and are skipped otherwise.

## Checks

`rkhunter-rs list-checks` prints this list; `--json` adds the fix for each.

| Check | Category | Severity | Looks at |
|---|---|---|---|
| baseline-files | baseline | high | hash, mode, owner, size, mtime and inode of the critical tools and config files against the baseline |
| package-verify | baseline | high | `dpkg --verify` or `rpm -Va`; off by default (slow), run with `--only` or `check.enable` |
| hidden-procs | hidden | high | PIDs that answer kill(0), getpriority, getpgid, getsid or sched_getaffinity but are not in /proc |
| hidden-procs-ps | hidden | high | processes in /proc that `ps -e` leaves out |
| hidden-ports | hidden | high | TCP and UDP ports that cannot be bound on 127.0.0.1 or ::1 but are in neither /proc/net nor sock_diag, and ports one of the two hides |
| hidden-modules | hidden | high | modules in /sys/module missing from /proc/modules, and the reverse |
| rootkit-files | rootkit | high | files and directories from data/rootkits.toml |
| rootkit-modules | rootkit | high | known rootkit modules loaded or installed under /lib/modules |
| dev-files | system | medium | regular files in /dev (outside /dev/shm, /dev/mqueue) |
| hidden-files | system | medium | dot names in /, /usr, /lib, /etc, /dev, /var, /boot and the bin directories |
| world-writable | system | high | world-writable files and non-sticky directories in bin, lib, /etc and /boot |
| suid-files | system | high | SUID/SGID files against the baseline; root-owned ones in /tmp, /var/tmp, /dev/shm |
| ld-preload | system | high | /etc/ld.so.preload and LD_PRELOAD in process environments |
| kernel-taint | system | medium | forced, out-of-tree or unsigned module taint |
| unknown-modules | system | high | loaded modules without a file under /lib/modules/$(uname -r) |
| promisc | system | medium | interfaces with IFF_PROMISC |
| deleted-exe | system | medium | processes running a deleted program or one in /tmp, /var/tmp, /dev/shm |
| deleted-maps | system | medium | executable memfd mappings and deleted files outside system paths |
| startup-recent | system | low | cron, systemd units, init scripts, rc and profile files changed in the last 7 days |
| startup-content | system | high | the same files piping downloads or base64 into a shell, /dev/tcp, netcat -e |
| ssh-root-login | ssh | high | PermitRootLogin yes |
| ssh-password-auth | ssh | medium | PasswordAuthentication yes |
| ssh-empty-passwords | ssh | high | PermitEmptyPasswords yes |
| ssh-protocol | ssh | high | Protocol 1 |
| ssh-x11-forwarding | ssh | low | X11Forwarding yes |
| ssh-hostbased | ssh | medium | HostbasedAuthentication yes |
| ssh-ignore-rhosts | ssh | medium | IgnoreRhosts no |
| ssh-user-environment | ssh | medium | PermitUserEnvironment other than no |
| ssh-max-auth-tries | ssh | low | MaxAuthTries above 6 |
| ssh-config-perms | ssh | high | owner and mode of sshd_config and the host keys |
| sudo-nopasswd-all | sudo | high | NOPASSWD rules for ALL, directly or through a Cmnd_Alias |
| sudo-authenticate | sudo | high | Defaults !authenticate |
| sudo-env | sudo | medium | !env_reset, LD_PRELOAD and similar in env_keep |
| sudo-perms | sudo | high | owner and mode of /etc/sudoers and /etc/sudoers.d |
| sysctl-kptr-restrict | kernel | medium | kernel.kptr_restrict >= 1 |
| sysctl-dmesg-restrict | kernel | low | kernel.dmesg_restrict = 1 |
| sysctl-aslr | kernel | high | kernel.randomize_va_space = 2 |
| sysctl-ptrace-scope | kernel | medium | kernel.yama.ptrace_scope >= 1 |
| sysctl-userns | kernel | low | kernel.unprivileged_userns_clone = 0 |
| sysctl-bpf | kernel | medium | kernel.unprivileged_bpf_disabled >= 1 |
| sysctl-perf-event | kernel | low | kernel.perf_event_paranoid >= 2 |
| sysctl-suid-dumpable | kernel | medium | fs.suid_dumpable = 0 |
| sysctl-protected-symlinks | kernel | medium | fs.protected_symlinks = 1 |
| sysctl-protected-hardlinks | kernel | medium | fs.protected_hardlinks = 1 |
| sysctl-protected-fifos | kernel | low | fs.protected_fifos >= 1 |
| sysctl-protected-regular | kernel | low | fs.protected_regular >= 1 |
| sysctl-rp-filter | kernel | low | net.ipv4.conf.{all,default}.rp_filter 1 or 2 |
| sysctl-accept-redirects | kernel | medium | net.ipv4.conf.{all,default}.accept_redirects = 0 |
| sysctl-accept-redirects6 | kernel | medium | net.ipv6.conf.{all,default}.accept_redirects = 0 |
| sysctl-send-redirects | kernel | low | net.ipv4.conf.{all,default}.send_redirects = 0 |
| sysctl-source-route | kernel | medium | net.ipv4.conf.{all,default}.accept_source_route = 0 |
| sysctl-syncookies | kernel | medium | net.ipv4.tcp_syncookies >= 1 |
| sysctl-log-martians | kernel | low | net.ipv4.conf.all.log_martians = 1 |
| sysctl-icmp-broadcast | kernel | low | net.ipv4.icmp_echo_ignore_broadcasts = 1 |
| sysctl-unprivileged-ports | kernel | medium | net.ipv4.ip_unprivileged_port_start >= 1024 |
| perm-passwd | accounts | high | /etc/passwd owned by root, not group or world writable |
| perm-group | accounts | high | /etc/group, the same |
| perm-shadow | accounts | high | /etc/shadow owned by root (group root or shadow), no access for others |
| perm-gshadow | accounts | medium | /etc/gshadow, the same |
| home-dirs | accounts | medium | home directories of login users writable by others or owned by someone else |
| uid0 | accounts | high | accounts other than root with UID 0 |
| dup-uid | accounts | medium | accounts sharing a UID |
| empty-passwords | accounts | high | empty password fields in /etc/shadow and /etc/passwd |
| umask | accounts | low | umask in /etc/login.defs, /etc/profile and the shell rc files |
| core-dumps | accounts | low | `* hard core 0` in limits.conf or Storage=none for systemd-coredump |

## Configuration

/etc/rkhunter-rs/config.toml (or `--config FILE`); every key is optional and
the shipped file lists the defaults. A missing default file means the
defaults; a file named with `--config` must exist.

```toml
[check]
skip = ["sysctl-userns"]          # never run these
enable = ["package-verify"]       # run checks that are off by default

[baseline]
state = "/var/lib/rkhunter-rs/baseline.json"
files = ["/etc/nginx/nginx.conf"] # extra files to record
dirs = ["/opt/app/bin"]           # extra directories (their files)
exclude = ["/etc/hosts"]          # paths or * patterns left out

[hidden]
max_pid = 0                       # 0 probes up to kernel.pid_max
allow_ports = []

[system]
recent_days = 7
allow_paths = ["/etc/.git*"]      # accepted by dev-files, hidden-files, world-writable
allow_memfd = []                  # memfd names allowed by deleted-maps
allow_preload = []                # LD_PRELOAD values allowed by ld-preload
allow_taint = "OE"                # taint letters not reported (DKMS drivers)

[ssh]
max_auth_tries = 6
use_sshd = true                   # read `sshd -T` when running as root

[kernel]
ignore = ["kernel.unprivileged_userns_clone"]
```

For daily runs copy the examples from /usr/share/doc/rkhunter-rs/examples:
the systemd unit and timer run `check --quiet --report-file
/var/log/rkhunter-rs/report.json` and fail when a check warns, so the run
shows in `systemctl --failed`; the cron entry mails the warnings.

## Compared with rkhunter, chkrootkit, unhide and lynis

None of the four was installed where rkhunter-rs was written, and all four
are GPL, so there is no side-by-side comparison script. rkhunter-rs was
written from their documented behaviour and public research, not from their
code or data. What each category covers, compared with the original:

| Area | Original | rkhunter-rs |
|---|---|---|
| File properties | rkhunter `--propupd` hashes a list of tools and checks attributes | `baseline` records SHA-256, mode, owner, size, mtime, inode and link targets of a similar list plus config files; no immutable flag (lsattr) yet |
| Package verification | rkhunter can take hashes from the package manager | `package-verify` parses `dpkg --verify` and `rpm -Va` output |
| Known rootkits | rkhunter and chkrootkit carry long lists of files, many for rootkits from the 2000s, and chkrootkit looks for strings in replaced binaries | 15 entries from research and public repositories from 2008 to 2024, each with a source; no string signatures in binaries |
| Hidden processes | unhide compares /proc with syscall probes (procfs, sys, brute, reverse tests); chkrootkit's chkproc does a smaller version | five syscall probes over the whole PID range, a stat of /proc/PID for each PID that answers, and ps against /proc; no brute-force fork test |
| Hidden ports | unhide-tcp binds ports and compares with netstat or ss | binds on loopback and compares with both /proc/net and sock_diag, so a socket hidden from only one of them shows too |
| Hidden modules | chkrootkit's lkm test, rkhunter's module checks | /sys/module against /proc/modules, modules without a file, kernel taint |
| Sniffers | chkrootkit ifpromisc, rkhunter's promiscuous interface check | `promisc` from /sys/class/net; no packet capture process listing |
| Log tampering | chkrootkit chklastlog, chkwtmp, chkutmp | not covered |
| Startup persistence | rkhunter checks startup files for rootkit strings | `startup-recent` and `startup-content` over cron, systemd units, init scripts and profiles |
| SSH, sudo, kernel, accounts | lynis runs hundreds of tests across many more areas (PAM, firewall, boot loader, logging, services, packages) | the ssh, sudo, kernel and accounts categories: 10 sshd settings, 4 sudo checks, 21 kernel parameters and 10 account checks |
| Output | rkhunter's log and `--rwo`, lynis's report file | the same OK/Warning/Skipped sections, `--quiet`, a JSON report with a fixed schema, exit status 1 on warnings |

Where the originals do more is listed under TODO.

## Documentation

The docs site at https://rangertaha.github.io/rkhunter-rs/ is published by
the Pages workflow when a release is tagged. `rkhunter-rs --help` and the
man page in the packages list every option and check. See also
[data/README.md](data/README.md) for where the rootkit data comes from,
[CONTRIBUTING.md](CONTRIBUTING.md) and the [CHANGELOG](CHANGELOG.md).

## TODO

* The immutable and append-only flags (lsattr) in the baseline
* wtmp, utmp and lastlog tampering checks, as in chkrootkit
* More probes for hidden processes (sched_getparam, sched_getscheduler, sched_rr_get_interval) and a brute-force fork test
* The owning process of a hidden port
* Package verification of an image without dpkg or rpm (reading the md5sums and RPM headers directly)
* Loaded eBPF programs, for BPF backdoors
* Checking the libraries in /etc/ld.so.preload against the package manager
* PAM, firewall, boot loader and logging checks from lynis
