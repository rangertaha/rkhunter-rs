//! Kernel parameters, from /proc/sys on the running system or from the
//! sysctl configuration files when auditing an image without /proc.

use std::collections::BTreeMap;
use std::fs;

use crate::check::{Category, Check, Outcome, Severity};
use crate::context::Context;
use crate::util;

#[derive(Clone, Copy)]
enum Want {
    Eq(i64),
    Ge(i64),
    OneOf(&'static [i64]),
}

impl Want {
    fn ok(self, v: i64) -> bool {
        match self {
            Want::Eq(x) => v == x,
            Want::Ge(x) => v >= x,
            Want::OneOf(xs) => xs.contains(&v),
        }
    }

    fn text(self) -> String {
        match self {
            Want::Eq(x) => format!("{x}"),
            Want::Ge(x) => format!(">= {x}"),
            Want::OneOf(xs) => xs
                .iter()
                .map(|x| x.to_string())
                .collect::<Vec<_>>()
                .join(" or "),
        }
    }
}

struct Param {
    id: &'static str,
    /// Every key must meet `want`, unless `any` is set, when one is enough.
    keys: &'static [&'static str],
    any: bool,
    want: Want,
    severity: Severity,
    description: &'static str,
    remediation: &'static str,
}

const PARAMS: &[Param] = &[
    Param {
        id: "sysctl-kptr-restrict",
        keys: &["kernel.kptr_restrict"],
        any: false,
        want: Want::Ge(1),
        severity: Severity::Medium,
        description: "Kernel pointers are hidden from users (kernel.kptr_restrict)",
        remediation: "Set kernel.kptr_restrict = 1 (or 2) in /etc/sysctl.d/ and run sysctl --system.",
    },
    Param {
        id: "sysctl-dmesg-restrict",
        keys: &["kernel.dmesg_restrict"],
        any: false,
        want: Want::Eq(1),
        severity: Severity::Low,
        description: "The kernel log is readable by root only (kernel.dmesg_restrict)",
        remediation: "Set kernel.dmesg_restrict = 1.",
    },
    Param {
        id: "sysctl-aslr",
        keys: &["kernel.randomize_va_space"],
        any: false,
        want: Want::Eq(2),
        severity: Severity::High,
        description: "Full address space layout randomisation (kernel.randomize_va_space)",
        remediation: "Set kernel.randomize_va_space = 2.",
    },
    Param {
        id: "sysctl-ptrace-scope",
        keys: &["kernel.yama.ptrace_scope"],
        any: false,
        want: Want::Ge(1),
        severity: Severity::Medium,
        description: "Processes can only ptrace their own children (kernel.yama.ptrace_scope)",
        remediation: "Set kernel.yama.ptrace_scope = 1 (2 or 3 if no debugging is done on the host).",
    },
    Param {
        id: "sysctl-userns",
        keys: &["kernel.unprivileged_userns_clone"],
        any: false,
        want: Want::Eq(0),
        severity: Severity::Low,
        description: "Users cannot create user namespaces (kernel.unprivileged_userns_clone)",
        remediation: "Set kernel.unprivileged_userns_clone = 0 on servers that do not run rootless \
                      containers or sandboxed browsers; user namespaces expose more kernel code to users.",
    },
    Param {
        id: "sysctl-bpf",
        keys: &["kernel.unprivileged_bpf_disabled"],
        any: false,
        want: Want::Ge(1),
        severity: Severity::Medium,
        description: "Users cannot load BPF programs (kernel.unprivileged_bpf_disabled)",
        remediation: "Set kernel.unprivileged_bpf_disabled = 1 (or 2).",
    },
    Param {
        id: "sysctl-perf-event",
        keys: &["kernel.perf_event_paranoid"],
        any: false,
        want: Want::Ge(2),
        severity: Severity::Low,
        description: "Users cannot profile the kernel (kernel.perf_event_paranoid)",
        remediation: "Set kernel.perf_event_paranoid = 2 (or 3 where supported).",
    },
    Param {
        id: "sysctl-suid-dumpable",
        keys: &["fs.suid_dumpable"],
        any: false,
        want: Want::Eq(0),
        severity: Severity::Medium,
        description: "SUID programs do not dump core (fs.suid_dumpable)",
        remediation: "Set fs.suid_dumpable = 0 so a crashing SUID program cannot leave its memory on disk.",
    },
    Param {
        id: "sysctl-protected-symlinks",
        keys: &["fs.protected_symlinks"],
        any: false,
        want: Want::Eq(1),
        severity: Severity::Medium,
        description: "Links in shared sticky directories are protected (fs.protected_symlinks)",
        remediation: "Set fs.protected_symlinks = 1.",
    },
    Param {
        id: "sysctl-protected-hardlinks",
        keys: &["fs.protected_hardlinks"],
        any: false,
        want: Want::Eq(1),
        severity: Severity::Medium,
        description: "Users cannot hard-link files they do not own (fs.protected_hardlinks)",
        remediation: "Set fs.protected_hardlinks = 1.",
    },
    Param {
        id: "sysctl-protected-fifos",
        keys: &["fs.protected_fifos"],
        any: false,
        want: Want::Ge(1),
        severity: Severity::Low,
        description: "FIFOs in shared sticky directories are protected (fs.protected_fifos)",
        remediation: "Set fs.protected_fifos = 1 (or 2).",
    },
    Param {
        id: "sysctl-protected-regular",
        keys: &["fs.protected_regular"],
        any: false,
        want: Want::Ge(1),
        severity: Severity::Low,
        description: "Files in shared sticky directories are protected (fs.protected_regular)",
        remediation: "Set fs.protected_regular = 1 (or 2).",
    },
    Param {
        id: "sysctl-rp-filter",
        keys: &[
            "net.ipv4.conf.all.rp_filter",
            "net.ipv4.conf.default.rp_filter",
        ],
        any: true,
        want: Want::OneOf(&[1, 2]),
        severity: Severity::Low,
        description: "Reverse path filtering drops spoofed packets (net.ipv4.conf.*.rp_filter)",
        remediation: "Set net.ipv4.conf.all.rp_filter = 1 and net.ipv4.conf.default.rp_filter = 1 \
                      (2, loose mode, on hosts with asymmetric routes).",
    },
    Param {
        id: "sysctl-accept-redirects",
        keys: &[
            "net.ipv4.conf.all.accept_redirects",
            "net.ipv4.conf.default.accept_redirects",
        ],
        any: false,
        want: Want::Eq(0),
        severity: Severity::Medium,
        description: "ICMP redirects are ignored (net.ipv4.conf.*.accept_redirects)",
        remediation: "Set net.ipv4.conf.all.accept_redirects = 0 and net.ipv4.conf.default.accept_redirects = 0.",
    },
    Param {
        id: "sysctl-accept-redirects6",
        keys: &[
            "net.ipv6.conf.all.accept_redirects",
            "net.ipv6.conf.default.accept_redirects",
        ],
        any: false,
        want: Want::Eq(0),
        severity: Severity::Medium,
        description: "IPv6 ICMP redirects are ignored (net.ipv6.conf.*.accept_redirects)",
        remediation: "Set net.ipv6.conf.all.accept_redirects = 0 and net.ipv6.conf.default.accept_redirects = 0.",
    },
    Param {
        id: "sysctl-send-redirects",
        keys: &[
            "net.ipv4.conf.all.send_redirects",
            "net.ipv4.conf.default.send_redirects",
        ],
        any: false,
        want: Want::Eq(0),
        severity: Severity::Low,
        description: "The host does not send ICMP redirects (net.ipv4.conf.*.send_redirects)",
        remediation: "Set net.ipv4.conf.all.send_redirects = 0 and net.ipv4.conf.default.send_redirects = 0 \
                      unless the host is a router.",
    },
    Param {
        id: "sysctl-source-route",
        keys: &[
            "net.ipv4.conf.all.accept_source_route",
            "net.ipv4.conf.default.accept_source_route",
        ],
        any: false,
        want: Want::Eq(0),
        severity: Severity::Medium,
        description: "Source-routed packets are dropped (net.ipv4.conf.*.accept_source_route)",
        remediation: "Set net.ipv4.conf.all.accept_source_route = 0 and net.ipv4.conf.default.accept_source_route = 0.",
    },
    Param {
        id: "sysctl-syncookies",
        keys: &["net.ipv4.tcp_syncookies"],
        any: false,
        want: Want::Ge(1),
        severity: Severity::Medium,
        description: "TCP SYN cookies are on (net.ipv4.tcp_syncookies)",
        remediation: "Set net.ipv4.tcp_syncookies = 1.",
    },
    Param {
        id: "sysctl-log-martians",
        keys: &["net.ipv4.conf.all.log_martians"],
        any: false,
        want: Want::Eq(1),
        severity: Severity::Low,
        description: "Martian packets are logged (net.ipv4.conf.all.log_martians)",
        remediation: "Set net.ipv4.conf.all.log_martians = 1.",
    },
    Param {
        id: "sysctl-icmp-broadcast",
        keys: &["net.ipv4.icmp_echo_ignore_broadcasts"],
        any: false,
        want: Want::Eq(1),
        severity: Severity::Low,
        description: "Broadcast pings are ignored (net.ipv4.icmp_echo_ignore_broadcasts)",
        remediation: "Set net.ipv4.icmp_echo_ignore_broadcasts = 1.",
    },
    Param {
        id: "sysctl-unprivileged-ports",
        keys: &["net.ipv4.ip_unprivileged_port_start"],
        any: false,
        want: Want::Ge(1024),
        severity: Severity::Medium,
        description: "Ports below 1024 need privileges (net.ipv4.ip_unprivileged_port_start)",
        remediation: "Set net.ipv4.ip_unprivileged_port_start = 1024 so users cannot bind service ports such as 22 or 443.",
    },
];

/// Directories of sysctl.d files, in priority order (a file name in an
/// earlier directory hides the same name in a later one).
const SYSCTL_DIRS: &[&str] = &[
    "/etc/sysctl.d",
    "/run/sysctl.d",
    "/usr/local/lib/sysctl.d",
    "/usr/lib/sysctl.d",
    "/lib/sysctl.d",
];

/// Values set by the sysctl configuration: sysctl.d files in name order,
/// then /etc/sysctl.conf, later settings winning.
pub fn configured(ctx: &Context) -> BTreeMap<String, String> {
    let mut by_name: BTreeMap<String, String> = BTreeMap::new();
    for d in SYSCTL_DIRS.iter().rev() {
        for n in util::list_dir(&ctx.path(d)).unwrap_or_default() {
            if n.ends_with(".conf") {
                by_name.insert(n.clone(), util::vjoin(d, &n));
            }
        }
    }
    let mut files: Vec<String> = by_name.into_values().collect();
    files.push("/etc/sysctl.conf".into());
    let mut out = BTreeMap::new();
    let mut patterns: Vec<(String, String)> = Vec::new();
    for f in files {
        let Ok(text) = fs::read_to_string(ctx.path(&f)) else {
            continue;
        };
        for l in text.lines() {
            let l = l.trim();
            if l.is_empty() || l.starts_with('#') || l.starts_with(';') {
                continue;
            }
            let Some((k, v)) = l.split_once('=') else {
                continue;
            };
            let k = k.trim().trim_start_matches('-').replace('/', ".");
            let v = v.trim().to_string();
            if k.contains('*') {
                patterns.push((k, v));
            } else {
                out.insert(k, v);
            }
        }
    }
    // Patterns such as net.ipv4.conf.*.rp_filter set the keys they match
    // unless a key was set by name.
    for p in PARAMS {
        for k in p.keys {
            if out.contains_key(*k) {
                continue;
            }
            if let Some((_, v)) = patterns
                .iter()
                .rev()
                .find(|(pat, _)| util::glob_match(pat, k))
            {
                out.insert(k.to_string(), v.clone());
            }
        }
    }
    out
}

fn parse_int(s: &str) -> Option<i64> {
    s.split_whitespace().next()?.parse().ok()
}

fn param_check(p: &'static Param) -> Check {
    Check::new(
        p.id,
        Category::Kernel,
        p.severity,
        p.description,
        p.remediation,
        move |ctx| run_param(ctx, p),
    )
}

fn run_param(ctx: &Context, p: &Param) -> Outcome {
    if p.keys
        .iter()
        .all(|k| ctx.config.kernel.ignore.iter().any(|i| i == k))
    {
        return Outcome::skip("ignored in the configuration (kernel.ignore)");
    }
    let mut values = Vec::new();
    if let Some(proc) = &ctx.proc {
        for k in p.keys {
            if let Some(v) = fs::read_to_string(proc.join("sys").join(k.replace('.', "/")))
                .ok()
                .and_then(|s| parse_int(&s))
            {
                values.push((*k, v));
            }
        }
    }
    // An image (--root) without these /proc/sys files: the configured
    // values are what the system would boot with.
    let from_proc = !values.is_empty() || ctx.live;
    if !from_proc {
        let conf = configured(ctx);
        for k in p.keys {
            if let Some(v) = conf.get(*k).and_then(|s| parse_int(s)) {
                values.push((*k, v));
            }
        }
    }
    if values.is_empty() {
        return Outcome::skip(if from_proc {
            "not available on this kernel".to_string()
        } else {
            "not set in the sysctl configuration; the kernel default applies".to_string()
        });
    }
    let shown = values
        .iter()
        .map(|(k, v)| format!("{k} = {v}"))
        .collect::<Vec<_>>()
        .join(", ");
    let where_ = if from_proc { "" } else { " (configured)" };
    let good = if p.any {
        values.iter().any(|(_, v)| p.want.ok(*v))
    } else {
        values.iter().all(|(_, v)| p.want.ok(*v))
    };
    let msg = format!("{shown}{where_}, want {}", p.want.text());
    if good {
        Outcome::ok(format!("{shown}{where_}"))
    } else {
        Outcome::warn(msg, vec![])
    }
}

pub fn checks() -> Vec<Check> {
    PARAMS.iter().map(param_check).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::check::Status;
    use crate::config::Config;
    use std::path::Path;

    fn run(id: &str, ctx: &Context) -> Outcome {
        let c = checks().into_iter().find(|c| c.id == id).unwrap();
        (c.run)(ctx)
    }

    fn proc_tree(values: &[(&str, &str)]) -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        for (k, v) in values {
            let p = dir.path().join("proc/sys").join(k.replace('.', "/"));
            fs::create_dir_all(p.parent().unwrap()).unwrap();
            fs::write(p, format!("{v}\n")).unwrap();
        }
        dir
    }

    #[test]
    fn from_proc() {
        let dir = proc_tree(&[
            ("kernel.kptr_restrict", "0"),
            ("kernel.randomize_va_space", "2"),
            ("net.ipv4.conf.all.rp_filter", "0"),
            ("net.ipv4.conf.default.rp_filter", "2"),
            ("net.ipv4.conf.all.accept_redirects", "0"),
            ("net.ipv4.conf.default.accept_redirects", "1"),
            ("kernel.yama.ptrace_scope", "1"),
        ]);
        let ctx = Context::new(dir.path(), Config::default());
        let o = run("sysctl-kptr-restrict", &ctx);
        assert_eq!(o.status, Status::Warning);
        assert_eq!(o.message, "kernel.kptr_restrict = 0, want >= 1");
        assert_eq!(run("sysctl-aslr", &ctx).status, Status::Ok);
        assert_eq!(run("sysctl-rp-filter", &ctx).status, Status::Ok);
        let o = run("sysctl-accept-redirects", &ctx);
        assert_eq!(o.status, Status::Warning);
        assert!(
            o.message
                .contains("net.ipv4.conf.default.accept_redirects = 1")
        );
        assert_eq!(run("sysctl-ptrace-scope", &ctx).status, Status::Ok);
        // Not in the fixture /proc and not configured either.
        let o = run("sysctl-userns", &ctx);
        assert_eq!(o.status, Status::Skipped);
        assert!(o.message.starts_with("not set in the sysctl configuration"));
        let mut c = Config::default();
        c.kernel.ignore = vec!["kernel.kptr_restrict".into()];
        assert_eq!(
            run("sysctl-kptr-restrict", &Context::new(dir.path(), c)).status,
            Status::Skipped
        );
    }

    #[test]
    fn from_config_files() {
        let dir = tempfile::tempdir().unwrap();
        let r = dir.path();
        fs::create_dir_all(r.join("etc/sysctl.d")).unwrap();
        fs::create_dir_all(r.join("usr/lib/sysctl.d")).unwrap();
        fs::write(
            r.join("usr/lib/sysctl.d/50-default.conf"),
            "kernel.kptr_restrict = 1\n-net.ipv4.conf.*.rp_filter = 2\nfs.protected_symlinks=1\n",
        )
        .unwrap();
        fs::write(
            r.join("usr/lib/sysctl.d/99-hidden.conf"),
            "kernel.dmesg_restrict = 0\n",
        )
        .unwrap();
        fs::write(
            r.join("etc/sysctl.d/99-hidden.conf"),
            "kernel.dmesg_restrict = 1\n",
        )
        .unwrap();
        fs::write(
            r.join("etc/sysctl.conf"),
            "# local\n; also a comment\nkernel/kptr_restrict = 0\nnot a setting\n",
        )
        .unwrap();
        let ctx = Context::new(r, Config::default());
        assert!(ctx.proc.is_none());
        let o = run("sysctl-kptr-restrict", &ctx);
        assert_eq!(o.status, Status::Warning);
        assert_eq!(
            o.message,
            "kernel.kptr_restrict = 0 (configured), want >= 1"
        );
        assert_eq!(run("sysctl-dmesg-restrict", &ctx).status, Status::Ok);
        let o = run("sysctl-rp-filter", &ctx);
        assert_eq!(o.status, Status::Ok);
        assert!(o.message.contains("net.ipv4.conf.all.rp_filter = 2"));
        assert_eq!(run("sysctl-protected-symlinks", &ctx).status, Status::Ok);
        let o = run("sysctl-aslr", &ctx);
        assert_eq!(o.status, Status::Skipped);
        assert!(o.message.contains("kernel default"));
    }

    #[test]
    fn wants() {
        assert!(Want::OneOf(&[1, 2]).ok(2));
        assert_eq!(Want::OneOf(&[1, 2]).text(), "1 or 2");
        assert_eq!(Want::Eq(0).text(), "0");
        assert_eq!(parse_int("1\t2\n"), Some(1));
        assert_eq!(parse_int(""), None);
    }

    #[test]
    fn live_values() {
        let ctx = Context::new(Path::new("/"), Config::default());
        for c in checks() {
            let o = (c.run)(&ctx);
            assert!(!o.message.is_empty());
        }
    }
}
