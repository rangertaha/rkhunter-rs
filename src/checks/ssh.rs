//! OpenSSH server settings, from `sshd -T` when it works (it needs root
//! to load the host keys) and otherwise from sshd_config and the files it
//! includes.

use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::process::Command;

use crate::check::{Category, Check, Outcome, Severity};
use crate::context::Context;
use crate::util;

pub const SSHD_CONFIG: &str = "/etc/ssh/sshd_config";

/// Effective global settings, keywords lower-cased.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SshConfig {
    pub values: BTreeMap<String, String>,
    /// Where the values came from, for messages.
    pub source: String,
}

impl SshConfig {
    pub fn get(&self, key: &str) -> Option<&str> {
        self.values.get(key).map(String::as_str)
    }
}

/// Parses `sshd -T` output.
pub fn parse_sshd_t(text: &str) -> BTreeMap<String, String> {
    let mut m = BTreeMap::new();
    for l in text.lines() {
        if let Some((k, v)) = l.split_once(' ') {
            m.entry(k.to_lowercase())
                .or_insert_with(|| v.trim().to_string());
        }
    }
    m
}

/// Splits a config line into keyword and value (`Key value` or
/// `Key=value`), lower-casing the keyword.
fn split_kv(line: &str) -> Option<(String, String)> {
    let line = line.trim();
    if line.is_empty() || line.starts_with('#') {
        return None;
    }
    let i = line.find(|c: char| c.is_whitespace() || c == '=')?;
    let k = line[..i].to_lowercase();
    let v = line[i..]
        .trim_start_matches(|c: char| c.is_whitespace() || c == '=')
        .trim();
    let v = v.trim_matches('"');
    Some((k, v.to_string()))
}

/// Expands an Include argument (relative paths are under /etc/ssh, `*`
/// and `?` allowed in the file name) to existing files, sorted.
fn expand(ctx: &Context, arg: &str) -> Vec<String> {
    let path = if arg.starts_with('/') {
        arg.to_string()
    } else if let Some(rest) = arg.strip_prefix("~") {
        format!("/root{rest}")
    } else {
        format!("/etc/ssh/{arg}")
    };
    let (dir, pat) = path.rsplit_once('/').unwrap_or(("", &path));
    let dir = if dir.is_empty() { "/" } else { dir };
    if !pat.contains(['*', '?']) {
        return vec![path];
    }
    util::list_dir(&ctx.path(dir))
        .unwrap_or_default()
        .into_iter()
        .filter(|n| util::glob_match(pat, n))
        .map(|n| util::vjoin(dir, &n))
        .collect()
}

/// Reads sshd_config and its includes. The first value of a keyword wins,
/// as in sshd; Match blocks are left out (they apply to some connections
/// only).
pub fn parse_files(
    ctx: &Context,
    v: &str,
    depth: u32,
    out: &mut BTreeMap<String, String>,
    files: &mut Vec<String>,
) -> Result<(), String> {
    let text = fs::read_to_string(ctx.path(v)).map_err(|e| format!("{v}: {}", util::why(&e)))?;
    files.push(v.to_string());
    let mut in_match = false;
    for line in text.lines() {
        let Some((k, val)) = split_kv(line) else {
            continue;
        };
        if k == "match" {
            in_match = true;
            continue;
        }
        if in_match {
            continue;
        }
        if k == "include" {
            if depth >= 16 {
                return Err(format!("{v}: Include nested too deep"));
            }
            for arg in val.split_whitespace() {
                for f in expand(ctx, arg) {
                    // A missing include file is not an error for sshd.
                    if ctx.path(&f).is_file() {
                        parse_files(ctx, &f, depth + 1, out, files)?;
                    }
                }
            }
            continue;
        }
        out.entry(k).or_insert(val);
    }
    Ok(())
}

fn sshd_t() -> Option<BTreeMap<String, String>> {
    let bin = ["/usr/sbin/sshd", "/usr/bin/sshd", "/sbin/sshd"]
        .into_iter()
        .find(|p| std::path::Path::new(p).is_file())?;
    let out = Command::new(bin).arg("-T").output().ok()?;
    if !out.status.success() {
        return None;
    }
    let m = parse_sshd_t(&String::from_utf8_lossy(&out.stdout));
    (!m.is_empty()).then_some(m)
}

/// The effective config, cached for the run.
pub fn config(ctx: &Context) -> Result<&SshConfig, String> {
    ctx.ssh_cache
        .get_or_init(|| load(ctx))
        .as_ref()
        .map_err(Clone::clone)
}

fn load(ctx: &Context) -> Result<SshConfig, String> {
    if !ctx.path(SSHD_CONFIG).exists() {
        return Err("OpenSSH server not installed (no /etc/ssh/sshd_config)".into());
    }
    if ctx.live
        && ctx.config.ssh.use_sshd
        && ctx.privileged
        && let Some(values) = sshd_t()
    {
        return Ok(SshConfig {
            values,
            source: "sshd -T".into(),
        });
    }
    let mut values = BTreeMap::new();
    let mut files = Vec::new();
    parse_files(ctx, SSHD_CONFIG, 0, &mut values, &mut files)?;
    let source = if files.len() == 1 {
        files[0].clone()
    } else {
        format!("{} and {} included files", files[0], files.len() - 1)
    };
    Ok(SshConfig { values, source })
}

struct Rule {
    id: &'static str,
    key: &'static str,
    default: &'static str,
    severity: Severity,
    description: &'static str,
    remediation: &'static str,
    bad: fn(&str, &Context) -> bool,
}

const RULES: &[Rule] = &[
    Rule {
        id: "ssh-root-login",
        key: "permitrootlogin",
        default: "prohibit-password",
        severity: Severity::High,
        description: "sshd does not allow root to log in with a password",
        remediation: "Set PermitRootLogin no (or prohibit-password for key-only root logins) in sshd_config and reload sshd.",
        bad: |v, _| v.eq_ignore_ascii_case("yes"),
    },
    Rule {
        id: "ssh-password-auth",
        key: "passwordauthentication",
        default: "yes",
        severity: Severity::Medium,
        description: "sshd only accepts keys, not passwords",
        remediation: "Set PasswordAuthentication no once every user has a key, so passwords cannot be guessed over SSH.",
        bad: |v, _| v.eq_ignore_ascii_case("yes"),
    },
    Rule {
        id: "ssh-empty-passwords",
        key: "permitemptypasswords",
        default: "no",
        severity: Severity::High,
        description: "sshd does not accept empty passwords",
        remediation: "Set PermitEmptyPasswords no.",
        bad: |v, _| v.eq_ignore_ascii_case("yes"),
    },
    Rule {
        id: "ssh-protocol",
        key: "protocol",
        default: "2",
        severity: Severity::High,
        description: "sshd is not configured for SSH protocol 1",
        remediation: "Remove the Protocol line or set Protocol 2. Protocol 1 is broken and OpenSSH 7.4 and later no longer support it.",
        bad: |v, _| v.split(',').any(|p| p.trim() == "1"),
    },
    Rule {
        id: "ssh-x11-forwarding",
        key: "x11forwarding",
        default: "no",
        severity: Severity::Low,
        description: "sshd does not forward X11",
        remediation: "Set X11Forwarding no unless users need remote X applications.",
        bad: |v, _| v.eq_ignore_ascii_case("yes"),
    },
    Rule {
        id: "ssh-hostbased",
        key: "hostbasedauthentication",
        default: "no",
        severity: Severity::Medium,
        description: "sshd does not trust host-based authentication",
        remediation: "Set HostbasedAuthentication no.",
        bad: |v, _| v.eq_ignore_ascii_case("yes"),
    },
    Rule {
        id: "ssh-ignore-rhosts",
        key: "ignorerhosts",
        default: "yes",
        severity: Severity::Medium,
        description: "sshd ignores .rhosts and .shosts files",
        remediation: "Set IgnoreRhosts yes.",
        bad: |v, _| v.eq_ignore_ascii_case("no"),
    },
    Rule {
        id: "ssh-user-environment",
        key: "permituserenvironment",
        default: "no",
        severity: Severity::Medium,
        description: "sshd does not read users' environment files",
        remediation: "Set PermitUserEnvironment no; with it users can set LD_PRELOAD for their sessions.",
        bad: |v, _| !v.eq_ignore_ascii_case("no"),
    },
    Rule {
        id: "ssh-max-auth-tries",
        key: "maxauthtries",
        default: "6",
        severity: Severity::Low,
        description: "sshd limits authentication attempts per connection",
        remediation: "Set MaxAuthTries to 6 or less (or the limit in ssh.max_auth_tries).",
        bad: |v, ctx| {
            v.parse::<u32>()
                .is_ok_and(|n| n > ctx.config.ssh.max_auth_tries)
        },
    },
];

fn rule_check(r: &'static Rule) -> Check {
    Check::new(
        r.id,
        Category::Ssh,
        r.severity,
        r.description,
        r.remediation,
        move |ctx| {
            let cfg = match config(ctx) {
                Ok(c) => c,
                Err(e) => return Outcome::skip(e),
            };
            let (v, set) = match cfg.get(r.key) {
                Some(v) => (v, true),
                None => (r.default, false),
            };
            let shown = if set {
                format!("{} {v} (from {})", r.key, cfg.source)
            } else {
                format!("{} {v} (not set; OpenSSH default)", r.key)
            };
            if (r.bad)(v, ctx) {
                Outcome::warn(shown, vec![])
            } else {
                Outcome::ok(shown)
            }
        },
    )
}

pub fn checks() -> Vec<Check> {
    let mut v: Vec<Check> = RULES.iter().map(rule_check).collect();
    v.push(Check::new(
        "ssh-config-perms",
        Category::Ssh,
        Severity::High,
        "sshd_config is owned by root and host keys are readable by root only",
        "chown root:root /etc/ssh/sshd_config; chmod 644 /etc/ssh/sshd_config (or 600); \
         chmod 600 /etc/ssh/ssh_host_*_key.",
        config_perms,
    ));
    v
}

fn config_perms(ctx: &Context) -> Outcome {
    let Ok(md) = fs::metadata(ctx.path(SSHD_CONFIG)) else {
        return Outcome::skip("OpenSSH server not installed (no /etc/ssh/sshd_config)");
    };
    let mut bad = Vec::new();
    if md.uid() != 0 || md.mode() & 0o022 != 0 {
        bad.push(format!(
            "{SSHD_CONFIG} mode {} owner {}",
            util::mode_octal(md.mode()),
            md.uid()
        ));
    }
    let mut keys = 0;
    for n in util::list_dir(&ctx.path("/etc/ssh")).unwrap_or_default() {
        if !(n.starts_with("ssh_host_") && n.ends_with("_key")) {
            continue;
        }
        let v = format!("/etc/ssh/{n}");
        if let Ok(m) = fs::metadata(ctx.path(&v)) {
            keys += 1;
            // OpenSSH accepts group-readable keys owned by group ssh_keys
            // (Fedora); others must have no access at all.
            if m.uid() != 0 || m.mode() & 0o037 != 0 {
                bad.push(format!(
                    "{v} mode {} owner {}",
                    util::mode_octal(m.mode()),
                    m.uid()
                ));
            }
        }
    }
    Outcome::from_list(
        bad,
        "loose ownership or permissions on sshd files",
        &format!("sshd_config and {keys} host keys have safe permissions"),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::check::Status;
    use crate::config::Config;
    use std::os::unix::fs::PermissionsExt;
    use std::path::Path;

    fn run(id: &str, ctx: &Context) -> Outcome {
        let c = checks().into_iter().find(|c| c.id == id).unwrap();
        (c.run)(ctx)
    }

    fn setup(main: &str) -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        let r = dir.path();
        fs::create_dir_all(r.join("etc/ssh/sshd_config.d")).unwrap();
        fs::write(r.join("etc/ssh/sshd_config"), main).unwrap();
        dir
    }

    #[test]
    fn hardened_config() {
        let dir = setup(
            "Include /etc/ssh/sshd_config.d/*.conf\n\
             PermitRootLogin yes\nPasswordAuthentication no\nX11Forwarding no\n",
        );
        let r = dir.path();
        fs::write(
            r.join("etc/ssh/sshd_config.d/10-local.conf"),
            "PermitRootLogin no\n",
        )
        .unwrap();
        fs::write(
            r.join("etc/ssh/sshd_config.d/ignored.txt"),
            "PermitRootLogin yes\n",
        )
        .unwrap();
        let ctx = Context::new(r, Config::default());
        let o = run("ssh-root-login", &ctx);
        assert_eq!(o.status, Status::Ok);
        assert_eq!(
            o.message,
            "permitrootlogin no (from /etc/ssh/sshd_config and 1 included files)"
        );
        assert_eq!(run("ssh-password-auth", &ctx).status, Status::Ok);
        let o = run("ssh-empty-passwords", &ctx);
        assert_eq!(
            o.message,
            "permitemptypasswords no (not set; OpenSSH default)"
        );
        for id in [
            "ssh-protocol",
            "ssh-x11-forwarding",
            "ssh-hostbased",
            "ssh-ignore-rhosts",
            "ssh-user-environment",
            "ssh-max-auth-tries",
        ] {
            assert_eq!(run(id, &ctx).status, Status::Ok, "{id}");
        }
    }

    #[test]
    fn weak_config() {
        let dir = setup(
            "# defaults\nPermitRootLogin=yes\nProtocol 2,1\nX11Forwarding yes\n\
             HostbasedAuthentication yes\nIgnoreRhosts no\nPermitUserEnvironment yes\n\
             MaxAuthTries 10\nPermitEmptyPasswords yes\n\
             Include conf.d/missing.conf\n\
             Match User backup\n  PasswordAuthentication no\n",
        );
        let ctx = Context::new(dir.path(), Config::default());
        for id in [
            "ssh-root-login",
            "ssh-password-auth",
            "ssh-empty-passwords",
            "ssh-protocol",
            "ssh-x11-forwarding",
            "ssh-hostbased",
            "ssh-ignore-rhosts",
            "ssh-user-environment",
            "ssh-max-auth-tries",
        ] {
            assert_eq!(run(id, &ctx).status, Status::Warning, "{id}");
        }
        let mut c = Config::default();
        c.ssh.max_auth_tries = 10;
        assert_eq!(
            run("ssh-max-auth-tries", &Context::new(dir.path(), c)).status,
            Status::Ok
        );
    }

    #[test]
    fn missing_and_loops() {
        let dir = tempfile::tempdir().unwrap();
        let ctx = Context::new(dir.path(), Config::default());
        assert_eq!(run("ssh-root-login", &ctx).status, Status::Skipped);
        assert_eq!(run("ssh-config-perms", &ctx).status, Status::Skipped);
        let dir = setup("Include /etc/ssh/sshd_config\n");
        let ctx = Context::new(dir.path(), Config::default());
        let o = run("ssh-root-login", &ctx);
        assert_eq!(o.status, Status::Skipped);
        assert!(o.message.contains("nested too deep"));
    }

    #[test]
    fn parsers() {
        let m = parse_sshd_t("port 22\npermitrootlogin without-password\nport 2222\n");
        assert_eq!(m["port"], "22");
        assert_eq!(
            split_kv("  Key=\"v w\""),
            Some(("key".into(), "v w".into()))
        );
        assert_eq!(split_kv("# c"), None);
        assert_eq!(split_kv("lonely"), None);
        let dir = setup("");
        let ctx = Context::new(dir.path(), Config::default());
        assert_eq!(expand(&ctx, "x.conf"), ["/etc/ssh/x.conf"]);
        assert_eq!(expand(&ctx, "~/.x"), ["/root/.x"]);
        assert!(expand(&ctx, "/etc/ssh/sshd_config.d/*.conf").is_empty());
    }

    #[test]
    fn perms() {
        let dir = setup("Port 22\n");
        let r = dir.path();
        fs::write(r.join("etc/ssh/ssh_host_ed25519_key"), "k").unwrap();
        fs::set_permissions(
            r.join("etc/ssh/ssh_host_ed25519_key"),
            fs::Permissions::from_mode(0o644),
        )
        .unwrap();
        let ctx = Context::new(r, Config::default());
        let o = run("ssh-config-perms", &ctx);
        // The fixture files are owned by the test user, not root.
        assert_eq!(o.status, Status::Warning);
        assert_eq!(o.details.len(), 2);
        assert!(o.details[1].starts_with("/etc/ssh/ssh_host_ed25519_key mode 0644"));
    }

    #[test]
    fn live_config_reads_or_skips() {
        let ctx = Context::new(Path::new("/"), Config::default());
        let o = run("ssh-root-login", &ctx);
        assert_ne!(o.message, "");
    }
}
