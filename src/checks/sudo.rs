//! sudoers: rules that give a full root shell without a password, global
//! authentication and environment settings, and file permissions. The
//! files are only read.

use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::MetadataExt;

use crate::check::{Category, Check, Outcome, Severity};
use crate::context::Context;
use crate::util;

pub const SUDOERS: &str = "/etc/sudoers";

/// One logical line (continuations joined) and where it came from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Line {
    pub file: String,
    pub no: usize,
    pub text: String,
}

/// Reads sudoers and everything it includes, in order.
pub fn read_all(ctx: &Context) -> Result<Vec<Line>, String> {
    let mut out = Vec::new();
    read_file(ctx, SUDOERS, 0, &mut out)?;
    Ok(out)
}

fn read_file(ctx: &Context, v: &str, depth: u32, out: &mut Vec<Line>) -> Result<(), String> {
    if depth > 8 {
        return Err(format!("{v}: includes nested too deep"));
    }
    let text = fs::read_to_string(ctx.path(v)).map_err(|e| format!("{v}: {}", util::why(&e)))?;
    let dir = v.rsplit_once('/').map(|(d, _)| d).unwrap_or("/");
    let mut cur = String::new();
    let mut start = 0;
    for (i, raw) in text.lines().enumerate() {
        if cur.is_empty() {
            start = i + 1;
        }
        if let Some(body) = raw.strip_suffix('\\') {
            cur.push_str(body);
            cur.push(' ');
            continue;
        }
        cur.push_str(raw);
        let line = std::mem::take(&mut cur);
        let t = line.trim();
        let directive = t
            .strip_prefix('@')
            .or_else(|| t.strip_prefix('#'))
            .and_then(|r| {
                let (word, arg) = r.split_once(char::is_whitespace)?;
                Some((word, arg.trim()))
            });
        match directive {
            Some(("include", arg)) => {
                let p = if arg.starts_with('/') {
                    arg.to_string()
                } else {
                    util::vjoin(dir, arg)
                };
                if ctx.path(&p).is_file() {
                    read_file(ctx, &p, depth + 1, out)?;
                }
            }
            Some(("includedir", arg)) => {
                let d = if arg.starts_with('/') {
                    arg.to_string()
                } else {
                    util::vjoin(dir, arg)
                };
                // sudo skips names that end in ~ or contain a dot.
                for n in util::list_dir(&ctx.path(&d)).unwrap_or_default() {
                    if n.ends_with('~') || n.contains('.') {
                        continue;
                    }
                    let p = util::vjoin(&d, &n);
                    if ctx.path(&p).is_file() {
                        read_file(ctx, &p, depth + 1, out)?;
                    }
                }
            }
            _ => {
                let t = strip_sudo_comment(t);
                if !t.is_empty() {
                    out.push(Line {
                        file: v.to_string(),
                        no: start,
                        text: t.to_string(),
                    });
                }
            }
        }
    }
    Ok(())
}

/// Drops a comment. `#` followed by a digit is a UID, not a comment.
fn strip_sudo_comment(t: &str) -> &str {
    let b = t.as_bytes();
    for (i, &c) in b.iter().enumerate() {
        if c == b'#' && !b.get(i + 1).is_some_and(|n| n.is_ascii_digit()) {
            return t[..i].trim();
        }
    }
    t.trim()
}

/// Cmnd_Alias definitions: name to commands.
pub fn cmnd_aliases(lines: &[Line]) -> BTreeMap<String, Vec<String>> {
    let mut m = BTreeMap::new();
    for l in lines {
        let Some(rest) = l.text.strip_prefix("Cmnd_Alias") else {
            continue;
        };
        for def in rest.split(':') {
            if let Some((name, cmds)) = def.split_once('=') {
                m.insert(
                    name.trim().to_string(),
                    cmds.split(',').map(|c| c.trim().to_string()).collect(),
                );
            }
        }
    }
    m
}

const TAGS: &[&str] = &[
    "NOPASSWD",
    "PASSWD",
    "NOEXEC",
    "EXEC",
    "SETENV",
    "NOSETENV",
    "LOG_INPUT",
    "NOLOG_INPUT",
    "LOG_OUTPUT",
    "NOLOG_OUTPUT",
    "MAIL",
    "NOMAIL",
    "FOLLOW",
    "NOFOLLOW",
    "INTERCEPT",
    "NOINTERCEPT",
];

fn is_spec(text: &str) -> bool {
    let first = text.split_whitespace().next().unwrap_or("");
    !first.starts_with("Defaults")
        && !matches!(
            first,
            "User_Alias" | "Runas_Alias" | "Host_Alias" | "Cmnd_Alias" | "Cmd_Alias"
        )
        && text.contains('=')
}

/// User specifications that run ALL (directly or through a Cmnd_Alias)
/// with NOPASSWD.
pub fn nopasswd_all(lines: &[Line]) -> Vec<String> {
    let aliases = cmnd_aliases(lines);
    let is_all =
        |c: &str| c == "ALL" || aliases.get(c).is_some_and(|v| v.iter().any(|x| x == "ALL"));
    let mut out = Vec::new();
    for l in lines.iter().filter(|l| is_spec(&l.text)) {
        let Some((who, rhs)) = l.text.split_once('=') else {
            continue;
        };
        let mut nopasswd = false;
        for item in rhs.split(',') {
            let mut s = item.trim();
            if s.starts_with('(')
                && let Some(end) = s.find(')')
            {
                s = s[end + 1..].trim();
            }
            loop {
                let Some((tag, rest)) = s.split_once(':') else {
                    break;
                };
                let tag = tag.trim();
                if !TAGS.contains(&tag) {
                    break;
                }
                match tag {
                    "NOPASSWD" => nopasswd = true,
                    "PASSWD" => nopasswd = false,
                    _ => {}
                }
                s = rest.trim();
            }
            // Options such as ROLE=, TYPE=, CWD=, CHROOT= come before the
            // command.
            while let Some((first, rest)) = s.split_once(char::is_whitespace) {
                if first.contains('=') {
                    s = rest.trim();
                } else {
                    break;
                }
            }
            if nopasswd && is_all(s) {
                out.push(format!(
                    "{}:{}: {} = ... NOPASSWD: {s}",
                    l.file,
                    l.no,
                    who.trim()
                ));
            }
        }
    }
    out
}

/// Defaults entries with a given flag, e.g. "!authenticate".
pub fn defaults_with(lines: &[Line], pred: impl Fn(&str) -> bool) -> Vec<String> {
    let mut out = Vec::new();
    for l in lines {
        let Some(first) = l.text.split_whitespace().next() else {
            continue;
        };
        if !first.starts_with("Defaults") {
            continue;
        }
        let rest = l.text[first.len()..].trim();
        for opt in split_defaults(rest) {
            if pred(&opt) {
                out.push(format!("{}:{}: {first} {opt}", l.file, l.no));
            }
        }
    }
    out
}

/// Splits Defaults options on commas outside quotes.
fn split_defaults(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut quoted = false;
    for c in s.chars() {
        match c {
            '"' => {
                quoted = !quoted;
                cur.push(c);
            }
            ',' if !quoted => out.push(std::mem::take(&mut cur).trim().to_string()),
            _ => cur.push(c),
        }
    }
    if !cur.trim().is_empty() {
        out.push(cur.trim().to_string());
    }
    out
}

/// Variables that let the caller load code into a root process.
const DANGEROUS_ENV: &[&str] = &[
    "LD_PRELOAD",
    "LD_LIBRARY_PATH",
    "LD_AUDIT",
    "PYTHONPATH",
    "PERL5LIB",
    "PERL5OPT",
    "RUBYLIB",
    "BASH_ENV",
    "ENV",
];

fn env_risk(opt: &str) -> bool {
    let o = opt.trim();
    if o.replace(' ', "") == "!env_reset" {
        return true;
    }
    let Some(rest) = o.strip_prefix("env_keep") else {
        return false;
    };
    let rest = rest.trim_start();
    let Some(v) = rest.strip_prefix("+=").or_else(|| rest.strip_prefix('=')) else {
        return false;
    };
    v.trim()
        .trim_matches('"')
        .split(|c: char| c.is_whitespace() || c == ',')
        .any(|x| DANGEROUS_ENV.contains(&x))
}

fn with_lines(ctx: &Context, f: impl Fn(&[Line]) -> Outcome) -> Outcome {
    if !ctx.path(SUDOERS).exists() {
        return Outcome::skip("sudo not installed (no /etc/sudoers)");
    }
    match read_all(ctx) {
        Ok(lines) => f(&lines),
        Err(e) if e.contains("permission denied") => {
            Outcome::skip(format!("cannot read {e}; run as root"))
        }
        Err(e) => Outcome::skip(format!("cannot read {e}")),
    }
}

pub fn checks() -> Vec<Check> {
    vec![
        Check::new(
            "sudo-nopasswd-all",
            Category::Sudo,
            Severity::High,
            "No sudoers rule gives every command without a password",
            "Remove NOPASSWD from rules that allow ALL, or list the few commands that \
             need it. A stolen session of such a user is a root shell. Edit with visudo.",
            |ctx| {
                with_lines(ctx, |l| {
                    Outcome::from_list(
                        nopasswd_all(l),
                        "rules allow every command without a password",
                        "no NOPASSWD rules for ALL",
                    )
                })
            },
        ),
        Check::new(
            "sudo-authenticate",
            Category::Sudo,
            Severity::High,
            "sudo is not set to skip authentication (Defaults !authenticate)",
            "Remove !authenticate from the Defaults lines with visudo.",
            |ctx| {
                with_lines(ctx, |l| {
                    Outcome::from_list(
                        defaults_with(l, |o| o.replace(' ', "") == "!authenticate"),
                        "authentication is turned off",
                        "authentication is not turned off",
                    )
                })
            },
        ),
        Check::new(
            "sudo-env",
            Category::Sudo,
            Severity::Medium,
            "sudo resets the environment and keeps no loader or interpreter variables",
            "Remove !env_reset, and remove LD_PRELOAD, LD_LIBRARY_PATH, PYTHONPATH and \
             similar from env_keep; they let a user run code as root.",
            |ctx| {
                with_lines(ctx, |l| {
                    Outcome::from_list(
                        defaults_with(l, env_risk),
                        "the environment can carry code into root commands",
                        "environment reset with no dangerous variables kept",
                    )
                })
            },
        ),
        Check::new(
            "sudo-perms",
            Category::Sudo,
            Severity::High,
            "sudoers files are owned by root and not writable or readable by others",
            "chown root:root /etc/sudoers /etc/sudoers.d/*; chmod 440 on each.",
            sudo_perms,
        ),
    ]
}

fn sudo_perms(ctx: &Context) -> Outcome {
    let Ok(md) = fs::metadata(ctx.path(SUDOERS)) else {
        return Outcome::skip("sudo not installed (no /etc/sudoers)");
    };
    let mut files = vec![(SUDOERS.to_string(), md)];
    for n in util::list_dir(&ctx.path("/etc/sudoers.d")).unwrap_or_default() {
        let v = format!("/etc/sudoers.d/{n}");
        if let Ok(m) = fs::metadata(ctx.path(&v))
            && m.is_file()
        {
            files.push((v, m));
        }
    }
    let bad: Vec<String> = files
        .iter()
        .filter(|(_, m)| m.uid() != 0 || m.mode() & 0o027 != 0)
        .map(|(v, m)| format!("{v} mode {} owner {}", util::mode_octal(m.mode()), m.uid()))
        .collect();
    Outcome::from_list(
        bad,
        "sudoers files with loose ownership or permissions",
        &format!(
            "{} sudoers files owned by root with safe modes",
            files.len()
        ),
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

    fn tree(main: &str, d: &[(&str, &str)]) -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        let r = dir.path();
        fs::create_dir_all(r.join("etc/sudoers.d")).unwrap();
        fs::write(r.join("etc/sudoers"), main).unwrap();
        for (n, t) in d {
            fs::write(r.join("etc/sudoers.d").join(n), t).unwrap();
        }
        dir
    }

    const SAFE: &str = "Defaults\tenv_reset\nDefaults\tmail_badpass\n\
        Defaults\tsecure_path=\"/usr/sbin:/usr/bin\"\n\
        root\tALL=(ALL:ALL) ALL\n%sudo\tALL=(ALL:ALL) ALL\n\
        @includedir /etc/sudoers.d\n";

    #[test]
    fn safe_sudoers() {
        let dir = tree(
            SAFE,
            &[
                ("backup", "backup ALL=(root) NOPASSWD: /usr/bin/rsync\n"),
                ("README", "# just comments\n"),
            ],
        );
        let ctx = Context::new(dir.path(), Config::default());
        for id in ["sudo-nopasswd-all", "sudo-authenticate", "sudo-env"] {
            assert_eq!(run(id, &ctx).status, Status::Ok, "{id}");
        }
    }

    #[test]
    fn weak_sudoers() {
        let main = "Defaults !authenticate, env_keep += \"LD_PRELOAD HOME\"\n\
            Defaults:deploy !env_reset\n\
            Cmnd_Alias EVERYTHING = ALL\n\
            #1000 ALL=(ALL) NOPASSWD: ALL # uid rule\n\
            deploy ALL = (root) NOPASSWD: /bin/ls, \\\n    EVERYTHING\n\
            ops ALL=(ALL) NOPASSWD: /usr/bin/id, PASSWD: ALL\n\
            #includedir /etc/sudoers.d\n";
        let dir = tree(
            main,
            &[
                ("90-cloud", "admin ALL=(ALL) NOPASSWD:SETENV: CWD=* ALL\n"),
                ("skipped.conf", "x ALL=(ALL) NOPASSWD: ALL\n"),
                ("backup~", "y ALL=(ALL) NOPASSWD: ALL\n"),
            ],
        );
        let ctx = Context::new(dir.path(), Config::default());
        let o = run("sudo-nopasswd-all", &ctx);
        assert_eq!(o.status, Status::Warning);
        assert_eq!(
            o.details,
            [
                "/etc/sudoers:4: #1000 ALL = ... NOPASSWD: ALL",
                "/etc/sudoers:5: deploy ALL = ... NOPASSWD: EVERYTHING",
                "/etc/sudoers.d/90-cloud:1: admin ALL = ... NOPASSWD: ALL"
            ]
        );
        let o = run("sudo-authenticate", &ctx);
        assert_eq!(o.details, ["/etc/sudoers:1: Defaults !authenticate"]);
        let o = run("sudo-env", &ctx);
        assert_eq!(
            o.details,
            [
                "/etc/sudoers:1: Defaults env_keep += \"LD_PRELOAD HOME\"",
                "/etc/sudoers:2: Defaults:deploy !env_reset"
            ]
        );
    }

    #[test]
    fn includes_and_errors() {
        let dir = tree("@include sudoers.local\n", &[]);
        let r = dir.path();
        fs::write(r.join("etc/sudoers.local"), "z ALL=(ALL) NOPASSWD: ALL\n").unwrap();
        let ctx = Context::new(r, Config::default());
        assert_eq!(run("sudo-nopasswd-all", &ctx).details.len(), 1);
        fs::write(r.join("etc/sudoers.local"), "@include /etc/sudoers.local\n").unwrap();
        let o = run("sudo-nopasswd-all", &ctx);
        assert_eq!(o.status, Status::Skipped);
        assert!(o.message.contains("nested too deep"));
        let empty = tempfile::tempdir().unwrap();
        let ctx = Context::new(empty.path(), Config::default());
        for id in ["sudo-nopasswd-all", "sudo-perms"] {
            assert_eq!(run(id, &ctx).status, Status::Skipped);
        }
    }

    #[test]
    fn perms() {
        let dir = tree(SAFE, &[("a", "")]);
        let r = dir.path();
        fs::set_permissions(r.join("etc/sudoers.d/a"), fs::Permissions::from_mode(0o666)).unwrap();
        let ctx = Context::new(r, Config::default());
        let o = run("sudo-perms", &ctx);
        // Fixture files belong to the test user, so both are reported.
        assert_eq!(o.status, Status::Warning);
        assert!(
            o.details
                .iter()
                .any(|d| d.starts_with("/etc/sudoers.d/a mode 0666"))
        );
    }

    #[test]
    fn helpers() {
        assert_eq!(strip_sudo_comment("a # b"), "a");
        assert_eq!(strip_sudo_comment("#1000 ALL"), "#1000 ALL");
        assert_eq!(split_defaults("a, b=\"x,y\", !c"), ["a", "b=\"x,y\"", "!c"]);
        assert!(env_risk("env_keep=\"PYTHONPATH\""));
        assert!(!env_risk("env_keep += \"HOME\""));
        assert!(!env_risk("env_reset"));
    }

    #[test]
    fn live_reads_or_skips() {
        let ctx = Context::new(Path::new("/"), Config::default());
        let o = run("sudo-nopasswd-all", &ctx);
        assert!(!o.message.is_empty());
    }
}
