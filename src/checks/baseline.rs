//! Baseline checks: the recorded files and the package manager's own
//! verification.

use std::path::Path;
use std::process::Command;

use crate::baseline;
use crate::check::{Category, Check, Outcome, Severity};
use crate::context::Context;
use crate::util;

pub fn checks() -> Vec<Check> {
    vec![
        Check::new(
            "baseline-files",
            Category::Baseline,
            Severity::High,
            "System binaries and config files match the baseline",
            "Find out why each file changed: a package upgrade or an admin edit is \
             expected, anything else is not. Compare with the package manager \
             (dpkg --verify, rpm -Va) and reinstall the package if in doubt. \
             Record a new baseline with `rkhunter-rs baseline` once the changes are explained.",
            baseline_files,
        ),
        Check::new(
            "package-verify",
            Category::Baseline,
            Severity::High,
            "Package manager verification of installed files (dpkg --verify, rpm -Va)",
            "Reinstall the packages that own the changed files (apt install --reinstall, \
             dnf reinstall) after finding out how they changed.",
            package_verify,
        )
        .off_by_default(),
    ]
}

fn no_baseline(ctx: &Context, e: &std::io::Error) -> Outcome {
    Outcome::skip(format!(
        "no baseline at {} ({}); run `rkhunter-rs baseline` first",
        ctx.state.display(),
        util::why(e)
    ))
}

fn baseline_files(ctx: &Context) -> Outcome {
    let b = match baseline::load(&ctx.state) {
        Ok(b) => b,
        Err(e) => return no_baseline(ctx, &e),
    };
    let changes = baseline::compare(ctx, &b);
    if changes.is_empty() {
        Outcome::ok(format!(
            "{} files match the baseline of {}",
            b.files.len(),
            b.created
        ))
    } else {
        Outcome::warn(
            format!(
                "{} of {} files changed since the baseline of {}",
                changes.len(),
                b.files.len(),
                b.created
            ),
            changes,
        )
    }
}

/// A file the package manager reports.
#[derive(Debug, PartialEq, Eq)]
pub struct Verified {
    pub flags: String,
    pub conffile: bool,
    pub path: String,
}

/// Parses `dpkg --verify` or `rpm -Va` output. Both print a flags column
/// (`??5??????` or `S.5....T.`, or `missing`), an optional attribute
/// letter (`c` for config files) and the path.
pub fn parse_verify(text: &str) -> Vec<Verified> {
    let mut out = Vec::new();
    for line in text.lines() {
        let mut parts = line.split_whitespace();
        let Some(flags) = parts.next() else {
            continue;
        };
        let rest: Vec<&str> = parts.collect();
        let (attr, path) = match rest.as_slice() {
            [p] => ("", *p),
            [a, p] if a.len() == 1 => (*a, *p),
            _ => continue,
        };
        if !path.starts_with('/') {
            continue;
        }
        out.push(Verified {
            flags: flags.to_string(),
            conffile: attr == "c",
            path: path.to_string(),
        });
    }
    out
}

/// Whether a verify line means the contents or the owner/mode changed or
/// the file is gone. Timestamp-only changes are left out.
fn significant(v: &Verified) -> bool {
    if v.flags == "missing" {
        return true;
    }
    v.flags.contains('5') || v.flags.contains('M') || v.flags.contains('U') || v.flags.contains('G')
}

fn package_verify(ctx: &Context) -> Outcome {
    let root = ctx.root.to_string_lossy().into_owned();
    let tools: [(&str, Vec<String>); 2] = [
        ("dpkg", vec![format!("--root={root}"), "--verify".into()]),
        ("rpm", vec!["--root".into(), root.clone(), "-Va".into()]),
    ];
    let have = |db: &str| ctx.path(db).exists();
    for (tool, args) in tools {
        let db = if tool == "dpkg" {
            "/var/lib/dpkg/status"
        } else {
            "/var/lib/rpm"
        };
        if !have(db) || !in_path(tool) {
            continue;
        }
        let out = match Command::new(tool).args(&args).output() {
            Ok(o) => o,
            Err(e) => return Outcome::skip(format!("could not run {tool}: {e}")),
        };
        let text = String::from_utf8_lossy(&out.stdout);
        let bad: Vec<String> = parse_verify(&text)
            .into_iter()
            .filter(|v| significant(v) && (ctx.config.baseline.package_conffiles || !v.conffile))
            .map(|v| format!("{} {}", v.flags, v.path))
            .collect();
        return Outcome::from_list(
            bad,
            format!("{tool} reports changed or missing package files"),
            &format!("{tool} reports no changed package files"),
        );
    }
    Outcome::skip("neither dpkg nor rpm (with its database) is available")
}

/// Whether a program is in $PATH.
pub fn in_path(prog: &str) -> bool {
    std::env::var_os("PATH").is_some_and(|p| {
        std::env::split_paths(&p).any(|d| {
            let f = d.join(prog);
            Path::new(&f).is_file()
        })
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verify_output() {
        let dpkg = "??5??????   /usr/bin/ls\n??5?????? c /etc/ssh/sshd_config\nmissing     /usr/share/doc/x\n?????????   /usr/bin/ok\n";
        let v = parse_verify(dpkg);
        assert_eq!(v.len(), 4);
        assert_eq!(v[0].path, "/usr/bin/ls");
        assert!(!v[0].conffile);
        assert!(v[1].conffile);
        assert!(significant(&v[0]));
        assert!(significant(&v[2]));
        assert!(!significant(&v[3]));
        let rpm = "S.5....T.  c /etc/sudoers\n.M.......    /usr/bin/su\n.......T.    /usr/lib/x\ngarbage line here too\n";
        let v = parse_verify(rpm);
        assert_eq!(v.len(), 3);
        assert!(v[0].conffile && significant(&v[0]));
        assert!(significant(&v[1]));
        assert!(!significant(&v[2]));
    }

    #[test]
    fn path_lookup() {
        assert!(in_path("sh"));
        assert!(!in_path("rkhunter-rs-no-such-tool"));
    }

    #[test]
    fn package_verify_without_tools() {
        let dir = tempfile::tempdir().unwrap();
        let ctx = Context::new(dir.path(), crate::config::Config::default());
        assert_eq!(package_verify(&ctx).status, crate::check::Status::Skipped);
    }
}
