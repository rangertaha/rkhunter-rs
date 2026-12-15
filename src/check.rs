//! Checks, their results and the run over a selection of them.

use std::fmt;
use std::time::Instant;

use serde::Serialize;

use crate::context::Context;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Category {
    Baseline,
    Hidden,
    Rootkit,
    System,
    Ssh,
    Sudo,
    Kernel,
    Accounts,
}

impl Category {
    pub const ALL: [Category; 8] = [
        Category::Baseline,
        Category::Hidden,
        Category::Rootkit,
        Category::System,
        Category::Ssh,
        Category::Sudo,
        Category::Kernel,
        Category::Accounts,
    ];

    pub fn name(self) -> &'static str {
        match self {
            Category::Baseline => "baseline",
            Category::Hidden => "hidden",
            Category::Rootkit => "rootkit",
            Category::System => "system",
            Category::Ssh => "ssh",
            Category::Sudo => "sudo",
            Category::Kernel => "kernel",
            Category::Accounts => "accounts",
        }
    }

    /// The section heading in the text report.
    pub fn title(self) -> &'static str {
        match self {
            Category::Baseline => "File baseline",
            Category::Hidden => "Hidden processes, ports and modules",
            Category::Rootkit => "Known rootkit files and modules",
            Category::System => "System files and processes",
            Category::Ssh => "SSH server",
            Category::Sudo => "sudo",
            Category::Kernel => "Kernel parameters",
            Category::Accounts => "Accounts and file permissions",
        }
    }

    pub fn parse(s: &str) -> Option<Category> {
        Category::ALL.into_iter().find(|c| c.name() == s)
    }
}

impl fmt::Display for Category {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Low,
    Medium,
    High,
}

impl Severity {
    pub fn name(self) -> &'static str {
        match self {
            Severity::Low => "low",
            Severity::Medium => "medium",
            Severity::High => "high",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Status {
    Ok,
    Warning,
    Skipped,
}

/// What a check found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Outcome {
    pub status: Status,
    /// One line: what was found, or why the check was skipped.
    pub message: String,
    /// Files, processes, ports or settings behind a warning, one per line.
    pub details: Vec<String>,
}

impl Outcome {
    pub fn ok(msg: impl Into<String>) -> Outcome {
        Outcome {
            status: Status::Ok,
            message: msg.into(),
            details: Vec::new(),
        }
    }

    pub fn warn(msg: impl Into<String>, details: Vec<String>) -> Outcome {
        Outcome {
            status: Status::Warning,
            message: msg.into(),
            details,
        }
    }

    pub fn skip(reason: impl Into<String>) -> Outcome {
        Outcome {
            status: Status::Skipped,
            message: reason.into(),
            details: Vec::new(),
        }
    }

    /// Adds detail lines (to an OK result, for --verbose and JSON).
    pub fn with(mut self, details: Vec<String>) -> Outcome {
        self.details = details;
        self
    }

    /// Warning when `bad` is not empty, OK with `ok_msg` otherwise.
    pub fn from_list(bad: Vec<String>, warn_msg: impl Into<String>, ok_msg: &str) -> Outcome {
        if bad.is_empty() {
            Outcome::ok(ok_msg)
        } else {
            Outcome::warn(warn_msg, bad)
        }
    }
}

type RunFn = Box<dyn Fn(&Context) -> Outcome>;

/// A check: its description and the function that runs it.
pub struct Check {
    pub id: &'static str,
    pub category: Category,
    pub severity: Severity,
    pub description: &'static str,
    pub remediation: &'static str,
    /// Off unless named with --only or in check.enable (slow checks).
    pub default_enabled: bool,
    pub run: RunFn,
}

impl Check {
    pub fn new(
        id: &'static str,
        category: Category,
        severity: Severity,
        description: &'static str,
        remediation: &'static str,
        run: impl Fn(&Context) -> Outcome + 'static,
    ) -> Check {
        Check {
            id,
            category,
            severity,
            description,
            remediation,
            default_enabled: true,
            run: Box::new(run),
        }
    }

    pub fn off_by_default(mut self) -> Check {
        self.default_enabled = false;
        self
    }
}

/// The result of one check, as reported.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CheckResult {
    pub id: String,
    pub category: Category,
    pub severity: Severity,
    pub description: String,
    pub status: Status,
    pub message: String,
    pub details: Vec<String>,
    pub remediation: String,
}

/// Which checks to run.
#[derive(Debug, Clone, Default)]
pub struct Selection {
    pub categories: Vec<Category>,
    pub only: Vec<String>,
    pub skip: Vec<String>,
}

impl Selection {
    /// Checks unknown ids in --only and --skip.
    pub fn validate(&self, checks: &[Check]) -> Result<(), String> {
        for id in self.only.iter().chain(&self.skip) {
            if !checks.iter().any(|c| c.id == id) {
                return Err(format!(
                    "unknown check id: {id} (see rkhunter-rs list-checks)"
                ));
            }
        }
        Ok(())
    }

    pub fn wants(&self, c: &Check, enabled: &[String]) -> bool {
        if self.skip.iter().any(|s| s == c.id) {
            return false;
        }
        if !self.categories.is_empty() && !self.categories.contains(&c.category) {
            return false;
        }
        if !self.only.is_empty() {
            return self.only.iter().any(|s| s == c.id);
        }
        c.default_enabled || enabled.iter().any(|s| s == c.id)
    }
}

/// A finished run.
#[derive(Debug, Clone, Serialize)]
pub struct Report {
    pub tool: &'static str,
    pub version: &'static str,
    pub schema: u32,
    pub root: String,
    pub started: String,
    pub duration_ms: u64,
    pub privileged: bool,
    pub summary: Summary,
    pub results: Vec<CheckResult>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Summary {
    pub total: usize,
    pub ok: usize,
    pub warning: usize,
    pub skipped: usize,
}

impl Report {
    pub fn warnings(&self) -> usize {
        self.summary.warning
    }
}

/// Runs the selected checks in order. `each` is called with every result
/// as it comes in, so a report can be printed while the run goes on.
pub fn run(
    ctx: &Context,
    checks: &[Check],
    sel: &Selection,
    mut each: impl FnMut(&CheckResult),
) -> Report {
    let start = Instant::now();
    let mut skip = sel.clone();
    skip.skip.extend(ctx.config.check.skip.iter().cloned());
    let mut results = Vec::new();
    let mut summary = Summary::default();
    for c in checks {
        if !skip.wants(c, &ctx.config.check.enable) {
            continue;
        }
        let o = (c.run)(ctx);
        summary.total += 1;
        match o.status {
            Status::Ok => summary.ok += 1,
            Status::Warning => summary.warning += 1,
            Status::Skipped => summary.skipped += 1,
        }
        let r = CheckResult {
            id: c.id.into(),
            category: c.category,
            severity: c.severity,
            description: c.description.into(),
            status: o.status,
            message: o.message,
            details: o.details,
            remediation: c.remediation.into(),
        };
        each(&r);
        results.push(r);
    }
    Report {
        tool: "rkhunter-rs",
        version: env!("CARGO_PKG_VERSION"),
        schema: 1,
        root: ctx.root.to_string_lossy().into_owned(),
        started: crate::util::rfc3339(ctx.now),
        duration_ms: start.elapsed().as_millis() as u64,
        privileged: ctx.privileged,
        summary,
        results,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;

    fn dummy(id: &'static str, cat: Category, st: Status) -> Check {
        Check::new(id, cat, Severity::Low, "d", "r", move |_| Outcome {
            status: st,
            message: "m".into(),
            details: vec![],
        })
    }

    #[test]
    fn selection_and_summary() {
        let checks = vec![
            dummy("a", Category::Ssh, Status::Ok),
            dummy("b", Category::Ssh, Status::Warning),
            dummy("c", Category::Kernel, Status::Skipped),
            dummy("d", Category::Kernel, Status::Ok).off_by_default(),
        ];
        let dir = tempfile::tempdir().unwrap();
        let ctx = Context::new(dir.path(), Config::default());
        let r = run(&ctx, &checks, &Selection::default(), |_| {});
        assert_eq!(
            r.summary,
            Summary {
                total: 3,
                ok: 1,
                warning: 1,
                skipped: 1
            }
        );
        assert_eq!(r.warnings(), 1);
        let sel = Selection {
            categories: vec![Category::Kernel],
            ..Default::default()
        };
        assert_eq!(run(&ctx, &checks, &sel, |_| {}).summary.total, 1);
        let sel = Selection {
            only: vec!["d".into()],
            ..Default::default()
        };
        assert_eq!(run(&ctx, &checks, &sel, |_| {}).results[0].id, "d");
        let sel = Selection {
            skip: vec!["a".into(), "b".into()],
            ..Default::default()
        };
        assert_eq!(run(&ctx, &checks, &sel, |_| {}).summary.total, 1);
        let bad = Selection {
            only: vec!["zzz".into()],
            ..Default::default()
        };
        assert!(bad.validate(&checks).is_err());
        assert!(sel.validate(&checks).is_ok());

        let mut cfg = Config::default();
        cfg.check.enable = vec!["d".into()];
        cfg.check.skip = vec!["a".into()];
        let ctx = Context::new(dir.path(), cfg);
        let r = run(&ctx, &checks, &Selection::default(), |_| {});
        let ids: Vec<_> = r.results.iter().map(|x| x.id.as_str()).collect();
        assert_eq!(ids, ["b", "c", "d"]);
    }

    #[test]
    fn names() {
        for c in Category::ALL {
            assert_eq!(Category::parse(c.name()), Some(c));
            assert!(!c.title().is_empty());
            assert_eq!(c.to_string(), c.name());
        }
        assert_eq!(Category::parse("x"), None);
        assert_eq!(Severity::High.name(), "high");
        assert_eq!(Outcome::from_list(vec![], "w", "fine").status, Status::Ok);
        assert_eq!(
            Outcome::from_list(vec!["x".into()], "w", "fine").status,
            Status::Warning
        );
        assert_eq!(Outcome::ok("x").with(vec!["y".into()]).details, ["y"]);
    }
}
