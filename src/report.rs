//! The readable report: sections per category with [ OK ], [ Warning ]
//! and [ Skipped ] per check, then a summary. JSON comes straight from
//! serde.

use std::io::{self, Write};

use crate::check::{Category, CheckResult, Report, Status};

/// Column where the status starts.
const STATUS_COL: usize = 80;
/// Detail lines shown per check unless verbose.
const MAX_DETAILS: usize = 20;

pub struct Style {
    pub colour: bool,
    pub verbose: bool,
    pub quiet: bool,
}

impl Style {
    fn paint(&self, code: &str, s: &str) -> String {
        if self.colour {
            format!("\x1b[{code}m{s}\x1b[0m")
        } else {
            s.to_string()
        }
    }

    fn status(&self, st: Status) -> String {
        let (code, word) = match st {
            Status::Ok => ("32", "OK"),
            Status::Warning => ("31", "Warning"),
            Status::Skipped => ("33", "Skipped"),
        };
        format!("[ {} ]", self.paint(code, word))
    }
}

/// Wraps text at `width` columns, each line prefixed with `indent`.
pub fn wrap(text: &str, indent: &str, width: usize) -> Vec<String> {
    let mut lines = Vec::new();
    let mut cur = String::new();
    for w in text.split_whitespace() {
        if !cur.is_empty() && indent.len() + cur.len() + 1 + w.len() > width {
            lines.push(format!("{indent}{cur}"));
            cur.clear();
        }
        if !cur.is_empty() {
            cur.push(' ');
        }
        cur.push_str(w);
    }
    if !cur.is_empty() {
        lines.push(format!("{indent}{cur}"));
    }
    lines
}

/// Writes results as they come in, with a heading for each category.
pub struct TextWriter<'a> {
    out: &'a mut dyn Write,
    style: Style,
    last: Option<Category>,
}

impl<'a> TextWriter<'a> {
    pub fn new(out: &'a mut dyn Write, style: Style) -> TextWriter<'a> {
        TextWriter {
            out,
            style,
            last: None,
        }
    }

    pub fn header(&mut self, root: &str, privileged: bool) -> io::Result<()> {
        if self.style.quiet {
            return Ok(());
        }
        let who = if privileged {
            "as root"
        } else {
            "unprivileged"
        };
        let target = if root == "/" {
            "the running system".to_string()
        } else {
            format!("{root} (--root)")
        };
        writeln!(
            self.out,
            "{} {} checking {target}, {who}",
            self.style.paint("1", "rkhunter-rs"),
            env!("CARGO_PKG_VERSION")
        )
    }

    pub fn result(&mut self, r: &CheckResult) -> io::Result<()> {
        if self.style.quiet {
            return self.quiet(r);
        }
        if self.last != Some(r.category) {
            self.last = Some(r.category);
            writeln!(self.out)?;
            writeln!(self.out, "{}", self.style.paint("1;36", r.category.title()))?;
        }
        let desc = format!("  {}", r.description);
        let pad = STATUS_COL.saturating_sub(desc.chars().count()).max(1);
        writeln!(
            self.out,
            "{desc}{}{}",
            " ".repeat(pad),
            self.style.status(r.status)
        )?;
        let show = match r.status {
            Status::Ok => self.style.verbose,
            Status::Warning | Status::Skipped => true,
        };
        if !show {
            return Ok(());
        }
        writeln!(self.out, "      {}", r.message)?;
        if r.status == Status::Skipped {
            return Ok(());
        }
        let limit = if self.style.verbose {
            usize::MAX
        } else {
            MAX_DETAILS
        };
        for d in r.details.iter().take(limit) {
            writeln!(self.out, "        {d}")?;
        }
        if r.details.len() > limit {
            writeln!(
                self.out,
                "        ... and {} more (--verbose or --json for all)",
                r.details.len() - limit
            )?;
        }
        if r.status == Status::Warning {
            let lines = wrap(&format!("Fix: {}", r.remediation), "      ", 90);
            for l in lines {
                writeln!(self.out, "{}", self.style.paint("2", &l))?;
            }
        }
        Ok(())
    }

    fn quiet(&mut self, r: &CheckResult) -> io::Result<()> {
        if r.status != Status::Warning {
            return Ok(());
        }
        writeln!(
            self.out,
            "{}: [{}] {}: {}",
            self.style.paint("31", "Warning"),
            r.severity.name(),
            r.id,
            r.message
        )?;
        for d in &r.details {
            writeln!(self.out, "         {d}")?;
        }
        Ok(())
    }

    pub fn summary(&mut self, rep: &Report) -> io::Result<()> {
        if self.style.quiet {
            return Ok(());
        }
        let s = &rep.summary;
        writeln!(self.out)?;
        writeln!(self.out, "{}", self.style.paint("1;36", "Summary"))?;
        writeln!(self.out, "  Checks run:  {:>4}", s.total)?;
        writeln!(self.out, "  OK:          {:>4}", s.ok)?;
        writeln!(self.out, "  Warnings:    {:>4}", s.warning)?;
        writeln!(self.out, "  Skipped:     {:>4}", s.skipped)?;
        writeln!(
            self.out,
            "  Time:        {:>4}.{} s",
            rep.duration_ms / 1000,
            rep.duration_ms % 1000 / 100
        )?;
        let warns: Vec<&CheckResult> = rep
            .results
            .iter()
            .filter(|r| r.status == Status::Warning)
            .collect();
        if !warns.is_empty() {
            writeln!(self.out)?;
            writeln!(self.out, "  Warnings:")?;
            let w = warns.iter().map(|r| r.id.len()).max().unwrap_or(0);
            for r in warns {
                writeln!(
                    self.out,
                    "    {:<8} {:<w$}  {}",
                    format!("[{}]", r.severity.name()),
                    r.id,
                    r.description
                )?;
            }
        }
        if !rep.privileged && s.skipped > 0 {
            writeln!(self.out)?;
            writeln!(
                self.out,
                "  Some checks need root to read every file and process."
            )?;
        }
        Ok(())
    }
}

/// The whole report as pretty JSON.
pub fn json(rep: &Report) -> String {
    serde_json::to_string_pretty(rep).expect("report serializes")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::check::{Severity, Summary};

    fn result(st: Status, details: usize) -> CheckResult {
        CheckResult {
            id: "x-check".into(),
            category: Category::Ssh,
            severity: Severity::High,
            description: "Something holds".into(),
            status: st,
            message: "found it".into(),
            details: (0..details).map(|i| format!("d{i}")).collect(),
            remediation: "Fix it.".into(),
        }
    }

    fn report(results: Vec<CheckResult>, privileged: bool) -> Report {
        Report {
            tool: "rkhunter-rs",
            version: "0.1.0",
            schema: 1,
            root: "/".into(),
            started: "2026-12-15T00:00:00Z".into(),
            duration_ms: 1234,
            privileged,
            summary: Summary {
                total: results.len(),
                ok: 1,
                warning: 1,
                skipped: 1,
            },
            results,
        }
    }

    fn render(style: Style, results: Vec<CheckResult>) -> String {
        let mut buf = Vec::new();
        {
            let mut w = TextWriter::new(&mut buf, style);
            w.header("/srv/image", false).unwrap();
            for r in &results {
                w.result(r).unwrap();
            }
            w.summary(&report(results, false)).unwrap();
        }
        String::from_utf8(buf).unwrap()
    }

    #[test]
    fn text_report() {
        let out = render(
            Style {
                colour: false,
                verbose: false,
                quiet: false,
            },
            vec![
                result(Status::Ok, 2),
                result(Status::Warning, 25),
                result(Status::Skipped, 0),
            ],
        );
        assert!(out.starts_with(
            "rkhunter-rs 0.1.0 checking /srv/image (--root), unprivileged\n\nSSH server\n"
        ));
        assert!(out.contains(&format!("  Something holds{}[ OK ]\n", " ".repeat(63))));
        assert!(out.contains("[ Warning ]\n      found it\n        d0\n"));
        assert!(out.contains("        ... and 5 more (--verbose or --json for all)\n"));
        assert!(out.contains("      Fix: Fix it.\n"));
        assert!(out.contains("[ Skipped ]\n      found it\n"));
        assert!(out.contains("  Time:           1.2 s\n"));
        assert!(out.contains("    [high]   x-check  Something holds\n"));
        assert!(out.contains("need root"));
        assert!(!out.contains('\x1b'));
    }

    #[test]
    fn verbose_colour_and_quiet() {
        let out = render(
            Style {
                colour: true,
                verbose: true,
                quiet: false,
            },
            vec![result(Status::Ok, 2), result(Status::Warning, 25)],
        );
        assert!(out.contains("\x1b[32mOK\x1b[0m"));
        assert!(out.contains("        d24\n"));
        assert!(out.contains("      found it\n        d0\n        d1\n"));
        let out = render(
            Style {
                colour: false,
                verbose: false,
                quiet: true,
            },
            vec![result(Status::Ok, 2), result(Status::Warning, 2)],
        );
        assert_eq!(
            out,
            "Warning: [high] x-check: found it\n         d0\n         d1\n"
        );
    }

    #[test]
    fn wrapping() {
        assert_eq!(wrap("aa bb cc", "> ", 7), ["> aa bb", "> cc"]);
        assert!(wrap("", "", 10).is_empty());
    }

    #[test]
    fn json_keys() {
        let j = json(&report(vec![result(Status::Warning, 1)], true));
        let v: serde_json::Value = serde_json::from_str(&j).unwrap();
        assert_eq!(v["results"][0]["status"], "warning");
        assert_eq!(v["results"][0]["category"], "ssh");
        assert_eq!(v["results"][0]["severity"], "high");
    }
}
