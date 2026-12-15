//! The command line: `check`, `baseline` and `list-checks`.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use clap::{Args as ClapArgs, CommandFactory, Parser, Subcommand};

use crate::baseline;
use crate::check::{self, Category, Selection};
use crate::checks;
use crate::config::{self, Config};
use crate::context::Context;
use crate::report::{self, Style, TextWriter};

pub const BIN: &str = "rkhunter-rs";

/// No warnings.
pub const EXIT_OK: i32 = 0;
/// At least one check reported a warning.
pub const EXIT_WARN: i32 = 1;
/// Bad arguments, an unreadable config, or output that could not be written.
pub const EXIT_ERROR: i32 = 2;

const AFTER: &str = "\
Exit status: 0 when no check warned, 1 when at least one did, 2 on errors \
(bad arguments, an unreadable config file, a state or report file that \
could not be written).

Run as root for the full picture: unprivileged runs skip what they cannot \
read (/etc/shadow, sudoers, other users' processes) and say why.";

#[derive(Debug, Parser)]
#[command(
    name = "rkhunter-rs",
    version,
    about = "Audit a Linux host for rootkits, tampering and weak settings",
    long_about = "Audits a Linux host for rootkits, tampering and weak settings: a baseline \
                  of system binaries and config files, processes, ports and kernel modules \
                  hidden from /proc, known rootkit files and modules, suspicious system \
                  files and processes, and ssh, sudo, kernel and account hardening.",
    after_help = AFTER
)]
pub struct Args {
    #[command(subcommand)]
    pub command: Option<Cmd>,

    /// Audit a mounted image or chroot at DIR instead of the running system
    /// (process, port and live kernel checks are skipped)
    #[arg(long, global = true, value_name = "DIR")]
    pub root: Option<PathBuf>,

    /// Config file [default: /etc/rkhunter-rs/config.toml]
    #[arg(long, global = true, value_name = "FILE")]
    pub config: Option<PathBuf>,

    /// Baseline state file [default: /var/lib/rkhunter-rs/baseline.json]
    #[arg(long, global = true, value_name = "FILE")]
    pub state: Option<PathBuf>,

    /// No colours in the output
    #[arg(long = "no-colour", visible_alias = "no-color", global = true)]
    pub no_colour: bool,

    /// Print the man page
    #[arg(long, hide = true)]
    pub man: bool,

    /// Print a completion script for a shell
    #[arg(long, hide = true, value_name = "SHELL")]
    pub completions: Option<clap_complete::Shell>,
}

#[derive(Debug, Subcommand)]
pub enum Cmd {
    /// Run the checks
    Check(CheckArgs),
    /// Record hashes and attributes of system files and the SUID/SGID inventory
    Baseline {
        /// Print nothing on success
        #[arg(short, long)]
        quiet: bool,
    },
    /// List the checks with their category and severity
    ListChecks {
        /// Only checks of these categories (comma separated)
        #[arg(long, value_delimiter = ',', value_name = "CATEGORY")]
        category: Vec<String>,
        /// Print JSON
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, ClapArgs)]
pub struct CheckArgs {
    /// Only checks of these categories: baseline, hidden, rootkit, system,
    /// ssh, sudo, kernel, accounts (comma separated)
    #[arg(long, value_delimiter = ',', value_name = "CATEGORY")]
    pub category: Vec<String>,

    /// Leave out these checks (comma separated ids)
    #[arg(long, value_delimiter = ',', value_name = "ID")]
    pub skip: Vec<String>,

    /// Run only these checks (comma separated ids)
    #[arg(long, value_delimiter = ',', value_name = "ID")]
    pub only: Vec<String>,

    /// Print the full report as JSON
    #[arg(long)]
    pub json: bool,

    /// Also write the full JSON report to FILE
    #[arg(long, value_name = "FILE")]
    pub report_file: Option<PathBuf>,

    /// Print only warnings
    #[arg(short, long, conflicts_with = "json")]
    pub quiet: bool,

    /// Show details of every check, not only of warnings
    #[arg(short, long)]
    pub verbose: bool,

    /// Probe every TCP and UDP port, not only the unprivileged ones (root only)
    #[arg(long)]
    pub all_ports: bool,
}

/// The clap command, for the man page and completions.
pub fn command() -> clap::Command {
    Args::command()
}

/// Escapes text for roff: backslashes, dashes (so options copy as typed)
/// and a leading dot or quote.
fn roff(text: &str) -> String {
    let t = text.replace('\\', "\\e").replace('-', "\\-");
    if t.starts_with('.') || t.starts_with('\'') {
        format!("\\&{t}")
    } else {
        t
    }
}

/// One man page for the program and its subcommands, with the list of
/// checks, the files it reads and writes, and the exit status.
pub fn man_page() -> std::io::Result<Vec<u8>> {
    let cmd = command();
    let man = clap_mangen::Man::new(cmd.clone());
    let mut page = Vec::new();
    man.render_title(&mut page)?;
    man.render_name_section(&mut page)?;
    page.extend_from_slice(
        b".SH SYNOPSIS\n\\fBrkhunter\\-rs\\fR [\\fIGLOBAL OPTIONS\\fR] \\fBcheck\\fR|\\fBbaseline\\fR|\\fBlist\\-checks\\fR [\\fIOPTIONS\\fR]\n",
    );
    man.render_description_section(&mut page)?;
    let mut opts = Vec::new();
    man.render_options_section(&mut opts)?;
    page.extend_from_slice(
        &String::from_utf8_lossy(&opts)
            .replacen(".SH OPTIONS", ".SH \"GLOBAL OPTIONS\"", 1)
            .into_bytes(),
    );
    page.extend_from_slice(b".SH COMMANDS\n");
    for sub in cmd.get_subcommands().filter(|s| s.get_name() != "help") {
        let about = sub.get_about().map(|a| a.to_string()).unwrap_or_default();
        page.extend_from_slice(
            format!(".SS {}\n{}\n", roff(sub.get_name()), roff(&about)).as_bytes(),
        );
        for a in sub
            .get_arguments()
            .filter(|a| !a.is_global_set() && !a.is_hide_set())
        {
            let mut flag = Vec::new();
            if let Some(c) = a.get_short() {
                flag.push(format!("\\-{c}"));
            }
            if let Some(l) = a.get_long() {
                flag.push(format!("\\-\\-{}", roff(l)));
            }
            if flag.is_empty() {
                continue;
            }
            let mut head = flag.join(", ");
            if a.get_action().takes_values()
                && let Some(v) = a.get_value_names().and_then(|v| v.first())
            {
                head.push_str(&format!(" \\fI{}\\fR", roff(v)));
            }
            let help = a.get_help().map(|h| h.to_string()).unwrap_or_default();
            page.extend_from_slice(format!(".TP\n\\fB{head}\\fR\n{}\n", roff(&help)).as_bytes());
        }
    }
    page.extend_from_slice(b".SH CHECKS\n");
    for c in checks::all() {
        let off = if c.default_enabled {
            ""
        } else {
            " (off by default)"
        };
        page.extend_from_slice(
            format!(
                ".TP\n\\fB{}\\fR ({}, {}){off}\n{}\n",
                roff(c.id),
                c.category.name(),
                c.severity.name(),
                roff(c.description)
            )
            .as_bytes(),
        );
    }
    let files = [
        (
            "/etc/rkhunter\\-rs/config.toml",
            "The config file (see \\-\\-config).",
        ),
        (
            "/var/lib/rkhunter\\-rs/baseline.json",
            "The baseline written by \\fBbaseline\\fR and read by \\fBcheck\\fR (see \\-\\-state).",
        ),
        (
            "/usr/share/doc/rkhunter\\-rs/examples",
            "A systemd service and timer and a cron entry for daily runs, not enabled.",
        ),
    ];
    page.extend_from_slice(b".SH FILES\n");
    for (f, d) in files {
        page.extend_from_slice(format!(".TP\n\\fI{f}\\fR\n{d}\n").as_bytes());
    }
    page.extend_from_slice(
        format!(
            ".SH \"EXIT STATUS\"\n{}\n.SH \"SEE ALSO\"\nrkhunter(8), chkrootkit(8), unhide(8), lynis(8), sshd_config(5), sudoers(5), sysctl(8)\n",
            roff(AFTER.split("\n\n").next().unwrap_or(""))
        )
        .as_bytes(),
    );
    man.render_version_section(&mut page)?;
    Ok(page)
}

fn fail(err: &mut dyn Write, msg: &str) -> i32 {
    let _ = writeln!(err, "{BIN}: {msg}");
    EXIT_ERROR
}

/// Runs the program: parses `argv` (without the program name), runs the
/// subcommand and writes its output. `tty` says whether stdout is a
/// terminal, for colours. Returns the exit status.
pub fn run(argv: &[String], out: &mut dyn Write, err: &mut dyn Write, tty: bool) -> i32 {
    let args =
        match Args::try_parse_from(std::iter::once(BIN.to_string()).chain(argv.iter().cloned())) {
            Ok(a) => a,
            Err(e) => {
                let text = e.render().to_string();
                return if e.use_stderr() {
                    let _ = write!(err, "{text}");
                    EXIT_ERROR
                } else {
                    let _ = write!(out, "{text}");
                    EXIT_OK
                };
            }
        };
    if args.man {
        return match man_page().and_then(|p| out.write_all(&p)) {
            Ok(()) => EXIT_OK,
            Err(e) => fail(err, &e.to_string()),
        };
    }
    if let Some(shell) = args.completions {
        clap_complete::generate(shell, &mut command(), BIN, out);
        return EXIT_OK;
    }
    let Some(cmd) = &args.command else {
        let _ = write!(err, "{}", command().render_help());
        return EXIT_ERROR;
    };
    let forced = std::env::var_os("CLICOLOR_FORCE").is_some_and(|v| !v.is_empty() && v != "0");
    let colour = (tty || forced) && !args.no_colour && std::env::var_os("NO_COLOR").is_none();

    if let Cmd::ListChecks { category, json } = cmd {
        return list_checks(category, *json, out, err);
    }

    let (cfg_path, explicit) = match &args.config {
        Some(p) => (p.clone(), true),
        None => (PathBuf::from(config::DEFAULT_PATH), false),
    };
    let cfg = match Config::load(&cfg_path, explicit) {
        Ok(c) => c,
        Err(e) => return fail(err, &e),
    };
    let root = args.root.clone().unwrap_or_else(|| PathBuf::from("/"));
    if !root.is_dir() {
        return fail(err, &format!("--root {}: not a directory", root.display()));
    }
    let root = fs::canonicalize(&root).unwrap_or(root);
    let mut ctx = Context::new(&root, cfg);
    if let Some(s) = &args.state {
        ctx.state = s.clone();
    }

    match cmd {
        Cmd::Baseline { quiet } => record(&ctx, *quiet, out, err),
        Cmd::Check(c) => {
            ctx.all_ports = c.all_ports;
            run_check(&ctx, c, colour, out, err)
        }
        Cmd::ListChecks { .. } => unreachable!("handled above"),
    }
}

fn parse_categories(names: &[String]) -> Result<Vec<Category>, String> {
    names
        .iter()
        .map(|n| {
            Category::parse(n).ok_or_else(|| {
                let all: Vec<&str> = Category::ALL.iter().map(|c| c.name()).collect();
                format!("unknown category: {n} (one of {})", all.join(", "))
            })
        })
        .collect()
}

fn list_checks(category: &[String], json: bool, out: &mut dyn Write, err: &mut dyn Write) -> i32 {
    let cats = match parse_categories(category) {
        Ok(c) => c,
        Err(e) => return fail(err, &e),
    };
    let list: Vec<_> = checks::all()
        .into_iter()
        .filter(|c| cats.is_empty() || cats.contains(&c.category))
        .collect();
    let r = if json {
        let v: Vec<serde_json::Value> = list
            .iter()
            .map(|c| {
                serde_json::json!({
                    "id": c.id,
                    "category": c.category,
                    "severity": c.severity,
                    "description": c.description,
                    "remediation": c.remediation,
                    "default": c.default_enabled,
                })
            })
            .collect();
        writeln!(
            out,
            "{}",
            serde_json::to_string_pretty(&v).unwrap_or_default()
        )
    } else {
        let w = list.iter().map(|c| c.id.len()).max().unwrap_or(2);
        let mut text = format!(
            "{:<w$}  {:<8}  {:<8}  DESCRIPTION\n",
            "ID", "CATEGORY", "SEVERITY"
        );
        for c in &list {
            let off = if c.default_enabled {
                ""
            } else {
                " (off by default)"
            };
            text.push_str(&format!(
                "{:<w$}  {:<8}  {:<8}  {}{off}\n",
                c.id,
                c.category.name(),
                c.severity.name(),
                c.description
            ));
        }
        out.write_all(text.as_bytes())
    };
    match r {
        Ok(()) => EXIT_OK,
        Err(e) => fail(err, &e.to_string()),
    }
}

fn record(ctx: &Context, quiet: bool, out: &mut dyn Write, err: &mut dyn Write) -> i32 {
    let b = baseline::record(ctx);
    if let Err(e) = baseline::save(&b, &ctx.state) {
        let hint = if e.kind() == std::io::ErrorKind::PermissionDenied {
            " (run as root or pick a path with --state)"
        } else {
            ""
        };
        return fail(err, &format!("{}: {e}{hint}", ctx.state.display()));
    }
    let unhashed = b
        .files
        .values()
        .filter(|e| e.sha256.is_none() && e.kind == "file")
        .count();
    if !quiet {
        let mut msg = format!(
            "Recorded {} files and {} SUID/SGID files in {}",
            b.files.len(),
            b.suid.len(),
            ctx.state.display()
        );
        if unhashed > 0 {
            msg.push_str(&format!(
                "\n{unhashed} files could not be read and have no hash (run as root to hash them)"
            ));
        }
        let _ = writeln!(out, "{msg}");
    }
    EXIT_OK
}

fn run_check(
    ctx: &Context,
    c: &CheckArgs,
    colour: bool,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> i32 {
    let categories = match parse_categories(&c.category) {
        Ok(v) => v,
        Err(e) => return fail(err, &e),
    };
    let all = checks::all();
    let sel = Selection {
        categories,
        only: c.only.clone(),
        skip: c.skip.clone(),
    };
    if let Err(e) = sel.validate(&all) {
        return fail(err, &e);
    }
    let style = Style {
        colour: colour && !c.json,
        verbose: c.verbose,
        quiet: c.quiet,
    };
    let mut write_err = None;
    let rep = if c.json {
        check::run(ctx, &all, &sel, |_| {})
    } else {
        let mut w = TextWriter::new(out, style);
        let _ = w.header(&ctx.root.to_string_lossy(), ctx.privileged);
        let rep = check::run(ctx, &all, &sel, |r| {
            if let Err(e) = w.result(r) {
                write_err.get_or_insert(e);
            }
        });
        if let Err(e) = w.summary(&rep) {
            write_err.get_or_insert(e);
        }
        rep
    };
    let json = report::json(&rep);
    if c.json
        && let Err(e) = writeln!(out, "{json}")
    {
        write_err.get_or_insert(e);
    }
    if let Some(e) = write_err
        && e.kind() != std::io::ErrorKind::BrokenPipe
    {
        return fail(err, &e.to_string());
    }
    if let Some(p) = &c.report_file
        && let Err(e) = write_report(p, &json)
    {
        return fail(err, &format!("{}: {e}", p.display()));
    }
    if rep.warnings() > 0 {
        EXIT_WARN
    } else {
        EXIT_OK
    }
}

fn write_report(p: &Path, json: &str) -> std::io::Result<()> {
    if let Some(d) = p.parent()
        && !d.as_os_str().is_empty()
    {
        fs::create_dir_all(d)?;
    }
    fs::write(p, format!("{json}\n"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run_args(args: &[&str]) -> (i32, String, String) {
        let argv: Vec<String> = args.iter().map(|s| s.to_string()).collect();
        let (mut o, mut e) = (Vec::new(), Vec::new());
        let code = run(&argv, &mut o, &mut e, false);
        (
            code,
            String::from_utf8(o).unwrap(),
            String::from_utf8(e).unwrap(),
        )
    }

    #[test]
    fn command_is_valid() {
        command().debug_assert();
    }

    #[test]
    fn help_version_man_completions() {
        let (c, o, _) = run_args(&["--help"]);
        assert_eq!(c, 0);
        assert!(o.contains("Exit status"));
        let (c, o, _) = run_args(&["--version"]);
        assert_eq!((c, o.trim()), (0, "rkhunter-rs 0.1.0"));
        let (c, o, _) = run_args(&["--man"]);
        assert_eq!(c, 0);
        assert!(o.contains(".TH rkhunter-rs"));
        assert!(o.contains(".SS check\n"));
        assert!(o.contains("\\fB\\-\\-report\\-file \\fIFILE\\fR"));
        assert!(o.contains("\\fBpackage\\-verify\\fR (baseline, high) (off by default)"));
        assert!(o.contains(".SH \"EXIT STATUS\""));
        assert!(!o.contains("rkhunter-rs-check(1)"));
        assert_eq!(roff(".x-y\\"), "\\&.x\\-y\\e");
        let (c, o, _) = run_args(&["--completions", "bash"]);
        assert_eq!(c, 0);
        assert!(o.contains("_rkhunter__rs()"));
        let (c, _, e) = run_args(&[]);
        assert_eq!(c, 2);
        assert!(e.contains("Usage"));
        let (c, _, e) = run_args(&["check", "--bogus"]);
        assert_eq!(c, 2);
        assert!(e.contains("--bogus"));
    }

    #[test]
    fn list() {
        let (c, o, _) = run_args(&["list-checks"]);
        assert_eq!(c, 0);
        assert!(o.starts_with("ID "));
        assert!(o.contains("package-verify") && o.contains("(off by default)"));
        let (c, o, _) = run_args(&["list-checks", "--category", "ssh", "--json"]);
        assert_eq!(c, 0);
        let v: serde_json::Value = serde_json::from_str(&o).unwrap();
        assert!(v.as_array().unwrap().iter().all(|x| x["category"] == "ssh"));
        let (c, _, e) = run_args(&["list-checks", "--category", "nope"]);
        assert_eq!(c, 2);
        assert!(e.contains("unknown category: nope"));
    }

    #[test]
    fn errors() {
        let dir = tempfile::tempdir().unwrap();
        let d = dir.path().to_str().unwrap();
        let missing = format!("{d}/missing");
        let (c, _, e) = run_args(&["check", "--root", &missing]);
        assert_eq!(c, 2);
        assert!(e.contains("not a directory"));
        let (c, _, e) = run_args(&["check", "--config", &missing]);
        assert_eq!(c, 2);
        assert!(e.contains("missing"));
        let (c, _, e) = run_args(&["check", "--root", d, "--only", "nope"]);
        assert_eq!(c, 2);
        assert!(e.contains("unknown check id: nope"));
        let (c, _, e) = run_args(&["check", "--root", d, "--category", "x"]);
        assert_eq!(c, 2);
        assert!(e.contains("unknown category"));
        fs::write(format!("{d}/file"), "").unwrap();
        let bad_state = format!("{d}/file/state.json");
        let (c, _, e) = run_args(&["baseline", "--root", d, "--state", &bad_state]);
        assert_eq!(c, 2);
        assert!(e.contains("state.json"));
        let (c, _, _) = run_args(&[
            "check",
            "--root",
            d,
            "--only",
            "uid0",
            "--report-file",
            &bad_state,
        ]);
        assert_eq!(c, 2);
    }

    #[test]
    fn check_and_baseline_on_a_tree() {
        let dir = tempfile::tempdir().unwrap();
        let r = dir.path();
        fs::create_dir_all(r.join("etc")).unwrap();
        fs::create_dir_all(r.join("usr/bin")).unwrap();
        fs::write(r.join("etc/passwd"), "root:x:0:0::/root:/bin/sh\n").unwrap();
        fs::write(r.join("usr/bin/ls"), "ls").unwrap();
        let d = r.to_str().unwrap();
        let state = format!("{d}/state/b.json");
        let report = format!("{d}/out/report.json");
        let (c, o, _) = run_args(&["baseline", "--root", d, "--state", &state]);
        assert_eq!(c, 0, "{o}");
        assert!(o.starts_with("Recorded 2 files and 0 SUID/SGID files"));
        let (c, o, _) = run_args(&["baseline", "--root", d, "--state", &state, "-q"]);
        assert_eq!((c, o.as_str()), (0, ""));
        let (c, o, _) = run_args(&[
            "check",
            "--root",
            d,
            "--state",
            &state,
            "--only",
            "baseline-files,uid0",
            "--report-file",
            &report,
        ]);
        assert_eq!(c, 0, "{o}");
        assert!(o.contains("File baseline"));
        assert!(
            fs::read_to_string(&report)
                .unwrap()
                .contains("\"baseline-files\"")
        );
        fs::write(r.join("usr/bin/ls"), "trojan").unwrap();
        let (c, o, _) = run_args(&[
            "check",
            "--root",
            d,
            "--state",
            &state,
            "--category",
            "baseline",
            "--json",
        ]);
        assert_eq!(c, 1);
        let v: serde_json::Value = serde_json::from_str(&o).unwrap();
        assert_eq!(v["results"][0]["status"], "warning");
        let (c, o, _) = run_args(&[
            "check",
            "--root",
            d,
            "--state",
            &state,
            "--only",
            "baseline-files",
            "-q",
        ]);
        assert_eq!(c, 1);
        assert!(o.starts_with("Warning: [high] baseline-files"));
    }
}
