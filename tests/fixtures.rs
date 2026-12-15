//! `rkhunter-rs check --root` on fixture images: a clean one and one with
//! planted rootkit artifacts and weak settings.

mod common;

use std::collections::BTreeMap;
use std::path::Path;

use assert_cmd::Command;
use serde_json::Value;

fn run(args: &[&str]) -> (i32, String) {
    let out = Command::cargo_bin("rkhunter-rs")
        .unwrap()
        .args(args)
        .env("NO_COLOR", "1")
        .output()
        .unwrap();
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8(out.stdout).unwrap(),
    )
}

/// Runs `check --json` and returns the exit code and id -> (status, result).
fn check(root: &Path, state: &Path, extra: &[&str]) -> (i32, BTreeMap<String, (String, Value)>) {
    let mut args = vec![
        "check",
        "--root",
        root.to_str().unwrap(),
        "--state",
        state.to_str().unwrap(),
        "--config",
        "/dev/null",
        "--json",
    ];
    args.extend(extra);
    let (code, out) = run(&args);
    let v: Value = serde_json::from_str(&out).unwrap();
    let mut m = BTreeMap::new();
    for r in v["results"].as_array().unwrap() {
        m.insert(
            r["id"].as_str().unwrap().to_string(),
            (r["status"].as_str().unwrap().to_string(), r.clone()),
        );
    }
    (code, m)
}

/// Checks whose outcome depends on file owners, which in a fixture are the
/// test user rather than root.
const OWNER_CHECKS: &[&str] = &[
    "perm-passwd",
    "perm-group",
    "perm-shadow",
    "perm-gshadow",
    "sudo-perms",
    "ssh-config-perms",
];

#[test]
fn clean_image() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("image");
    std::fs::create_dir(&root).unwrap();
    common::clean(&root);
    let state = dir.path().join("state.json");
    let (code, res) = check(&root, &state, &[]);
    let warned: Vec<&String> = res
        .iter()
        .filter(|(id, (st, _))| st == "warning" && !OWNER_CHECKS.contains(&id.as_str()))
        .map(|(id, _)| id)
        .collect();
    assert!(warned.is_empty(), "unexpected warnings: {warned:?}");
    assert!(code == 0 || code == 1);
    for id in [
        "hidden-procs",
        "hidden-procs-ps",
        "hidden-ports",
        "hidden-modules",
        "kernel-taint",
        "deleted-exe",
        "promisc",
    ] {
        assert_eq!(res[id].0, "skipped", "{id}");
    }
    let (_, r) = &res["baseline-files"];
    assert_eq!(r["status"], "skipped");
    assert!(
        r["message"]
            .as_str()
            .unwrap()
            .contains("run `rkhunter-rs baseline` first")
    );
    assert!(!res.contains_key("package-verify"));
    for id in [
        "rootkit-files",
        "rootkit-modules",
        "ssh-root-login",
        "sudo-nopasswd-all",
        "sysctl-aslr",
        "uid0",
        "empty-passwords",
        "core-dumps",
        "startup-content",
    ] {
        assert_eq!(res[id].0, "ok", "{id}");
    }
}

#[test]
fn compromised_image() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("image");
    std::fs::create_dir(&root).unwrap();
    common::clean(&root);
    let state = dir.path().join("state.json");
    let (code, out) = run(&[
        "baseline",
        "--root",
        root.to_str().unwrap(),
        "--state",
        state.to_str().unwrap(),
        "--config",
        "/dev/null",
    ]);
    assert_eq!(code, 0, "{out}");
    common::plant(&root);
    let (code, res) = check(&root, &state, &[]);
    assert_eq!(code, 1);
    let details = |id: &str| -> Vec<String> {
        res[id].1["details"]
            .as_array()
            .unwrap()
            .iter()
            .map(|d| d.as_str().unwrap().to_string())
            .collect()
    };
    for id in [
        "baseline-files",
        "hidden-modules",
        "rootkit-files",
        "rootkit-modules",
        "dev-files",
        "hidden-files",
        "world-writable",
        "suid-files",
        "ld-preload",
        "kernel-taint",
        "startup-recent",
        "startup-content",
        "ssh-root-login",
        "ssh-empty-passwords",
        "ssh-password-auth",
        "sudo-nopasswd-all",
        "sysctl-kptr-restrict",
        "sysctl-aslr",
        "uid0",
        "empty-passwords",
        "perm-shadow",
    ] {
        assert_eq!(res[id].0, "warning", "{id}: {:?}", res[id].1);
    }
    for id in [
        "unknown-modules",
        "ssh-x11-forwarding",
        "sudo-env",
        "sysctl-syncookies",
        "dup-uid",
        "umask",
        "deleted-exe",
    ] {
        assert_eq!(res[id].0, "ok", "{id}: {:?}", res[id].1);
    }
    let b = details("baseline-files");
    assert!(
        b.iter()
            .any(|d| d.starts_with("changed: /usr/bin/ls (sha256, size, mtime"))
    );
    assert!(b.iter().any(|d| d.starts_with("changed: /usr/bin/netstat (mode") && d.contains("0755 -> 0777")));
    assert!(b.iter().any(|d| d.starts_with("changed: /etc/passwd")));
    assert!(b.iter().any(|d| d == "added: /etc/ld.so.preload"));
    assert_eq!(
        details("hidden-modules"),
        ["diamorphine is in /sys/module but not in /proc/modules"]
    );
    let rk = details("rootkit-files");
    assert!(rk.contains(&"/reptile (Reptile, LKM rootkit)".to_string()));
    assert!(rk.contains(&"/lib/libntpVnQE6mk/.l (OrBit, LD_PRELOAD rootkit)".to_string()));
    assert_eq!(
        details("rootkit-modules"),
        ["installed: diamorphine.ko (Diamorphine, LKM rootkit)"]
    );
    assert_eq!(details("dev-files"), ["/dev/.lock (4 bytes)"]);
    assert!(details("hidden-files").contains(&"/usr/lib/.cache-x (directory)".to_string()));
    assert!(details("world-writable").contains(&"/usr/bin/netstat (0777)".to_string()));
    assert!(
        details("suid-files")
            .iter()
            .any(|d| d.starts_with("new: /tmp/.sh (4755"))
    );
    assert_eq!(
        details("ld-preload"),
        ["/etc/ld.so.preload: /lib/libntpVnQE6mk/.l"]
    );
    assert_eq!(
        details("startup-content"),
        ["/etc/cron.d/sys-update:1: download piped into a shell"]
    );
    assert_eq!(details("uid0"), ["sys-update has UID 0 (shell /bin/bash)"]);
    assert_eq!(
        details("empty-passwords"),
        ["sys-update has an empty password"]
    );
    assert_eq!(
        details("sudo-nopasswd-all"),
        ["/etc/sudoers.d/90-update:1: sys-update ALL = ... NOPASSWD: ALL"]
    );
    let msg = res["sysctl-aslr"].1["message"].as_str().unwrap();
    assert_eq!(msg, "kernel.randomize_va_space = 0 (configured), want 2");

    // The text report: sections, statuses and the summary.
    let (code, text) = run(&[
        "check",
        "--root",
        root.to_str().unwrap(),
        "--state",
        state.to_str().unwrap(),
        "--config",
        "/dev/null",
        "--category",
        "rootkit",
    ]);
    assert_eq!(code, 1);
    assert!(text.contains("Known rootkit files and modules\n"));
    assert!(text.contains("[ Warning ]"));
    assert!(text.contains("\nSummary\n  Checks run:     2\n"));
}

#[test]
fn baseline_reports_modified_added_and_removed() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("image");
    std::fs::create_dir(&root).unwrap();
    common::clean(&root);
    let state = dir.path().join("b.json");
    let r = root.to_str().unwrap();
    let s = state.to_str().unwrap();
    assert_eq!(
        run(&[
            "baseline",
            "--root",
            r,
            "--state",
            s,
            "--config",
            "/dev/null"
        ])
        .0,
        0
    );
    let (code, res) = check(&root, &state, &["--only", "baseline-files"]);
    assert_eq!((code, res["baseline-files"].0.as_str()), (0, "ok"));
    std::fs::write(root.join("usr/bin/ps"), "trojaned ps").unwrap();
    std::fs::remove_file(root.join("usr/bin/find")).unwrap();
    std::fs::write(root.join("usr/bin/strace"), "new").unwrap();
    let (code, res) = check(&root, &state, &["--only", "baseline-files"]);
    assert_eq!(code, 1);
    let d: Vec<&str> = res["baseline-files"].1["details"]
        .as_array()
        .unwrap()
        .iter()
        .map(|x| x.as_str().unwrap())
        .collect();
    assert_eq!(
        d,
        [
            "removed: /usr/bin/find",
            "changed: /usr/bin/ps (sha256, size, mtime)",
            "added: /usr/bin/strace"
        ]
    );
    // A state file that is not JSON is reported, not trusted.
    std::fs::write(&state, "not json").unwrap();
    let (_, res) = check(&root, &state, &["--only", "baseline-files"]);
    assert_eq!(res["baseline-files"].0, "skipped");
}

#[test]
fn json_schema_is_stable() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("image");
    std::fs::create_dir(&root).unwrap();
    common::clean(&root);
    let state = dir.path().join("none.json");
    let (_, out) = run(&[
        "check",
        "--root",
        root.to_str().unwrap(),
        "--state",
        state.to_str().unwrap(),
        "--config",
        "/dev/null",
        "--only",
        "uid0,rootkit-files",
        "--json",
    ]);
    let v: Value = serde_json::from_str(&out).unwrap();
    let keys: Vec<&str> = v.as_object().unwrap().keys().map(|k| k.as_str()).collect();
    assert_eq!(
        keys,
        [
            "tool",
            "version",
            "schema",
            "root",
            "started",
            "duration_ms",
            "privileged",
            "summary",
            "results"
        ]
    );
    assert_eq!(v["tool"], "rkhunter-rs");
    assert_eq!(v["schema"], 1);
    let summary: Vec<&str> = v["summary"]
        .as_object()
        .unwrap()
        .keys()
        .map(|k| k.as_str())
        .collect();
    assert_eq!(summary, ["total", "ok", "warning", "skipped"]);
    let r = &v["results"][0];
    let rkeys: Vec<&str> = r.as_object().unwrap().keys().map(|k| k.as_str()).collect();
    assert_eq!(
        rkeys,
        [
            "id",
            "category",
            "severity",
            "description",
            "status",
            "message",
            "details",
            "remediation"
        ]
    );
    assert_eq!(r["id"], "rootkit-files");
    assert_eq!(r["category"], "rootkit");
    assert_eq!(r["severity"], "high");
    assert!(r["details"].is_array());
    assert_eq!(v["results"][1]["id"], "uid0");
    assert_eq!(v["summary"]["total"], 2);
}

#[test]
fn quiet_and_report_file() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("image");
    std::fs::create_dir(&root).unwrap();
    common::compromised(&root);
    let state = dir.path().join("none.json");
    let report = dir.path().join("reports/run.json");
    let (code, out) = run(&[
        "check",
        "--root",
        root.to_str().unwrap(),
        "--state",
        state.to_str().unwrap(),
        "--config",
        "/dev/null",
        "--only",
        "uid0,umask",
        "-q",
        "--report-file",
        report.to_str().unwrap(),
    ]);
    assert_eq!(code, 1);
    assert_eq!(
        out,
        "Warning: [high] uid0: accounts other than root have UID 0\n         sys-update has UID 0 (shell /bin/bash)\n"
    );
    let v: Value = serde_json::from_str(&std::fs::read_to_string(&report).unwrap()).unwrap();
    assert_eq!(v["summary"]["warning"], 1);
}
