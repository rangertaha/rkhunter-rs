//! End-to-end runs on this host, unprivileged: the hidden process and port
//! checks must see a child process and loopback sockets this test opens,
//! and a full run must not report hidden processes, ports or modules or
//! known rootkits. Hardening results depend on the host and are not
//! asserted here.

use std::net::{TcpListener, UdpSocket};
use std::process::Command as Std;

use assert_cmd::Command;
use serde_json::Value;

fn check_json(args: &[&str]) -> (i32, Value) {
    let out = Command::cargo_bin("rkhunter-rs")
        .unwrap()
        .arg("check")
        .args(args)
        .arg("--json")
        .output()
        .unwrap();
    let v = serde_json::from_slice(&out.stdout).unwrap();
    (out.status.code().unwrap_or(-1), v)
}

fn result<'a>(v: &'a Value, id: &str) -> &'a Value {
    v["results"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["id"] == id)
        .unwrap_or_else(|| panic!("no result for {id}"))
}

#[test]
fn child_process_and_listeners_are_not_hidden() {
    let mut child = Std::new("sleep").arg("60").spawn().unwrap();
    let pid = child.id().to_string();
    let tcp = TcpListener::bind("127.0.0.1:0").unwrap();
    let tport = tcp.local_addr().unwrap().port().to_string();
    let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
    let uport = udp.local_addr().unwrap().port().to_string();
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join("none.json");
    let (code, v) = check_json(&[
        "--only",
        "hidden-procs,hidden-procs-ps,hidden-ports,hidden-modules",
        "--state",
        state.to_str().unwrap(),
        "--config",
        "/dev/null",
    ]);
    child.kill().unwrap();
    child.wait().unwrap();
    drop(tcp);
    drop(udp);
    for id in [
        "hidden-procs",
        "hidden-procs-ps",
        "hidden-ports",
        "hidden-modules",
    ] {
        let r = result(&v, id);
        assert_ne!(r["status"], "warning", "{id}: {r}");
        let text = r.to_string();
        assert!(!text.contains(&format!("PID {pid} ")), "{id}: {r}");
        assert!(!text.contains(&format!("port {tport} ")), "{id}: {r}");
        assert!(!text.contains(&format!("port {uport} ")), "{id}: {r}");
    }
    assert_eq!(result(&v, "hidden-ports")["status"], "ok");
    assert_eq!(result(&v, "hidden-procs")["status"], "ok");
    assert_eq!(code, 0);
}

#[test]
fn full_run_finds_nothing_hidden() {
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join("none.json");
    let (code, v) = check_json(&["--state", state.to_str().unwrap(), "--config", "/dev/null"]);
    assert!(code == 0 || code == 1, "exit {code}");
    let results = v["results"].as_array().unwrap();
    assert!(results.len() >= 60);
    for id in [
        "hidden-procs",
        "hidden-procs-ps",
        "hidden-ports",
        "hidden-modules",
        "rootkit-files",
        "rootkit-modules",
    ] {
        assert_ne!(
            result(&v, id)["status"],
            "warning",
            "{id}: {}",
            result(&v, id)
        );
    }
    assert_eq!(result(&v, "baseline-files")["status"], "skipped");
    assert_eq!(v["root"], "/");
}

#[test]
fn live_baseline_round_trip() {
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join("state/baseline.json");
    let s = state.to_str().unwrap();
    let out = Command::cargo_bin("rkhunter-rs")
        .unwrap()
        .args(["baseline", "--state", s, "--config", "/dev/null"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(String::from_utf8_lossy(&out.stdout).starts_with("Recorded "));
    let (code, v) = check_json(&[
        "--only",
        "baseline-files,suid-files",
        "--state",
        s,
        "--config",
        "/dev/null",
    ]);
    assert_eq!(result(&v, "baseline-files")["status"], "ok", "{v}");
    assert_ne!(result(&v, "suid-files")["status"], "skipped");
    assert!(code == 0 || code == 1);
}

#[test]
fn default_state_path_is_only_read() {
    // Without --state, check reads /var/lib/rkhunter-rs/baseline.json and
    // skips the baseline check when it is missing; it never creates it.
    let existed = std::path::Path::new("/var/lib/rkhunter-rs").exists();
    let (_, v) = check_json(&["--only", "baseline-files", "--config", "/dev/null"]);
    assert!(
        result(&v, "baseline-files")["message"]
            .as_str()
            .unwrap()
            .contains("/var/lib/rkhunter-rs/baseline.json")
            || existed
    );
    assert_eq!(
        std::path::Path::new("/var/lib/rkhunter-rs").exists(),
        existed
    );
}
