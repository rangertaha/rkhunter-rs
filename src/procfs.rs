//! Readers for the /proc files the checks use. Every function takes the
//! /proc directory so tests can point it at a fixture tree.

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

/// PIDs from a listing of /proc.
pub fn pids(proc: &Path) -> BTreeSet<u32> {
    let Ok(rd) = fs::read_dir(proc) else {
        return BTreeSet::new();
    };
    rd.filter_map(|e| e.ok())
        .filter_map(|e| e.file_name().to_str()?.parse().ok())
        .collect()
}

/// PIDs and thread IDs: the /proc listing plus every /proc/PID/task entry.
pub fn tasks(proc: &Path) -> BTreeSet<u32> {
    let mut out = BTreeSet::new();
    for pid in pids(proc) {
        out.insert(pid);
        if let Ok(rd) = fs::read_dir(proc.join(pid.to_string()).join("task")) {
            out.extend(
                rd.filter_map(|e| e.ok())
                    .filter_map(|e| e.file_name().to_str()?.parse::<u32>().ok()),
            );
        }
    }
    out
}

/// A field of /proc/PID/status, e.g. "Tgid" or "Name".
pub fn status_field(proc: &Path, pid: u32, field: &str) -> Option<String> {
    let text = fs::read_to_string(proc.join(pid.to_string()).join("status")).ok()?;
    text.lines().find_map(|l| {
        let (k, v) = l.split_once(':')?;
        (k == field).then(|| v.trim().to_string())
    })
}

/// The command name of a process, or "?".
pub fn comm(proc: &Path, pid: u32) -> String {
    fs::read_to_string(proc.join(pid.to_string()).join("comm"))
        .map(|s| s.trim_end().to_string())
        .unwrap_or_else(|_| "?".into())
}

/// Module names from /proc/modules.
pub fn modules(text: &str) -> Vec<String> {
    text.lines()
        .filter_map(|l| l.split_whitespace().next())
        .map(str::to_string)
        .collect()
}

/// Normalises a module name: dashes and underscores are the same.
pub fn module_name(s: &str) -> String {
    s.replace('-', "_")
}

/// Local ports of the sockets in a /proc/net/{tcp,tcp6,udp,udp6} table,
/// in any state.
pub fn net_ports(text: &str) -> BTreeSet<u16> {
    text.lines()
        .skip(1)
        .filter_map(|l| {
            let local = l.split_whitespace().nth(1)?;
            let (_, port) = local.rsplit_once(':')?;
            u16::from_str_radix(port, 16).ok()
        })
        .collect()
}

/// Mount options of the filesystem mounted at `target`, from a
/// /proc/self/mountinfo text (the last mount there wins).
pub fn mount_options(mountinfo: &str, target: &str) -> Option<String> {
    let mut found = None;
    for l in mountinfo.lines() {
        let f: Vec<&str> = l.split_whitespace().collect();
        if f.len() < 6 || f[4] != target {
            continue;
        }
        let mut opts = f[5].to_string();
        if let Some(sep) = f.iter().position(|x| *x == "-")
            && let Some(super_opts) = f.get(sep + 3)
        {
            opts.push(',');
            opts.push_str(super_opts);
        }
        found = Some(opts);
    }
    found
}

/// Whether /proc is mounted with hidepid (other users' processes hidden
/// from unprivileged readers).
pub fn hidepid(mountinfo: &str) -> bool {
    mount_options(mountinfo, "/proc").is_some_and(|o| {
        o.split(',').any(|x| {
            x.starts_with("hidepid=") && !matches!(x, "hidepid=0" | "hidepid=off")
                || x == "subset=pid"
        })
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn listings() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path();
        for d in ["1/task/1", "42/task/42", "42/task/43", "self", "sys"] {
            fs::create_dir_all(p.join(d)).unwrap();
        }
        fs::write(p.join("42/status"), "Name:\tsleep\nTgid:\t42\n").unwrap();
        fs::write(p.join("42/comm"), "sleep\n").unwrap();
        assert_eq!(pids(p).into_iter().collect::<Vec<_>>(), [1, 42]);
        assert_eq!(tasks(p).into_iter().collect::<Vec<_>>(), [1, 42, 43]);
        assert_eq!(status_field(p, 42, "Tgid").as_deref(), Some("42"));
        assert_eq!(status_field(p, 42, "Uid"), None);
        assert_eq!(status_field(p, 7, "Tgid"), None);
        assert_eq!(comm(p, 42), "sleep");
        assert_eq!(comm(p, 7), "?");
        assert!(pids(&p.join("none")).is_empty());
    }

    #[test]
    fn parsers() {
        assert_eq!(
            modules("ext4 1 0 - Live 0x0\nnf_tables 2 1 x, Live 0x0\n"),
            ["ext4", "nf_tables"]
        );
        assert_eq!(module_name("snd-hda"), "snd_hda");
        let tcp = "  sl  local_address rem_address   st\n   0: 0100007F:1F90 00000000:0000 0A\n   1: 00000000:0016 00000000:0000 0A\n";
        assert_eq!(net_ports(tcp).into_iter().collect::<Vec<_>>(), [22, 8080]);
        let tcp6 = "  sl  local_address\n   0: 00000000000000000000000001000000:0050 0\n";
        assert!(net_ports(tcp6).contains(&80));
        let mi = "22 1 0:21 / /proc rw,nosuid shared:13 - proc proc rw,hidepid=invisible\n\
                  23 1 0:22 / /sys rw - sysfs sysfs rw\n";
        assert!(hidepid(mi));
        assert_eq!(mount_options(mi, "/sys").as_deref(), Some("rw,rw"));
        assert!(!hidepid("22 1 0:21 / /proc rw - proc proc rw\n"));
        assert!(!hidepid("22 1 0:21 / /proc rw - proc proc rw,hidepid=0\n"));
        assert!(hidepid("22 1 0:21 / /proc rw - proc proc rw,subset=pid\n"));
        assert!(!hidepid(""));
    }
}
