//! Hidden processes, ports and kernel modules: what the kernel answers to
//! direct probes compared with what /proc, ps, /proc/net and /sys list.
//!
//! The probes only ask the kernel about this host. Port probes bind a
//! socket to 127.0.0.1 or ::1 and close it straight away; nothing listens,
//! connects or sends.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io;
use std::path::Path;
use std::process::Command;

use crate::check::{Category, Check, Outcome, Severity};
use crate::context::Context;
use crate::procfs;
use crate::sockdiag;

pub fn checks() -> Vec<Check> {
    vec![
        Check::new(
            "hidden-procs",
            Category::Hidden,
            Severity::High,
            "Every running process is listed in /proc",
            "A process that answers kill(0), getpriority, getpgid, getsid or \
             sched_getaffinity but is missing from the /proc listing is being hidden, \
             usually by a kernel rootkit. Boot from trusted media and inspect the system \
             offline; do not trust its own tools.",
            hidden_procs,
        ),
        Check::new(
            "hidden-procs-ps",
            Category::Hidden,
            Severity::High,
            "ps lists every process that /proc lists",
            "A process in /proc that ps does not show points to a replaced ps binary or \
             a library preloaded into it. Check ps against the package manager and the \
             baseline and look for /etc/ld.so.preload.",
            hidden_procs_ps,
        ),
        Check::new(
            "hidden-ports",
            Category::Hidden,
            Severity::High,
            "Every TCP and UDP port in use is listed in /proc/net and sock_diag",
            "A port that cannot be bound but is missing from /proc/net/{tcp,udp} and the \
             sock_diag listing belongs to a hidden socket, often a backdoor. Find the \
             owner offline, and block the port at the firewall meanwhile.",
            hidden_ports,
        ),
        Check::new(
            "hidden-modules",
            Category::Hidden,
            Severity::High,
            "Loaded kernel modules in /sys/module match /proc/modules",
            "A module in /sys/module that /proc/modules does not list hides itself from \
             lsmod. Find its files and the service that loads it, and reboot into a \
             trusted kernel to remove it.",
            hidden_modules,
        ),
    ]
}

/// Bits for the probes that saw a PID.
const KILL: u8 = 1;
const PRIO: u8 = 2;
const PGID: u8 = 4;
const SID: u8 = 8;
const AFFINITY: u8 = 16;
const PROCFS: u8 = 32;

fn errno() -> i32 {
    io::Error::last_os_error().raw_os_error().unwrap_or(0)
}

/// Asks the kernel about a PID through each syscall. A probe counts the
/// PID as existing unless it fails with ESRCH.
pub fn probe(pid: i32, proc: &Path) -> u8 {
    let mut seen = 0;
    // SAFETY: the syscalls below take plain integers and a local buffer;
    // signal 0 only checks that the process exists.
    unsafe {
        if libc::kill(pid, 0) == 0 || errno() != libc::ESRCH {
            seen |= KILL;
        }
        *libc::__errno_location() = 0;
        if libc::getpriority(libc::PRIO_PROCESS, pid as libc::id_t) != -1 || errno() != libc::ESRCH
        {
            seen |= PRIO;
        }
        if libc::getpgid(pid) != -1 || errno() != libc::ESRCH {
            seen |= PGID;
        }
        if libc::getsid(pid) != -1 || errno() != libc::ESRCH {
            seen |= SID;
        }
        let mut set: libc::cpu_set_t = std::mem::zeroed();
        if libc::sched_getaffinity(pid, std::mem::size_of::<libc::cpu_set_t>(), &mut set) == 0
            || errno() != libc::ESRCH
        {
            seen |= AFFINITY;
        }
    }
    if seen != 0 && fs::symlink_metadata(proc.join(pid.to_string())).is_ok() {
        seen |= PROCFS;
    }
    seen
}

fn probe_names(bits: u8) -> String {
    let names = [
        (KILL, "kill"),
        (PRIO, "getpriority"),
        (PGID, "getpgid"),
        (SID, "getsid"),
        (AFFINITY, "sched_getaffinity"),
        (PROCFS, "stat /proc"),
    ];
    names
        .iter()
        .filter(|(b, _)| bits & b != 0)
        .map(|(_, n)| *n)
        .collect::<Vec<_>>()
        .join(", ")
}

/// Probes PIDs 1..=max on all CPUs and returns those that answered.
pub fn sweep(max: u32, proc: &Path) -> BTreeMap<u32, u8> {
    let threads = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(4)
        .min(16) as u32;
    let chunk = max.div_ceil(threads).max(1);
    std::thread::scope(|s| {
        let handles: Vec<_> = (0..threads)
            .map(|t| {
                s.spawn(move || {
                    let lo = t * chunk + 1;
                    let hi = ((t + 1) * chunk).min(max);
                    let mut found = Vec::new();
                    for pid in lo..=hi {
                        if pid > i32::MAX as u32 {
                            break;
                        }
                        let b = probe(pid as i32, proc);
                        if b != 0 {
                            found.push((pid, b));
                        }
                    }
                    found
                })
            })
            .collect();
        handles
            .into_iter()
            .flat_map(|h| h.join().unwrap_or_default())
            .collect()
    })
}

/// Whether a reason stops the process checks: not the live system, or a
/// /proc that hides other users' processes from us.
fn live_proc(ctx: &Context) -> Result<&Path, Outcome> {
    if !ctx.live {
        return Err(Outcome::skip(
            "needs the running system, not --root".to_string(),
        ));
    }
    let proc = ctx.proc.as_deref().unwrap_or(Path::new("/proc"));
    if !ctx.privileged {
        let mi = fs::read_to_string(proc.join("self/mountinfo")).unwrap_or_default();
        if procfs::hidepid(&mi) {
            return Err(Outcome::skip(
                "/proc is mounted with hidepid; run as root to compare all processes",
            ));
        }
    }
    Ok(proc)
}

pub fn pid_max(proc: &Path, limit: u32) -> u32 {
    let max = fs::read_to_string(proc.join("sys/kernel/pid_max"))
        .ok()
        .and_then(|s| s.trim().parse().ok())
        .unwrap_or(32_768u32);
    if limit > 0 { max.min(limit) } else { max }
}

/// PIDs that answered the probes but are not in the /proc listing, after
/// a second look to rule out processes and threads that started during
/// the sweep.
pub fn unlisted(proc: &Path, before: &BTreeSet<u32>, found: &BTreeMap<u32, u8>) -> Vec<String> {
    let after = procfs::tasks(proc);
    let mut out = Vec::new();
    for (&pid, &bits) in found {
        if before.contains(&pid) || after.contains(&pid) {
            continue;
        }
        let again = probe(pid as i32, proc);
        if again == 0 {
            continue;
        }
        let tgid = procfs::status_field(proc, pid, "Tgid").and_then(|s| s.parse::<u32>().ok());
        if let Some(t) = tgid
            && t != pid
            && procfs::pids(proc).contains(&t)
            && procfs::tasks(proc).contains(&pid)
        {
            continue;
        }
        if procfs::tasks(proc).contains(&pid) {
            continue;
        }
        out.push(format!(
            "PID {pid} ({}) answers {} but is not listed in /proc",
            procfs::comm(proc, pid),
            probe_names(bits | again)
        ));
    }
    out
}

fn hidden_procs(ctx: &Context) -> Outcome {
    let proc = match live_proc(ctx) {
        Ok(p) => p,
        Err(o) => return o,
    };
    let max = pid_max(proc, ctx.config.hidden.max_pid);
    let before = procfs::tasks(proc);
    let found = sweep(max, proc);
    let bad = unlisted(proc, &before, &found);
    Outcome::from_list(
        bad,
        "processes answer kernel probes but are hidden from /proc",
        &format!(
            "{} tasks in /proc, {} PIDs answered probes over 1-{max}, none hidden",
            before.len(),
            found.len()
        ),
    )
}

/// PIDs from `ps -e -o pid=` output.
pub fn parse_ps(text: &str) -> BTreeSet<u32> {
    text.lines().filter_map(|l| l.trim().parse().ok()).collect()
}

fn run_ps() -> Option<BTreeSet<u32>> {
    let out = Command::new("ps")
        .args(["-e", "-o", "pid="])
        .output()
        .ok()?;
    out.status
        .success()
        .then(|| parse_ps(&String::from_utf8_lossy(&out.stdout)))
}

fn hidden_procs_ps(ctx: &Context) -> Outcome {
    let proc = match live_proc(ctx) {
        Ok(p) => p,
        Err(o) => return o,
    };
    if !super::baseline::in_path("ps") {
        return Outcome::skip("ps is not installed");
    }
    let before = procfs::pids(proc);
    let Some(ps) = run_ps() else {
        return Outcome::skip("ps failed to run");
    };
    let after = procfs::pids(proc);
    let missing: Vec<u32> = before
        .intersection(&after)
        .filter(|p| !ps.contains(p))
        .copied()
        .collect();
    if missing.is_empty() {
        return Outcome::ok(format!("ps lists all {} processes in /proc", before.len()));
    }
    // Look again: a process that was starting while ps ran is not news.
    let ps2 = run_ps().unwrap_or_default();
    let now = procfs::pids(proc);
    let bad: Vec<String> = missing
        .into_iter()
        .filter(|p| now.contains(p) && !ps2.contains(p))
        .map(|p| {
            format!(
                "PID {p} ({}) is in /proc but not in ps output",
                procfs::comm(proc, p)
            )
        })
        .collect();
    Outcome::from_list(
        bad,
        "ps does not list some processes",
        &format!("ps lists all {} processes in /proc", before.len()),
    )
}

/// The result of binding a port on loopback.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Bind {
    Free,
    InUse,
    /// Not allowed or not possible (EACCES, no IPv6...).
    Other,
}

/// Binds a TCP (`stream`) or UDP socket to 127.0.0.1 or ::1 and closes it.
pub fn try_bind(stream: bool, v6: bool, port: u16) -> Bind {
    let ty = if stream {
        libc::SOCK_STREAM
    } else {
        libc::SOCK_DGRAM
    } | libc::SOCK_CLOEXEC;
    let family = if v6 { libc::AF_INET6 } else { libc::AF_INET };
    // SAFETY: socket, bind and close on a descriptor we own, with
    // zero-initialised address structures of the right size.
    unsafe {
        let fd = libc::socket(family, ty, 0);
        if fd < 0 {
            return Bind::Other;
        }
        let rc = if v6 {
            let mut sa: libc::sockaddr_in6 = std::mem::zeroed();
            sa.sin6_family = libc::AF_INET6 as u16;
            sa.sin6_port = port.to_be();
            sa.sin6_addr.s6_addr[15] = 1;
            libc::bind(
                fd,
                (&sa as *const libc::sockaddr_in6).cast(),
                std::mem::size_of::<libc::sockaddr_in6>() as u32,
            )
        } else {
            let mut sa: libc::sockaddr_in = std::mem::zeroed();
            sa.sin_family = libc::AF_INET as u16;
            sa.sin_port = port.to_be();
            sa.sin_addr.s_addr = u32::from_ne_bytes([127, 0, 0, 1]);
            libc::bind(
                fd,
                (&sa as *const libc::sockaddr_in).cast(),
                std::mem::size_of::<libc::sockaddr_in>() as u32,
            )
        };
        let e = errno();
        libc::close(fd);
        match rc {
            0 => Bind::Free,
            _ if e == libc::EADDRINUSE => Bind::InUse,
            _ => Bind::Other,
        }
    }
}

/// Ports of one protocol as /proc/net lists them (IPv4 and IPv6).
fn proc_ports(proc: &Path, proto: &str) -> BTreeSet<u16> {
    let mut out = BTreeSet::new();
    for f in [proto.to_string(), format!("{proto}6")] {
        if let Ok(t) = fs::read_to_string(proc.join("net").join(f)) {
            out.extend(procfs::net_ports(&t));
        }
    }
    out
}

struct Listing {
    proc: BTreeSet<u16>,
    diag: Option<BTreeSet<u16>>,
}

fn listing(proc: &Path, tcp: bool) -> Listing {
    let (name, num) = if tcp {
        ("tcp", libc::IPPROTO_TCP)
    } else {
        ("udp", libc::IPPROTO_UDP)
    };
    Listing {
        proc: proc_ports(proc, name),
        diag: sockdiag::ports(num as u8).ok(),
    }
}

impl Listing {
    fn has(&self, p: u16) -> bool {
        self.proc.contains(&p) || self.diag.as_ref().is_some_and(|d| d.contains(&p))
    }
}

/// Compares bind results with the listings for one protocol and returns
/// the hidden ports, each checked twice.
fn scan_proto(proc: &Path, tcp: bool, range: (u16, u16), v6: bool, allow: &[u16]) -> Vec<String> {
    let name = if tcp { "tcp" } else { "udp" };
    let first = listing(proc, tcp);
    let mut busy = Vec::new();
    for port in range.0..=range.1 {
        if try_bind(tcp, false, port) == Bind::InUse
            || v6 && try_bind(tcp, true, port) == Bind::InUse
        {
            busy.push(port);
        }
    }
    let second = listing(proc, tcp);
    let mut out = Vec::new();
    for port in busy {
        if allow.contains(&port) || first.has(port) || second.has(port) {
            continue;
        }
        let still = try_bind(tcp, false, port) == Bind::InUse
            || v6 && try_bind(tcp, true, port) == Bind::InUse;
        if still && !listing(proc, tcp).has(port) {
            out.push(format!(
                "{name} port {port} is in use but not listed in /proc/net or sock_diag"
            ));
        }
    }
    // Sockets sock_diag reports that /proc/net leaves out (or the reverse)
    // mean one of the two listings is filtered.
    if let (Some(d1), Some(d2)) = (&first.diag, &second.diag) {
        let third = listing(proc, tcp);
        for p in d1.intersection(d2) {
            if !first.proc.contains(p) && !second.proc.contains(p) && !third.proc.contains(p) {
                out.push(format!(
                    "{name} port {p} is in sock_diag but hidden from /proc/net"
                ));
            }
        }
        for p in first.proc.intersection(&second.proc) {
            if !d1.contains(p)
                && !d2.contains(p)
                && third.diag.as_ref().is_some_and(|d| !d.contains(p))
            {
                out.push(format!(
                    "{name} port {p} is in /proc/net but hidden from sock_diag"
                ));
            }
        }
    }
    out
}

fn hidden_ports(ctx: &Context) -> Outcome {
    if !ctx.live {
        return Outcome::skip("needs the running system, not --root");
    }
    let proc = ctx.proc.as_deref().unwrap_or(Path::new("/proc"));
    let start = fs::read_to_string(proc.join("sys/net/ipv4/ip_unprivileged_port_start"))
        .ok()
        .and_then(|s| s.trim().parse::<u16>().ok())
        .unwrap_or(1024);
    let mut note = String::new();
    let low = if ctx.privileged && ctx.all_ports {
        1
    } else {
        if ctx.all_ports {
            note = " (--all-ports needs root)".into();
        }
        start.max(1)
    };
    let v6 = try_bind(true, true, 0) == Bind::Free;
    let allow = &ctx.config.hidden.allow_ports;
    let mut bad = scan_proto(proc, true, (low, 65535), v6, allow);
    bad.extend(scan_proto(proc, false, (low, 65535), v6, allow));
    let fams = if v6 { "127.0.0.1 and ::1" } else { "127.0.0.1" };
    Outcome::from_list(
        bad,
        format!("hidden sockets found{note}"),
        &format!("TCP and UDP ports {low}-65535 on {fams} match /proc/net and sock_diag{note}"),
    )
}

/// Loadable modules in /sys/module (those with an initstate file) and
/// /proc/modules, as (missing from /proc/modules, missing from /sys).
pub fn module_diff(proc: &Path, sys: &Path) -> (BTreeSet<String>, BTreeSet<String>) {
    let listed: BTreeSet<String> = fs::read_to_string(proc.join("modules"))
        .map(|t| procfs::modules(&t))
        .unwrap_or_default()
        .into_iter()
        .collect();
    let mut in_sys = BTreeSet::new();
    if let Ok(rd) = fs::read_dir(sys.join("module")) {
        for e in rd.filter_map(|e| e.ok()) {
            if e.path().join("initstate").exists() {
                in_sys.insert(e.file_name().to_string_lossy().into_owned());
            }
        }
    }
    (
        in_sys.difference(&listed).cloned().collect(),
        listed.difference(&in_sys).cloned().collect(),
    )
}

fn hidden_modules(ctx: &Context) -> Outcome {
    let (Some(proc), Some(sys)) = (&ctx.proc, &ctx.sys) else {
        return Outcome::skip("needs /proc and /sys (the running system)");
    };
    if !proc.join("modules").exists() {
        return Outcome::skip("no /proc/modules (kernel without module support)");
    }
    let (a1, b1) = module_diff(proc, sys);
    let (a2, b2) = if a1.is_empty() && b1.is_empty() {
        (a1.clone(), b1.clone())
    } else {
        module_diff(proc, sys)
    };
    let mut bad: Vec<String> = a1
        .intersection(&a2)
        .map(|m| format!("{m} is in /sys/module but not in /proc/modules"))
        .collect();
    bad.extend(
        b1.intersection(&b2)
            .map(|m| format!("{m} is in /proc/modules but not in /sys/module")),
    );
    Outcome::from_list(
        bad,
        "kernel modules hidden from one of the listings",
        "/proc/modules and /sys/module agree",
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::check::Status;
    use crate::config::Config;

    fn live() -> Context {
        let mut c = Config::default();
        c.hidden.max_pid = 0;
        Context::new(Path::new("/"), c)
    }

    #[test]
    fn probes_self_and_nothing() {
        let me = std::process::id() as i32;
        let b = probe(me, Path::new("/proc"));
        assert_eq!(b & (KILL | PRIO | PGID | SID | AFFINITY | PROCFS), 63);
        assert_eq!(probe(i32::MAX - 1, Path::new("/proc")), 0);
        assert_eq!(probe_names(KILL | PROCFS), "kill, stat /proc");
    }

    #[test]
    fn sweep_sees_a_child() {
        let mut child = Command::new("sleep").arg("30").spawn().unwrap();
        let pid = child.id();
        let proc = Path::new("/proc");
        let max = pid_max(proc, 0).max(pid + 1);
        let before = procfs::tasks(proc);
        let found = sweep(max, proc);
        assert!(found.contains_key(&pid));
        assert!(found.contains_key(&std::process::id()));
        let bad = unlisted(proc, &before, &found);
        assert!(
            bad.iter().all(|s| !s.contains(&format!("PID {pid} "))),
            "{bad:?}"
        );
        child.kill().unwrap();
        child.wait().unwrap();
    }

    #[test]
    fn unlisted_reports_a_pid_missing_from_a_fake_proc() {
        // A fake /proc that lists nothing: our own PID answers the probes
        // but is not listed there.
        let dir = tempfile::tempdir().unwrap();
        let me = std::process::id();
        let mut found = BTreeMap::new();
        found.insert(me, KILL);
        let bad = unlisted(dir.path(), &BTreeSet::new(), &found);
        assert_eq!(bad.len(), 1);
        assert!(bad[0].starts_with(&format!("PID {me} (?) answers kill")));
        found.clear();
        found.insert(i32::MAX as u32 - 1, KILL);
        assert!(unlisted(dir.path(), &BTreeSet::new(), &found).is_empty());
    }

    #[test]
    fn process_checks_live() {
        let ctx = live();
        let o = hidden_procs_ps(&ctx);
        assert_ne!(o.status, Status::Warning, "{o:?}");
        let mut c = Config::default();
        c.hidden.max_pid = 4096;
        let ctx = Context::new(Path::new("/"), c);
        let o = hidden_procs(&ctx);
        assert_ne!(o.status, Status::Warning, "{o:?}");
    }

    #[test]
    fn process_checks_skip_under_root() {
        let dir = tempfile::tempdir().unwrap();
        let ctx = Context::new(dir.path(), Config::default());
        for f in [hidden_procs, hidden_procs_ps, hidden_ports, hidden_modules] {
            assert_eq!(f(&ctx).status, Status::Skipped);
        }
    }

    #[test]
    fn ps_output() {
        assert_eq!(
            parse_ps("    1\n  200\nx\n")
                .into_iter()
                .collect::<Vec<_>>(),
            [1, 200]
        );
        assert!(pid_max(Path::new("/nonexistent"), 0) == 32_768);
        assert_eq!(pid_max(Path::new("/nonexistent"), 100), 100);
    }

    #[test]
    fn binds_on_loopback() {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        assert_eq!(try_bind(true, false, port), Bind::InUse);
        let u = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let uport = u.local_addr().unwrap().port();
        assert_eq!(try_bind(false, false, uport), Bind::InUse);
        drop(l);
        drop(u);
        let free = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        assert_eq!(try_bind(true, false, free), Bind::Free);
    }

    #[test]
    fn listener_is_not_hidden() {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let u = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let uport = u.local_addr().unwrap().port();
        let proc = Path::new("/proc");
        assert!(scan_proto(proc, true, (port, port), false, &[]).is_empty());
        assert!(scan_proto(proc, false, (uport, uport), false, &[]).is_empty());
        // With an empty /proc and no sock_diag match the port is reported.
        let dir = tempfile::tempdir().unwrap();
        let first = listing(dir.path(), true);
        assert!(first.diag.as_ref().is_some_and(|d| d.contains(&port)));
        let mut ctx = live();
        ctx.all_ports = true;
        let o = hidden_ports(&ctx);
        assert_ne!(o.status, Status::Warning, "{o:?}");
        drop(l);
        drop(u);
    }

    #[test]
    fn modules_fixture() {
        let dir = tempfile::tempdir().unwrap();
        let r = dir.path();
        fs::create_dir_all(r.join("proc/sys")).unwrap();
        fs::write(
            r.join("proc/modules"),
            "ext4 1 0 - Live 0x0\nvisible 1 0 - Live 0x0\n",
        )
        .unwrap();
        for m in ["ext4", "visible", "sneaky"] {
            fs::create_dir_all(r.join("sys/module").join(m)).unwrap();
            fs::write(r.join("sys/module").join(m).join("initstate"), "live\n").unwrap();
        }
        fs::create_dir_all(r.join("sys/module/builtin")).unwrap();
        let ctx = Context::new(r, Config::default());
        let o = hidden_modules(&ctx);
        assert_eq!(o.status, Status::Warning);
        assert_eq!(
            o.details,
            ["sneaky is in /sys/module but not in /proc/modules"]
        );
        fs::remove_dir_all(r.join("sys/module/sneaky")).unwrap();
        fs::remove_dir_all(r.join("sys/module/visible")).unwrap();
        let o = hidden_modules(&ctx);
        assert_eq!(
            o.details,
            ["visible is in /proc/modules but not in /sys/module"]
        );
        fs::remove_file(r.join("proc/modules")).unwrap();
        assert_eq!(hidden_modules(&ctx).status, Status::Skipped);
    }

    #[test]
    fn modules_live() {
        let o = hidden_modules(&live());
        assert_ne!(o.status, Status::Warning, "{o:?}");
    }
}
