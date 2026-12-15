//! The file baseline: hashes and attributes of system binaries and config
//! files, and the SUID/SGID inventory, recorded by `rkhunter-rs baseline`
//! and compared by `rkhunter-rs check`.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{self, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::context::Context;
use crate::util;

/// Directories searched for the critical tools.
pub const BIN_DIRS: &[&str] = &[
    "/bin",
    "/sbin",
    "/usr/bin",
    "/usr/sbin",
    "/usr/local/bin",
    "/usr/local/sbin",
];

/// Tools an intruder would want to replace to hide: the shell, file,
/// process, network, user, module and package tools, and the daemons that
/// handle logins. Looked up in every directory of BIN_DIRS.
pub const CRITICAL_TOOLS: &[&str] = &[
    "adduser",
    "apt",
    "apt-get",
    "at",
    "atd",
    "awk",
    "basename",
    "bash",
    "busybox",
    "cat",
    "chattr",
    "chgrp",
    "chkconfig",
    "chmod",
    "chown",
    "chpasswd",
    "chroot",
    "cp",
    "cron",
    "crond",
    "crontab",
    "curl",
    "cut",
    "dash",
    "date",
    "dbus-daemon",
    "depmod",
    "df",
    "diff",
    "dirname",
    "dmesg",
    "dnf",
    "dpkg",
    "du",
    "echo",
    "env",
    "file",
    "find",
    "fuser",
    "gawk",
    "getent",
    "gpasswd",
    "grep",
    "groupadd",
    "groupdel",
    "groupmod",
    "groups",
    "gzip",
    "head",
    "hostname",
    "id",
    "ifconfig",
    "init",
    "insmod",
    "ip",
    "iptables",
    "journalctl",
    "kill",
    "killall",
    "kmod",
    "last",
    "lastlog",
    "ldconfig",
    "ldd",
    "less",
    "ln",
    "logger",
    "login",
    "ls",
    "lsattr",
    "lsmod",
    "lsof",
    "mawk",
    "md5sum",
    "mkdir",
    "mktemp",
    "modinfo",
    "modprobe",
    "more",
    "mount",
    "mv",
    "nc",
    "netstat",
    "newgrp",
    "nft",
    "nologin",
    "passwd",
    "perl",
    "pgrep",
    "pidof",
    "ping",
    "pkexec",
    "pkill",
    "ps",
    "pstree",
    "pwd",
    "python3",
    "readlink",
    "rm",
    "rmmod",
    "route",
    "rpm",
    "rsyslogd",
    "runuser",
    "scp",
    "sed",
    "service",
    "sftp",
    "sh",
    "sha1sum",
    "sha256sum",
    "sha512sum",
    "sort",
    "ss",
    "ssh",
    "sshd",
    "stat",
    "strace",
    "strings",
    "su",
    "sudo",
    "sulogin",
    "sysctl",
    "syslog-ng",
    "systemctl",
    "systemd",
    "tail",
    "tar",
    "tcpdump",
    "tee",
    "telnet",
    "top",
    "touch",
    "tr",
    "umount",
    "uname",
    "uniq",
    "update-rc.d",
    "useradd",
    "userdel",
    "usermod",
    "users",
    "vipw",
    "visudo",
    "vmstat",
    "w",
    "watch",
    "wc",
    "wget",
    "whereis",
    "which",
    "who",
    "whoami",
    "xargs",
    "yum",
];

/// Config files whose changes matter for access and startup.
pub const CONFIG_FILES: &[&str] = &[
    "/etc/passwd",
    "/etc/shadow",
    "/etc/group",
    "/etc/gshadow",
    "/etc/sudoers",
    "/etc/hosts",
    "/etc/hosts.allow",
    "/etc/hosts.deny",
    "/etc/nsswitch.conf",
    "/etc/ld.so.preload",
    "/etc/ld.so.conf",
    "/etc/login.defs",
    "/etc/profile",
    "/etc/bash.bashrc",
    "/etc/bashrc",
    "/etc/environment",
    "/etc/crontab",
    "/etc/rc.local",
    "/etc/inittab",
    "/etc/fstab",
    "/etc/sysctl.conf",
    "/etc/modules",
    "/etc/securetty",
    "/etc/security/limits.conf",
    "/etc/security/access.conf",
    "/etc/pam.d/common-auth",
    "/etc/pam.d/common-password",
    "/etc/pam.d/system-auth",
    "/etc/pam.d/password-auth",
    "/etc/pam.d/sshd",
    "/etc/pam.d/su",
    "/etc/pam.d/sudo",
    "/etc/pam.d/login",
    "/etc/ssh/sshd_config",
    "/etc/ssh/ssh_config",
];

/// One recorded file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Entry {
    /// "file" or "symlink".
    pub kind: String,
    /// Link target, for symbolic links.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    /// SHA-256 of the contents (of the link's target for links); None when
    /// the file could not be read.
    pub sha256: Option<String>,
    pub mode: String,
    pub uid: u32,
    pub gid: u32,
    pub size: u64,
    pub mtime: i64,
    pub inode: u64,
}

/// A SUID or SGID file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SuidEntry {
    pub mode: String,
    pub uid: u32,
    pub gid: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Baseline {
    pub version: u32,
    pub tool: String,
    pub created: String,
    pub root: String,
    pub files: BTreeMap<String, Entry>,
    pub suid: BTreeMap<String, SuidEntry>,
}

/// The set of files to record: the critical tools that exist in each bin
/// directory (a directory that is a link to another one is visited once),
/// the config files that exist, and the extra files and directories from
/// the config, less the excluded ones.
pub fn file_list(ctx: &Context) -> Vec<String> {
    let mut out = BTreeSet::new();
    let mut seen_dirs = BTreeSet::new();
    let exclude = &ctx.config.baseline.exclude;
    let mut dirs: Vec<String> = BIN_DIRS.iter().map(|s| s.to_string()).collect();
    dirs.extend(ctx.config.baseline.dirs.iter().cloned());
    for (i, d) in dirs.iter().enumerate() {
        let Some(d) = ctx.canonical(d) else {
            continue;
        };
        if !seen_dirs.insert(d.clone()) {
            continue;
        }
        let real = ctx.path(&d);
        if i < BIN_DIRS.len() {
            for t in CRITICAL_TOOLS {
                let v = util::vjoin(&d, t);
                if fs::symlink_metadata(ctx.path_nofollow(&v)).is_ok() {
                    out.insert(v);
                }
            }
        } else if let Ok(names) = util::list_dir(&real) {
            for n in names {
                let v = util::vjoin(&d, &n);
                if fs::symlink_metadata(ctx.path_nofollow(&v)).is_ok_and(|m| !m.is_dir()) {
                    out.insert(v);
                }
            }
        }
    }
    for f in CONFIG_FILES
        .iter()
        .map(|s| s.to_string())
        .chain(ctx.config.baseline.files.iter().cloned())
    {
        if fs::symlink_metadata(ctx.path_nofollow(&f)).is_ok() {
            out.insert(f);
        }
    }
    out.into_iter()
        .filter(|p| !exclude.iter().any(|x| x == p || util::glob_match(x, p)))
        .collect()
}

/// Records one file. Unreadable contents give a None hash, not an error.
pub fn entry(ctx: &Context, v: &str) -> io::Result<Entry> {
    let md = fs::symlink_metadata(ctx.path_nofollow(v))?;
    let (kind, target, hashed) = if md.file_type().is_symlink() {
        let t = fs::read_link(ctx.path_nofollow(v))?;
        (
            "symlink",
            Some(t.to_string_lossy().into_owned()),
            ctx.path(v),
        )
    } else {
        ("file", None, ctx.path(v))
    };
    let sha256 = if fs::metadata(&hashed).is_ok_and(|m| m.is_file()) {
        util::sha256_file(&hashed).ok()
    } else {
        None
    };
    Ok(Entry {
        kind: kind.into(),
        target,
        sha256,
        mode: util::mode_octal(md.mode()),
        uid: md.uid(),
        gid: md.gid(),
        size: md.size(),
        mtime: md.mtime(),
        inode: md.ino(),
    })
}

/// SUID and SGID files under the configured directories, without
/// following links or crossing into /proc and /sys.
pub fn suid_files(ctx: &Context) -> BTreeMap<String, SuidEntry> {
    let mut out = BTreeMap::new();
    let mut seen = BTreeSet::new();
    for d in &ctx.config.system.suid_dirs {
        let Some(d) = ctx.canonical(d) else {
            continue;
        };
        if !seen.insert(d.clone()) {
            continue;
        }
        walk(ctx, &d, 12, &mut |v, md| {
            if md.is_file() && md.mode() & 0o6000 != 0 {
                out.insert(
                    v.to_string(),
                    SuidEntry {
                        mode: util::mode_octal(md.mode()),
                        uid: md.uid(),
                        gid: md.gid(),
                    },
                );
            }
        });
    }
    out
}

/// Walks a virtual directory tree with lstat, not following links and
/// staying on the directory's filesystem, down to `depth` levels.
pub fn walk(ctx: &Context, vdir: &str, depth: u32, f: &mut dyn FnMut(&str, &fs::Metadata)) {
    let real = ctx.path(vdir);
    let Ok(top) = fs::metadata(&real) else {
        return;
    };
    walk_inner(&real, vdir, top.dev(), depth, f);
}

fn walk_inner(
    real: &Path,
    vdir: &str,
    dev: u64,
    depth: u32,
    f: &mut dyn FnMut(&str, &fs::Metadata),
) {
    let Ok(rd) = fs::read_dir(real) else {
        return;
    };
    let mut entries: Vec<_> = rd.filter_map(|e| e.ok()).collect();
    entries.sort_by_key(|e| e.file_name());
    for e in entries {
        let name = e.file_name().to_string_lossy().into_owned();
        let v = util::vjoin(vdir, &name);
        let Ok(md) = fs::symlink_metadata(e.path()) else {
            continue;
        };
        f(&v, &md);
        if md.is_dir() && depth > 0 && md.dev() == dev {
            walk_inner(&e.path(), &v, dev, depth - 1, f);
        }
    }
}

/// Records the baseline.
pub fn record(ctx: &Context) -> Baseline {
    let mut files = BTreeMap::new();
    for v in file_list(ctx) {
        if let Ok(e) = entry(ctx, &v) {
            files.insert(v, e);
        }
    }
    Baseline {
        version: 1,
        tool: format!("rkhunter-rs {}", env!("CARGO_PKG_VERSION")),
        created: util::rfc3339(ctx.now),
        root: ctx.root.to_string_lossy().into_owned(),
        files,
        suid: suid_files(ctx),
    }
}

/// Writes the state file with mode 0600, through a temporary file and a
/// rename so a reader never sees half of it.
pub fn save(b: &Baseline, path: &Path) -> io::Result<()> {
    if let Some(dir) = path.parent()
        && !dir.as_os_str().is_empty()
    {
        fs::create_dir_all(dir)?;
    }
    let tmp = path.with_extension("json.tmp");
    let json = serde_json::to_string_pretty(b).map_err(io::Error::other)?;
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&tmp)?;
    f.write_all(json.as_bytes())?;
    f.write_all(b"\n")?;
    f.sync_all()?;
    fs::rename(&tmp, path)
}

pub fn load(path: &Path) -> io::Result<Baseline> {
    let text = fs::read_to_string(path)?;
    let b: Baseline = serde_json::from_str(&text)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
    if b.version != 1 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unsupported baseline version {}", b.version),
        ));
    }
    Ok(b)
}

/// The fields that differ between two entries. Hashes are compared only
/// when both are known.
pub fn diff(old: &Entry, new: &Entry) -> Vec<&'static str> {
    let mut d = Vec::new();
    if old.kind != new.kind {
        d.push("type");
    }
    if old.target != new.target {
        d.push("target");
    }
    if let (Some(a), Some(b)) = (&old.sha256, &new.sha256)
        && a != b
    {
        d.push("sha256");
    }
    if old.mode != new.mode {
        d.push("mode");
    }
    if old.uid != new.uid || old.gid != new.gid {
        d.push("owner");
    }
    if old.size != new.size {
        d.push("size");
    }
    if old.mtime != new.mtime {
        d.push("mtime");
    }
    if old.inode != new.inode {
        d.push("inode");
    }
    d
}

/// Changes between the baseline and the files now: changed, removed and
/// added (files of the current list that were not recorded).
pub fn compare(ctx: &Context, b: &Baseline) -> Vec<String> {
    let mut out = Vec::new();
    for (v, old) in &b.files {
        match entry(ctx, v) {
            Ok(new) => {
                let d = diff(old, &new);
                if !d.is_empty() {
                    let mut s = format!("changed: {v} ({})", d.join(", "));
                    if d.contains(&"mode") {
                        s.push_str(&format!(" mode {} -> {}", old.mode, new.mode));
                    }
                    if d.contains(&"owner") {
                        s.push_str(&format!(
                            " owner {}:{} -> {}:{}",
                            old.uid, old.gid, new.uid, new.gid
                        ));
                    }
                    out.push(s);
                }
            }
            Err(_) => out.push(format!("removed: {v}")),
        }
    }
    for v in file_list(ctx) {
        if !b.files.contains_key(&v) {
            out.push(format!("added: {v}"));
        }
    }
    out
}

/// SUID/SGID changes: new files, files that are gone, and mode or owner
/// changes.
pub fn compare_suid(
    old: &BTreeMap<String, SuidEntry>,
    new: &BTreeMap<String, SuidEntry>,
) -> Vec<String> {
    let mut out = Vec::new();
    for (p, e) in new {
        match old.get(p) {
            None => out.push(format!("new: {p} ({} {}:{})", e.mode, e.uid, e.gid)),
            Some(o) if o != e => out.push(format!(
                "changed: {p} ({} {}:{} -> {} {}:{})",
                o.mode, o.uid, o.gid, e.mode, e.uid, e.gid
            )),
            _ => {}
        }
    }
    for p in old.keys() {
        if !new.contains_key(p) {
            out.push(format!("gone: {p}"));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;
    use std::os::unix::fs::{PermissionsExt, symlink};

    fn tree() -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        let r = dir.path();
        for d in ["usr/bin", "usr/sbin", "etc/ssh", "opt/extra/sub"] {
            fs::create_dir_all(r.join(d)).unwrap();
        }
        symlink("usr/bin", r.join("bin")).unwrap();
        symlink("usr/sbin", r.join("sbin")).unwrap();
        fs::write(r.join("usr/bin/ls"), "ls v1").unwrap();
        fs::write(r.join("usr/bin/ps"), "ps v1").unwrap();
        fs::write(r.join("usr/bin/passwd"), "passwd").unwrap();
        fs::set_permissions(r.join("usr/bin/passwd"), fs::Permissions::from_mode(0o4755)).unwrap();
        symlink("/usr/bin/mawk-not-here", r.join("usr/bin/awk")).unwrap();
        fs::write(r.join("etc/passwd"), "root:x:0:0::/root:/bin/sh\n").unwrap();
        fs::write(r.join("etc/ssh/sshd_config"), "PermitRootLogin no\n").unwrap();
        fs::write(r.join("opt/extra/tool"), "t").unwrap();
        fs::write(r.join("opt/extra/sub/deep"), "d").unwrap();
        dir
    }

    fn ctx(r: &Path) -> Context {
        let mut c = Config::default();
        c.baseline.dirs = vec!["/opt/extra".into()];
        c.baseline.files = vec!["/etc/missing".into()];
        c.baseline.exclude = vec!["/usr/bin/p*".into()];
        Context::new(r, c)
    }

    #[test]
    fn list_record_compare() {
        let dir = tree();
        let r = dir.path();
        let c = ctx(r);
        let list = file_list(&c);
        assert_eq!(
            list,
            [
                "/etc/passwd",
                "/etc/ssh/sshd_config",
                "/opt/extra/tool",
                "/usr/bin/awk",
                "/usr/bin/ls",
            ]
        );
        let b = record(&c);
        assert_eq!(b.files["/usr/bin/awk"].kind, "symlink");
        assert_eq!(b.files["/usr/bin/awk"].sha256, None);
        assert_eq!(b.files["/usr/bin/ls"].size, 5);
        assert!(b.suid.contains_key("/usr/bin/passwd"));
        assert!(compare(&c, &b).is_empty());

        let state = r.join("state/baseline.json");
        save(&b, &state).unwrap();
        assert_eq!(
            fs::metadata(&state).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let loaded = load(&state).unwrap();
        assert_eq!(loaded, b);

        // Modify, remove and add.
        fs::write(r.join("usr/bin/ls"), "ls v2 trojan").unwrap();
        fs::set_permissions(r.join("etc/passwd"), fs::Permissions::from_mode(0o666)).unwrap();
        fs::remove_file(r.join("opt/extra/tool")).unwrap();
        fs::write(r.join("usr/bin/netstat"), "new").unwrap();
        let changes = compare(&c, &b);
        assert!(
            changes
                .iter()
                .any(|s| s.starts_with("changed: /usr/bin/ls (sha256, size"))
        );
        assert!(
            changes
                .iter()
                .any(|s| s.contains("mode 0644 -> 0666") || s.contains("-> 0666"))
        );
        assert!(changes.contains(&"removed: /opt/extra/tool".to_string()));
        assert!(changes.contains(&"added: /usr/bin/netstat".to_string()));
    }

    #[test]
    fn suid_changes() {
        let dir = tree();
        let c = ctx(dir.path());
        let old = suid_files(&c);
        let mut new = old.clone();
        assert!(compare_suid(&old, &new).is_empty());
        new.insert(
            "/tmp/x".into(),
            SuidEntry {
                mode: "4755".into(),
                uid: 0,
                gid: 0,
            },
        );
        new.get_mut("/usr/bin/passwd").unwrap().mode = "6755".into();
        let d = compare_suid(&old, &new);
        assert!(d.iter().any(|s| s.starts_with("new: /tmp/x")));
        assert!(d.iter().any(|s| s.starts_with("changed: /usr/bin/passwd")));
        let d = compare_suid(&new, &BTreeMap::new());
        assert_eq!(d.len(), 2);
        assert!(d[0].starts_with("gone: "));
    }

    #[test]
    fn bad_state_files() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("b.json");
        assert!(load(&p).is_err());
        fs::write(&p, "{").unwrap();
        assert_eq!(load(&p).unwrap_err().kind(), io::ErrorKind::InvalidData);
        let b = Baseline {
            version: 9,
            tool: String::new(),
            created: String::new(),
            root: "/".into(),
            files: BTreeMap::new(),
            suid: BTreeMap::new(),
        };
        fs::write(&p, serde_json::to_string(&b).unwrap()).unwrap();
        assert!(load(&p).unwrap_err().to_string().contains("version 9"));
    }

    #[test]
    fn diff_fields() {
        let e = Entry {
            kind: "file".into(),
            target: None,
            sha256: Some("a".into()),
            mode: "0755".into(),
            uid: 0,
            gid: 0,
            size: 1,
            mtime: 1,
            inode: 1,
        };
        let mut n = e.clone();
        n.sha256 = None;
        assert!(diff(&e, &n).is_empty());
        n.kind = "symlink".into();
        n.target = Some("x".into());
        n.uid = 5;
        n.inode = 2;
        assert_eq!(diff(&e, &n), ["type", "target", "owner", "inode"]);
    }
}
