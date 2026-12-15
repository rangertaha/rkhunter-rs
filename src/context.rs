//! What a check run looks at: the root directory (the live system or a
//! mounted image), the /proc and /sys to read, privileges and the config.
//!
//! Checks name files by their path on the audited system ("virtual" paths
//! such as /etc/shadow). [`Context::path`] maps one to the real path,
//! resolving symbolic links inside the root so an absolute link in an
//! image never points at the host.

use std::cell::OnceCell;
use std::fs;
use std::path::{Component, Path, PathBuf};

use crate::config::Config;

pub struct Context {
    /// The audited root; "/" for the running system.
    pub root: PathBuf,
    /// True when auditing the running system (root is "/").
    pub live: bool,
    /// Running with an effective UID of 0.
    pub privileged: bool,
    /// The /proc to read, if any: /proc when live, DIR/proc under --root
    /// when it holds a process tree or kernel files.
    pub proc: Option<PathBuf>,
    /// The /sys to read, if any, chosen the same way.
    pub sys: Option<PathBuf>,
    pub config: Config,
    /// The baseline state file.
    pub state: PathBuf,
    /// Probe every port, not only the unprivileged ones (root only).
    pub all_ports: bool,
    /// Seconds since the epoch at the start of the run.
    pub now: i64,
    pub(crate) ssh_cache: OnceCell<Result<crate::checks::ssh::SshConfig, String>>,
}

impl Context {
    pub fn new(root: &Path, config: Config) -> Context {
        let live = root == Path::new("/");
        let pick = |name: &str, probe: &[&str]| -> Option<PathBuf> {
            if live {
                return Some(PathBuf::from(format!("/{name}")));
            }
            let p = root.join(name);
            let has_pid = || {
                name == "proc"
                    && fs::read_dir(&p).is_ok_and(|rd| {
                        rd.filter_map(|e| e.ok()).any(|e| {
                            e.file_name()
                                .to_str()
                                .is_some_and(|n| n.parse::<u32>().is_ok())
                        })
                    })
            };
            (probe.iter().any(|f| p.join(f).exists()) || has_pid()).then_some(p)
        };
        let proc = pick("proc", &["sys", "modules", "1", "self"]);
        let sys = pick("sys", &["class", "module"]);
        let state = PathBuf::from(&config.baseline.state);
        Context {
            root: root.to_path_buf(),
            live,
            // SAFETY: geteuid has no preconditions and cannot fail.
            privileged: unsafe { libc::geteuid() } == 0,
            proc,
            sys,
            config,
            state,
            all_ports: false,
            now: crate::util::now_secs(),
            ssh_cache: OnceCell::new(),
        }
    }

    /// The real path of a virtual path, following symbolic links (all of
    /// them, the last one too) inside the root.
    pub fn path(&self, v: &str) -> PathBuf {
        if self.live {
            return PathBuf::from(v);
        }
        self.resolve(v, true)
    }

    /// Like [`Context::path`], but a symbolic link in the last component is
    /// not followed (for lstat).
    pub fn path_nofollow(&self, v: &str) -> PathBuf {
        if self.live {
            return PathBuf::from(v);
        }
        self.resolve(v, false)
    }

    fn resolve(&self, v: &str, follow_last: bool) -> PathBuf {
        let mut todo: Vec<String> = components(v);
        todo.reverse();
        let mut cur: Vec<String> = Vec::new();
        let mut hops = 0;
        while let Some(c) = todo.pop() {
            if c == ".." {
                cur.pop();
                continue;
            }
            cur.push(c);
            let last = todo.is_empty();
            if last && !follow_last {
                break;
            }
            let real = self.join(&cur);
            let Ok(md) = fs::symlink_metadata(&real) else {
                continue;
            };
            if !md.file_type().is_symlink() || hops >= 40 {
                continue;
            }
            hops += 1;
            let Ok(target) = fs::read_link(&real) else {
                continue;
            };
            let target = target.to_string_lossy().into_owned();
            cur.pop();
            if target.starts_with('/') {
                cur.clear();
            }
            let mut t = components(&target);
            t.reverse();
            todo.extend(t);
        }
        self.join(&cur)
    }

    fn join(&self, comps: &[String]) -> PathBuf {
        let mut p = self.root.clone();
        for c in comps {
            p.push(c);
        }
        p
    }

    /// The canonical virtual path of an existing path (links resolved),
    /// or None when it does not exist.
    pub fn canonical(&self, v: &str) -> Option<String> {
        if self.live {
            return fs::canonicalize(v)
                .ok()
                .map(|p| p.to_string_lossy().into_owned());
        }
        let p = self.resolve(v, true);
        p.exists().then(|| self.virt(&p))
    }

    /// The virtual path of a real path under the root.
    pub fn virt(&self, real: &Path) -> String {
        if self.live {
            return real.to_string_lossy().into_owned();
        }
        match real.strip_prefix(&self.root) {
            Ok(rel) => format!("/{}", rel.to_string_lossy()),
            Err(_) => real.to_string_lossy().into_owned(),
        }
    }

    /// A file under the /proc in use, or None when there is no /proc.
    pub fn proc_path(&self, rel: &str) -> Option<PathBuf> {
        self.proc.as_ref().map(|p| p.join(rel))
    }

    /// A file under the /sys in use.
    pub fn sys_path(&self, rel: &str) -> Option<PathBuf> {
        self.sys.as_ref().map(|p| p.join(rel))
    }
}

/// Splits a path into normal components, dropping "." and empty ones.
fn components(p: &str) -> Vec<String> {
    Path::new(p)
        .components()
        .filter_map(|c| match c {
            Component::Normal(s) => Some(s.to_string_lossy().into_owned()),
            Component::ParentDir => Some("..".into()),
            _ => None,
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    #[test]
    fn resolves_inside_root() {
        let dir = tempfile::tempdir().unwrap();
        let r = dir.path();
        fs::create_dir_all(r.join("usr/bin")).unwrap();
        fs::create_dir_all(r.join("etc/alternatives")).unwrap();
        fs::write(r.join("usr/bin/mawk"), "x").unwrap();
        symlink("usr/bin", r.join("bin")).unwrap();
        symlink("/etc/alternatives/awk", r.join("usr/bin/awk")).unwrap();
        symlink("/usr/bin/mawk", r.join("etc/alternatives/awk")).unwrap();
        symlink("../../../../../../x", r.join("etc/escape")).unwrap();
        symlink("loop", r.join("etc/loop")).unwrap();
        let ctx = Context::new(r, Config::default());
        assert!(!ctx.live);
        assert_eq!(ctx.path("/bin/awk"), r.join("usr/bin/mawk"));
        assert_eq!(ctx.path_nofollow("/bin/awk"), r.join("usr/bin/awk"));
        assert_eq!(ctx.path("/etc/escape"), r.join("x"));
        assert_eq!(ctx.path("/etc/loop"), r.join("etc/loop"));
        assert_eq!(ctx.path("/nope/../etc"), r.join("etc"));
        assert_eq!(ctx.virt(&r.join("etc/passwd")), "/etc/passwd");
        assert_eq!(ctx.canonical("/bin").as_deref(), Some("/usr/bin"));
        assert_eq!(ctx.canonical("/none"), None);
        assert_eq!(ctx.virt(r), "/");
        assert_eq!(ctx.virt(Path::new("/elsewhere")), "/elsewhere");
        assert!(ctx.proc.is_none());
        assert!(ctx.proc_path("modules").is_none());
        assert!(ctx.sys_path("class").is_none());
    }

    #[test]
    fn live_paths() {
        let ctx = Context::new(Path::new("/"), Config::default());
        assert!(ctx.live);
        assert_eq!(ctx.path("/etc/passwd"), PathBuf::from("/etc/passwd"));
        assert_eq!(ctx.path_nofollow("/bin"), PathBuf::from("/bin"));
        assert_eq!(ctx.virt(Path::new("/etc")), "/etc");
        assert_eq!(
            ctx.proc_path("modules"),
            Some(PathBuf::from("/proc/modules"))
        );
        assert_eq!(ctx.sys_path("class"), Some(PathBuf::from("/sys/class")));
    }

    #[test]
    fn fixture_proc() {
        let dir = tempfile::tempdir().unwrap();
        fs::create_dir_all(dir.path().join("proc/sys")).unwrap();
        let ctx = Context::new(dir.path(), Config::default());
        assert_eq!(ctx.proc, Some(dir.path().join("proc")));
        assert!(ctx.sys.is_none());
    }
}
