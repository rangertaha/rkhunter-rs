//! Accounts and the permissions of the files behind them: passwd, shadow,
//! group and gshadow, home directories, UID 0 and empty passwords, the
//! default umask and core dumps.

use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::MetadataExt;

use crate::check::{Category, Check, Outcome, Severity};
use crate::context::Context;
use crate::util;

/// An /etc/passwd entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct User {
    pub name: String,
    pub password: String,
    pub uid: u32,
    pub gid: u32,
    pub home: String,
    pub shell: String,
}

pub fn parse_passwd(text: &str) -> Vec<User> {
    text.lines()
        .filter(|l| !l.trim().is_empty() && !l.starts_with('#') && !l.starts_with('+'))
        .filter_map(|l| {
            let f: Vec<&str> = l.split(':').collect();
            if f.len() < 7 {
                return None;
            }
            Some(User {
                name: f[0].into(),
                password: f[1].into(),
                uid: f[2].parse().ok()?,
                gid: f[3].parse().ok()?,
                home: f[5].into(),
                shell: f[6].into(),
            })
        })
        .collect()
}

fn users(ctx: &Context) -> Result<Vec<User>, Outcome> {
    match fs::read_to_string(ctx.path("/etc/passwd")) {
        Ok(t) => Ok(parse_passwd(&t)),
        Err(e) => Err(Outcome::skip(format!("/etc/passwd: {}", util::why(&e)))),
    }
}

/// A login shell, as opposed to nologin, false and the like.
fn login_shell(shell: &str) -> bool {
    !(shell.is_empty()
        || shell.ends_with("/nologin")
        || shell.ends_with("/false")
        || shell.ends_with("/sync")
        || shell.ends_with("/shutdown")
        || shell.ends_with("/halt"))
}

/// The lowest UID of regular users, from UID_MIN in /etc/login.defs.
fn uid_min(ctx: &Context) -> u32 {
    login_defs(ctx)
        .get("UID_MIN")
        .and_then(|v| v.parse().ok())
        .unwrap_or(1000)
}

/// Key/value settings of /etc/login.defs.
pub fn login_defs(ctx: &Context) -> BTreeMap<String, String> {
    let text = fs::read_to_string(ctx.path("/etc/login.defs")).unwrap_or_default();
    text.lines()
        .map(util::strip_comment)
        .filter_map(|l| {
            let mut it = l.split_whitespace();
            Some((it.next()?.to_string(), it.next()?.to_string()))
        })
        .collect()
}

struct FilePerm {
    id: &'static str,
    path: &'static str,
    /// Mode bits that must not be set.
    forbidden: u32,
    /// Groups allowed as owner group besides root (by name).
    groups: &'static [&'static str],
    severity: Severity,
    description: &'static str,
    remediation: &'static str,
}

const FILE_PERMS: &[FilePerm] = &[
    FilePerm {
        id: "perm-passwd",
        path: "/etc/passwd",
        forbidden: 0o7022,
        groups: &[],
        severity: Severity::High,
        description: "/etc/passwd is owned by root and writable by root only",
        remediation: "chown root:root /etc/passwd; chmod 644 /etc/passwd",
    },
    FilePerm {
        id: "perm-group",
        path: "/etc/group",
        forbidden: 0o7022,
        groups: &[],
        severity: Severity::High,
        description: "/etc/group is owned by root and writable by root only",
        remediation: "chown root:root /etc/group; chmod 644 /etc/group",
    },
    FilePerm {
        id: "perm-shadow",
        path: "/etc/shadow",
        forbidden: 0o7037,
        groups: &["shadow"],
        severity: Severity::High,
        description: "/etc/shadow is owned by root and not readable by others",
        remediation: "chown root:shadow /etc/shadow (root:root where there is no shadow group); \
                      chmod 640 /etc/shadow (000 or 600 on Red Hat style systems).",
    },
    FilePerm {
        id: "perm-gshadow",
        path: "/etc/gshadow",
        forbidden: 0o7037,
        groups: &["shadow"],
        severity: Severity::Medium,
        description: "/etc/gshadow is owned by root and not readable by others",
        remediation: "chown root:shadow /etc/gshadow; chmod 640 /etc/gshadow",
    },
];

/// GID of a group name from /etc/group.
fn gid_of(ctx: &Context, name: &str) -> Option<u32> {
    let text = fs::read_to_string(ctx.path("/etc/group")).ok()?;
    text.lines().find_map(|l| {
        let f: Vec<&str> = l.split(':').collect();
        (f.len() >= 3 && f[0] == name).then(|| f[2].parse().ok())?
    })
}

fn file_perm(ctx: &Context, p: &FilePerm) -> Outcome {
    let md = match fs::metadata(ctx.path(p.path)) {
        Ok(m) => m,
        Err(e) => return Outcome::skip(format!("{}: {}", p.path, util::why(&e))),
    };
    let mode = util::mode_octal(md.mode());
    let mut bad = Vec::new();
    if md.uid() != 0 {
        bad.push(format!("owner is UID {}, not root", md.uid()));
    }
    let ok_gids: Vec<u32> = std::iter::once(0)
        .chain(p.groups.iter().filter_map(|g| gid_of(ctx, g)))
        .collect();
    if !ok_gids.contains(&md.gid()) {
        bad.push(format!("group is GID {}", md.gid()));
    }
    if md.mode() & p.forbidden != 0 {
        bad.push(format!(
            "mode {mode} has {} set",
            util::mode_octal(md.mode() & p.forbidden)
        ));
    }
    if bad.is_empty() {
        Outcome::ok(format!(
            "{} mode {mode} owner {}:{}",
            p.path,
            md.uid(),
            md.gid()
        ))
    } else {
        Outcome::warn(
            format!("{} mode {mode} owner {}:{}", p.path, md.uid(), md.gid()),
            bad,
        )
    }
}

fn home_dirs(ctx: &Context) -> Outcome {
    let list = match users(ctx) {
        Ok(u) => u,
        Err(o) => return o,
    };
    let min = uid_min(ctx);
    let mut bad = Vec::new();
    let mut n = 0;
    for u in list
        .iter()
        .filter(|u| u.uid >= min && u.uid != 65534 && login_shell(&u.shell))
    {
        if u.home.is_empty() || u.home == "/" {
            continue;
        }
        let Ok(md) = fs::metadata(ctx.path(&u.home)) else {
            continue;
        };
        n += 1;
        let mode = md.mode();
        if mode & 0o002 != 0 {
            bad.push(format!(
                "{} ({}): world-writable, mode {}",
                u.home,
                u.name,
                util::mode_octal(mode)
            ));
        } else if mode & 0o020 != 0 {
            bad.push(format!(
                "{} ({}): group-writable, mode {}",
                u.home,
                u.name,
                util::mode_octal(mode)
            ));
        }
        if md.uid() != u.uid {
            bad.push(format!(
                "{} ({}): owned by UID {}, not {}",
                u.home,
                u.name,
                md.uid(),
                u.uid
            ));
        }
    }
    Outcome::from_list(
        bad,
        "home directories others can write to or that belong to someone else",
        &format!("{n} home directories of login users are private to their owners"),
    )
}

fn uid0(ctx: &Context) -> Outcome {
    let list = match users(ctx) {
        Ok(u) => u,
        Err(o) => return o,
    };
    let bad: Vec<String> = list
        .iter()
        .filter(|u| u.uid == 0 && u.name != "root")
        .map(|u| format!("{} has UID 0 (shell {})", u.name, u.shell))
        .collect();
    Outcome::from_list(
        bad,
        "accounts other than root have UID 0",
        "root is the only account with UID 0",
    )
}

fn dup_uid(ctx: &Context) -> Outcome {
    let list = match users(ctx) {
        Ok(u) => u,
        Err(o) => return o,
    };
    let mut by_uid: BTreeMap<u32, Vec<&str>> = BTreeMap::new();
    for u in &list {
        by_uid.entry(u.uid).or_default().push(&u.name);
    }
    let bad: Vec<String> = by_uid
        .iter()
        .filter(|(uid, names)| names.len() > 1 && **uid != 0)
        .map(|(uid, names)| format!("UID {uid}: {}", names.join(", ")))
        .collect();
    Outcome::from_list(
        bad,
        "accounts share a UID",
        &format!("{} accounts, each with its own UID", list.len()),
    )
}

/// Accounts with an empty password field in shadow (or in passwd for
/// accounts without a shadow entry).
pub fn empty_passwords(passwd: &[User], shadow: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut in_shadow = BTreeMap::new();
    for l in shadow.lines() {
        let f: Vec<&str> = l.split(':').collect();
        if f.len() >= 2 {
            in_shadow.insert(f[0].to_string(), f[1].to_string());
        }
    }
    for u in passwd {
        let pw = if u.password == "x" {
            in_shadow
                .get(&u.name)
                .cloned()
                .unwrap_or_else(|| "*".into())
        } else {
            u.password.clone()
        };
        if pw.is_empty() {
            out.push(format!("{} has an empty password", u.name));
        }
    }
    out
}

fn empty_pw(ctx: &Context) -> Outcome {
    let list = match users(ctx) {
        Ok(u) => u,
        Err(o) => return o,
    };
    let shadow = match fs::read_to_string(ctx.path("/etc/shadow")) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(e) => {
            // Without shadow only passwd's own password fields can be seen.
            let bad = empty_passwords(&list, "");
            if !bad.is_empty() {
                return Outcome::warn("accounts with empty passwords", bad);
            }
            return Outcome::skip(format!(
                "cannot read /etc/shadow ({}); run as root",
                util::why(&e)
            ));
        }
    };
    Outcome::from_list(
        empty_passwords(&list, &shadow),
        "accounts with empty passwords",
        &format!("none of {} accounts has an empty password", list.len()),
    )
}

/// Files that set the default umask for logins and shells.
const UMASK_FILES: &[&str] = &[
    "/etc/profile",
    "/etc/bash.bashrc",
    "/etc/bashrc",
    "/etc/csh.cshrc",
    "/etc/zsh/zprofile",
    "/etc/zprofile",
];

/// Every umask setting: (where, value).
pub fn umask_settings(ctx: &Context) -> Vec<(String, u32)> {
    let mut out = Vec::new();
    if let Some(v) = login_defs(ctx)
        .get("UMASK")
        .and_then(|v| util::parse_octal(v))
    {
        out.push(("/etc/login.defs UMASK".into(), v));
    }
    let mut files: Vec<String> = UMASK_FILES.iter().map(|s| s.to_string()).collect();
    for n in util::list_dir(&ctx.path("/etc/profile.d")).unwrap_or_default() {
        if n.ends_with(".sh") {
            files.push(format!("/etc/profile.d/{n}"));
        }
    }
    for f in files {
        let Ok(text) = fs::read_to_string(ctx.path(&f)) else {
            continue;
        };
        for (i, l) in text.lines().enumerate() {
            let l = util::strip_comment(l);
            let mut words = l.split_whitespace();
            while let Some(w) = words.next() {
                if w == "umask"
                    && let Some(v) = words
                        .next()
                        .and_then(|v| util::parse_octal(v.trim_end_matches(';')))
                {
                    out.push((format!("{f}:{}", i + 1), v));
                }
            }
        }
    }
    out
}

fn umask(ctx: &Context) -> Outcome {
    let settings = umask_settings(ctx);
    if settings.is_empty() {
        return Outcome::ok("no umask set; the default 022 applies");
    }
    let all: Vec<String> = settings
        .iter()
        .map(|(w, v)| format!("{w}: {v:03o}"))
        .collect();
    let bad: Vec<String> = settings
        .iter()
        .filter(|(_, v)| v & 0o002 == 0)
        .map(|(w, v)| format!("{w}: {v:03o} lets others write new files"))
        .collect();
    if bad.is_empty() {
        Outcome::ok(format!(
            "{} umask settings, all mask writes by others",
            all.len()
        ))
        .with(all)
    } else {
        Outcome::warn("default umask lets others write new files", bad)
    }
}

fn core_dumps(ctx: &Context) -> Outcome {
    let mut limited = Vec::new();
    let mut files = vec!["/etc/security/limits.conf".to_string()];
    for n in util::list_dir(&ctx.path("/etc/security/limits.d")).unwrap_or_default() {
        if n.ends_with(".conf") {
            files.push(format!("/etc/security/limits.d/{n}"));
        }
    }
    for f in &files {
        let text = fs::read_to_string(ctx.path(f)).unwrap_or_default();
        for l in text.lines().map(util::strip_comment) {
            let w: Vec<&str> = l.split_whitespace().collect();
            if w.len() == 4 && w[0] == "*" && w[1] == "hard" && w[2] == "core" && w[3] == "0" {
                limited.push(format!("{f}: * hard core 0"));
            }
        }
    }
    let mut coredump = vec!["/etc/systemd/coredump.conf".to_string()];
    for n in util::list_dir(&ctx.path("/etc/systemd/coredump.conf.d")).unwrap_or_default() {
        if n.ends_with(".conf") {
            coredump.push(format!("/etc/systemd/coredump.conf.d/{n}"));
        }
    }
    for f in &coredump {
        let text = fs::read_to_string(ctx.path(f)).unwrap_or_default();
        for l in text.lines().map(util::strip_comment) {
            if let Some((k, v)) = l.split_once('=')
                && k.trim() == "Storage"
                && v.trim() == "none"
            {
                limited.push(format!("{f}: Storage=none"));
            }
        }
    }
    if limited.is_empty() {
        Outcome::warn(
            "core dumps are not limited (no \"* hard core 0\" and no systemd-coredump Storage=none)",
            vec![],
        )
    } else {
        Outcome::ok("core dumps are limited").with(limited)
    }
}

pub fn checks() -> Vec<Check> {
    let mut v: Vec<Check> = FILE_PERMS
        .iter()
        .map(|p| {
            Check::new(
                p.id,
                Category::Accounts,
                p.severity,
                p.description,
                p.remediation,
                move |ctx| file_perm(ctx, p),
            )
        })
        .collect();
    v.extend([
        Check::new(
            "home-dirs",
            Category::Accounts,
            Severity::Medium,
            "Home directories belong to their users and others cannot write to them",
            "chmod go-w on each listed home directory (700 or 750 is usual) and chown it \
             to its user. Others who can write there can plant .bashrc or ssh keys.",
            home_dirs,
        ),
        Check::new(
            "uid0",
            Category::Accounts,
            Severity::High,
            "root is the only account with UID 0",
            "An extra UID 0 account is a second root login, a known backdoor. Remove it \
             (vipw) unless it is a documented alias of root.",
            uid0,
        ),
        Check::new(
            "dup-uid",
            Category::Accounts,
            Severity::Medium,
            "No two accounts share a UID",
            "Give each account its own UID (usermod -u); shared UIDs mix up ownership and logs.",
            dup_uid,
        ),
        Check::new(
            "empty-passwords",
            Category::Accounts,
            Severity::High,
            "No account has an empty password",
            "Lock the account (passwd -l) or set a password; an empty password lets anyone \
             log in or su to it.",
            empty_pw,
        ),
        Check::new(
            "umask",
            Category::Accounts,
            Severity::Low,
            "The default umask does not let others write new files",
            "Set UMASK 022 (or 027) in /etc/login.defs and remove looser umask lines from \
             /etc/profile and /etc/profile.d.",
            umask,
        ),
        Check::new(
            "core-dumps",
            Category::Accounts,
            Severity::Low,
            "Core dumps are limited",
            "Add \"* hard core 0\" to /etc/security/limits.conf, or set Storage=none in \
             /etc/systemd/coredump.conf, so crashes do not leave process memory on disk.",
            core_dumps,
        ),
    ]);
    v
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::check::Status;
    use crate::config::Config;
    use std::os::unix::fs::PermissionsExt;
    use std::path::Path;

    fn run(id: &str, ctx: &Context) -> Outcome {
        let c = checks().into_iter().find(|c| c.id == id).unwrap();
        (c.run)(ctx)
    }

    fn me() -> u32 {
        // SAFETY: getuid cannot fail.
        unsafe { libc::getuid() }
    }

    fn tree(passwd: &str) -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        fs::create_dir_all(dir.path().join("etc")).unwrap();
        fs::write(dir.path().join("etc/passwd"), passwd).unwrap();
        dir
    }

    #[test]
    fn passwd_parsing() {
        let u = parse_passwd(
            "root:x:0:0:root:/root:/bin/bash\n# c\n+::::::\nbad:line\nx:x:a:0::/:/bin/sh\n",
        );
        assert_eq!(u.len(), 1);
        assert_eq!(u[0].home, "/root");
        assert!(login_shell("/bin/bash"));
        assert!(!login_shell("/usr/sbin/nologin"));
        assert!(!login_shell(""));
    }

    #[test]
    fn uid0_and_duplicates() {
        let dir = tree(
            "root:x:0:0::/root:/bin/bash\ntoor:x:0:0::/root:/bin/sh\n\
             alice:x:1000:1000::/home/alice:/bin/bash\nbob:x:1000:1000::/home/bob:/bin/bash\n",
        );
        let ctx = Context::new(dir.path(), Config::default());
        assert_eq!(
            run("uid0", &ctx).details,
            ["toor has UID 0 (shell /bin/sh)"]
        );
        assert_eq!(run("dup-uid", &ctx).details, ["UID 1000: alice, bob"]);
        let dir = tree("root:x:0:0::/root:/bin/bash\n");
        let ctx = Context::new(dir.path(), Config::default());
        assert_eq!(run("uid0", &ctx).status, Status::Ok);
        assert_eq!(run("dup-uid", &ctx).status, Status::Ok);
        let empty = tempfile::tempdir().unwrap();
        let ctx = Context::new(empty.path(), Config::default());
        for id in [
            "uid0",
            "dup-uid",
            "home-dirs",
            "empty-passwords",
            "perm-passwd",
        ] {
            assert_eq!(run(id, &ctx).status, Status::Skipped, "{id}");
        }
    }

    #[test]
    fn empty_password_fields() {
        let dir = tree(
            "root:x:0:0::/root:/bin/bash\nguest:x:1001:1001::/home/guest:/bin/bash\n\
             old::1002:1002::/home/old:/bin/sh\nsvc:x:998:998::/:/usr/sbin/nologin\n",
        );
        let r = dir.path();
        fs::write(
            r.join("etc/shadow"),
            "root:$6$abc:19000::::::\nguest::19000::::::\nsvc:!:19000::::::\n",
        )
        .unwrap();
        let ctx = Context::new(r, Config::default());
        let o = run("empty-passwords", &ctx);
        assert_eq!(
            o.details,
            ["guest has an empty password", "old has an empty password"]
        );
        fs::write(
            r.join("etc/shadow"),
            "root:$6$abc:19000::::::\nguest:*:1::::::\n",
        )
        .unwrap();
        fs::write(r.join("etc/passwd"), "root:x:0:0::/root:/bin/bash\n").unwrap();
        assert_eq!(run("empty-passwords", &ctx).status, Status::Ok);
        if me() != 0 {
            fs::set_permissions(r.join("etc/shadow"), fs::Permissions::from_mode(0o000)).unwrap();
            let o = run("empty-passwords", &ctx);
            assert_eq!(o.status, Status::Skipped);
            assert!(o.message.contains("run as root"));
            fs::write(r.join("etc/passwd"), "old::1002:1002::/home/old:/bin/sh\n").unwrap();
            assert_eq!(run("empty-passwords", &ctx).status, Status::Warning);
        }
    }

    #[test]
    fn file_permissions() {
        let dir = tree("root:x:0:0::/root:/bin/bash\n");
        let r = dir.path();
        fs::write(r.join("etc/group"), "root:x:0:\nshadow:x:42:\n").unwrap();
        fs::write(r.join("etc/shadow"), "").unwrap();
        fs::set_permissions(r.join("etc/shadow"), fs::Permissions::from_mode(0o644)).unwrap();
        let ctx = Context::new(r, Config::default());
        let o = run("perm-shadow", &ctx);
        assert_eq!(o.status, Status::Warning);
        assert!(o.details.iter().any(|d| d == "mode 0644 has 0004 set"));
        if me() != 0 {
            assert!(o.details[0].starts_with("owner is UID"));
        }
        assert_eq!(run("perm-gshadow", &ctx).status, Status::Skipped);
        assert_eq!(gid_of(&ctx, "shadow"), Some(42));
        assert_eq!(gid_of(&ctx, "nope"), None);
    }

    #[test]
    fn homes() {
        let uid = me();
        let dir = tree(&format!(
            "root:x:0:0::/root:/bin/bash\nalice:x:{uid}:{uid}::/home/alice:/bin/bash\n\
             bob:x:{}:100::/home/bob:/bin/bash\nsvc:x:{uid}:1::/srv:/usr/sbin/nologin\n",
            uid + 1
        ));
        let r = dir.path();
        fs::create_dir_all(r.join("home/alice")).unwrap();
        fs::create_dir_all(r.join("home/bob")).unwrap();
        fs::create_dir_all(r.join("srv")).unwrap();
        fs::write(
            r.join("etc/login.defs"),
            format!("UID_MIN {}\n", uid.min(1000)),
        )
        .unwrap();
        fs::set_permissions(r.join("home/alice"), fs::Permissions::from_mode(0o750)).unwrap();
        fs::set_permissions(r.join("home/bob"), fs::Permissions::from_mode(0o777)).unwrap();
        fs::set_permissions(r.join("srv"), fs::Permissions::from_mode(0o777)).unwrap();
        let ctx = Context::new(r, Config::default());
        let o = run("home-dirs", &ctx);
        assert_eq!(
            o.details,
            [
                "/home/bob (bob): world-writable, mode 0777".to_string(),
                format!("/home/bob (bob): owned by UID {uid}, not {}", uid + 1)
            ]
        );
        fs::set_permissions(r.join("home/bob"), fs::Permissions::from_mode(0o770)).unwrap();
        let o = run("home-dirs", &ctx);
        assert!(o.details[0].contains("group-writable"));
    }

    #[test]
    fn umasks() {
        let dir = tree("");
        let r = dir.path();
        let ctx = Context::new(r, Config::default());
        assert_eq!(
            run("umask", &ctx).message,
            "no umask set; the default 022 applies"
        );
        fs::write(r.join("etc/login.defs"), "UMASK\t\t022\nUID_MIN 1000\n").unwrap();
        fs::create_dir_all(r.join("etc/profile.d")).unwrap();
        fs::write(
            r.join("etc/profile.d/umask.sh"),
            "# umask 000\nif true; then umask 027; fi\n",
        )
        .unwrap();
        let o = run("umask", &ctx);
        assert_eq!(o.status, Status::Ok);
        assert_eq!(
            o.details,
            [
                "/etc/login.defs UMASK: 022",
                "/etc/profile.d/umask.sh:2: 027"
            ]
        );
        fs::write(r.join("etc/profile"), "umask 000\n").unwrap();
        let o = run("umask", &ctx);
        assert_eq!(
            o.details,
            ["/etc/profile:1: 000 lets others write new files"]
        );
    }

    #[test]
    fn cores() {
        let dir = tree("");
        let r = dir.path();
        let ctx = Context::new(r, Config::default());
        assert_eq!(run("core-dumps", &ctx).status, Status::Warning);
        fs::create_dir_all(r.join("etc/security/limits.d")).unwrap();
        fs::write(
            r.join("etc/security/limits.d/10-core.conf"),
            "*   hard   core   0\n",
        )
        .unwrap();
        assert_eq!(run("core-dumps", &ctx).status, Status::Ok);
        fs::remove_file(r.join("etc/security/limits.d/10-core.conf")).unwrap();
        fs::create_dir_all(r.join("etc/systemd/coredump.conf.d")).unwrap();
        fs::write(
            r.join("etc/systemd/coredump.conf.d/off.conf"),
            "[Coredump]\nStorage=none\n",
        )
        .unwrap();
        let o = run("core-dumps", &ctx);
        assert_eq!(
            o.details,
            ["/etc/systemd/coredump.conf.d/off.conf: Storage=none"]
        );
    }

    #[test]
    fn live_runs() {
        let ctx = Context::new(Path::new("/"), Config::default());
        for c in checks() {
            assert!(!(c.run)(&ctx).message.is_empty());
        }
    }
}
