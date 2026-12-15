//! Known rootkit artifacts from data/rootkits.toml: files, directories and
//! kernel module names.

use std::collections::BTreeSet;
use std::fs;

use serde::Deserialize;

use crate::check::{Category, Check, Outcome, Severity};
use crate::context::Context;
use crate::procfs;
use crate::util;

pub const DATA: &str = include_str!("../../data/rootkits.toml");

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rootkit {
    pub name: String,
    pub kind: String,
    #[serde(default)]
    pub files: Vec<String>,
    #[serde(default)]
    pub dirs: Vec<String>,
    #[serde(default)]
    pub names: Vec<String>,
    #[serde(default)]
    pub modules: Vec<String>,
    pub source: String,
}

#[derive(Debug, Deserialize)]
struct Data {
    rootkit: Vec<Rootkit>,
}

pub fn parse(text: &str) -> Result<Vec<Rootkit>, String> {
    toml::from_str::<Data>(text)
        .map(|d| d.rootkit)
        .map_err(|e| e.to_string())
}

/// The built-in list.
pub fn known() -> Vec<Rootkit> {
    parse(DATA).expect("data/rootkits.toml parses")
}

pub fn checks() -> Vec<Check> {
    vec![
        Check::new(
            "rootkit-files",
            Category::Rootkit,
            Severity::High,
            "No files or directories of known rootkits and backdoors",
            "Treat the host as compromised: isolate it, keep a copy of the files for \
             analysis and reinstall from trusted media. Rootkits hide more than they \
             leave in plain sight.",
            |ctx| files(ctx, &known()),
        ),
        Check::new(
            "rootkit-modules",
            Category::Rootkit,
            Severity::High,
            "No kernel modules of known rootkits are loaded or installed",
            "A loaded rootkit module controls what the system reports. Reboot from \
             trusted media, remove the module file and whatever loads it, or reinstall.",
            |ctx| modules(ctx, &known()),
        ),
    ]
}

/// Directories searched for the bare file names of `names`.
pub const LIB_DIRS: &[&str] = &[
    "/lib",
    "/lib64",
    "/lib/tls",
    "/lib64/tls",
    "/usr/lib",
    "/usr/lib64",
    "/lib/x86_64-linux-gnu",
    "/usr/lib/x86_64-linux-gnu",
    "/lib/aarch64-linux-gnu",
    "/usr/lib/aarch64-linux-gnu",
];

pub fn files(ctx: &Context, list: &[Rootkit]) -> Outcome {
    let mut bad = Vec::new();
    let mut n = 0;
    let mut lib_dirs = Vec::new();
    for d in LIB_DIRS {
        if let Some(c) = ctx.canonical(d)
            && !lib_dirs.contains(&c)
        {
            lib_dirs.push(c);
        }
    }
    for rk in list {
        let named: Vec<String> = rk
            .names
            .iter()
            .flat_map(|n| lib_dirs.iter().map(move |d| util::vjoin(d, n)))
            .collect();
        for (path, is_dir) in rk
            .files
            .iter()
            .map(|p| (p, false))
            .chain(rk.dirs.iter().map(|p| (p, true)))
            .chain(named.iter().map(|p| (p, false)))
        {
            n += 1;
            if let Ok(md) = fs::symlink_metadata(ctx.path_nofollow(path))
                && (!is_dir || md.is_dir())
            {
                bad.push(format!("{path} ({}, {})", rk.name, rk.kind));
            }
        }
    }
    Outcome::from_list(
        bad,
        "files of known rootkits found",
        &format!("none of {n} known rootkit paths exist"),
    )
}

/// Module files (name without .ko and compression suffixes) under a
/// modules tree.
pub fn module_files(ctx: &Context, vdir: &str) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    crate::baseline::walk(ctx, vdir, 10, &mut |v, md| {
        if md.is_file()
            && let Some(name) = v.rsplit('/').next()
            && let Some(stem) = module_stem(name)
        {
            out.insert(procfs::module_name(stem));
        }
    });
    out
}

/// "foo.ko", "foo.ko.xz", "foo.ko.zst" and "foo.ko.gz" to "foo".
pub fn module_stem(name: &str) -> Option<&str> {
    let base = name
        .strip_suffix(".xz")
        .or_else(|| name.strip_suffix(".zst"))
        .or_else(|| name.strip_suffix(".gz"))
        .unwrap_or(name);
    base.strip_suffix(".ko")
}

pub fn modules(ctx: &Context, list: &[Rootkit]) -> Outcome {
    let wanted: Vec<(String, &Rootkit)> = list
        .iter()
        .flat_map(|rk| rk.modules.iter().map(move |m| (procfs::module_name(m), rk)))
        .collect();
    let mut bad = Vec::new();
    let mut looked = Vec::new();
    if let Some(p) = ctx.proc_path("modules")
        && let Ok(text) = fs::read_to_string(&p)
    {
        looked.push("/proc/modules");
        for m in procfs::modules(&text) {
            let m = procfs::module_name(&m);
            if let Some((_, rk)) = wanted.iter().find(|(w, _)| *w == m) {
                bad.push(format!("loaded: {m} ({}, {})", rk.name, rk.kind));
            }
        }
    }
    for d in ["/lib/modules", "/usr/lib/modules"] {
        if ctx.path(d).is_dir() {
            looked.push(d);
        }
    }
    let mut files = BTreeSet::new();
    let mut seen = BTreeSet::new();
    for d in ["/lib/modules", "/usr/lib/modules"] {
        if let Some(c) = ctx.canonical(d)
            && seen.insert(c.clone())
        {
            files.extend(module_files(ctx, &c));
        }
    }
    for (w, rk) in &wanted {
        if files.contains(w) {
            bad.push(format!("installed: {w}.ko ({}, {})", rk.name, rk.kind));
        }
    }
    if looked.is_empty() {
        return Outcome::skip("no /proc/modules and no /lib/modules to look in");
    }
    Outcome::from_list(
        bad,
        "modules of known rootkits found",
        &format!(
            "none of {} known module names in {}",
            wanted.len(),
            looked.join(", ")
        ),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::check::Status;
    use crate::config::Config;

    #[test]
    fn data_is_well_formed() {
        let list = known();
        assert!(list.len() >= 10);
        for rk in &list {
            assert!(!rk.source.is_empty(), "{}", rk.name);
            assert!(
                !rk.files.is_empty()
                    || !rk.dirs.is_empty()
                    || !rk.modules.is_empty()
                    || !rk.names.is_empty(),
                "{}",
                rk.name
            );
            for p in rk.files.iter().chain(&rk.dirs) {
                assert!(p.starts_with('/'), "{p}");
            }
        }
        assert!(parse("[[rootkit]]\nname = \"x\"\n").is_err());
    }

    #[test]
    fn planted_artifacts() {
        let dir = tempfile::tempdir().unwrap();
        let r = dir.path();
        let ctx = Context::new(r, Config::default());
        assert_eq!(files(&ctx, &known()).status, Status::Ok);
        assert_eq!(modules(&ctx, &known()).status, Status::Skipped);

        fs::create_dir_all(r.join("reptile")).unwrap();
        fs::write(r.join("reptile/reptile_cmd"), "").unwrap();
        fs::create_dir_all(r.join("etc/khubd.p2")).unwrap();
        // A file where a directory is expected does not count.
        fs::create_dir_all(r.join("dev/shm")).unwrap();
        fs::write(r.join("dev/shm/ldx"), "").unwrap();
        fs::create_dir_all(r.join("usr/lib64")).unwrap();
        std::os::unix::fs::symlink("usr/lib64", r.join("lib64")).unwrap();
        fs::write(r.join("usr/lib64/libns2.so"), "").unwrap();
        let o = files(&ctx, &known());
        assert_eq!(o.status, Status::Warning);
        assert!(
            o.details
                .contains(&"/usr/lib64/libns2.so (Ebury, OpenSSH backdoor)".to_string())
        );
        assert!(
            o.details
                .iter()
                .any(|d| d.starts_with("/reptile/reptile_cmd (Reptile"))
        );
        assert!(o.details.iter().any(|d| d.starts_with("/reptile (Reptile")));
        assert!(
            o.details
                .iter()
                .any(|d| d.starts_with("/etc/khubd.p2 (Phalanx2"))
        );
        assert!(!o.details.iter().any(|d| d.starts_with("/dev/shm/ldx ")));

        fs::create_dir_all(r.join("lib/modules/6.1.0/extra")).unwrap();
        fs::write(r.join("lib/modules/6.1.0/kernel.ko"), "").unwrap();
        let o = modules(&ctx, &known());
        assert_eq!(o.status, Status::Ok, "{o:?}");
        fs::write(r.join("lib/modules/6.1.0/extra/diamorphine.ko.xz"), "").unwrap();
        fs::create_dir_all(r.join("proc")).unwrap();
        fs::write(
            r.join("proc/modules"),
            "suterusu 1 0 - Live 0x0\next4 1 0 - Live 0x0\n",
        )
        .unwrap();
        let ctx = Context::new(r, Config::default());
        let o = modules(&ctx, &known());
        assert_eq!(o.status, Status::Warning);
        assert_eq!(
            o.details,
            [
                "loaded: suterusu (Suterusu, LKM rootkit)",
                "installed: diamorphine.ko (Diamorphine, LKM rootkit)"
            ]
        );
    }

    #[test]
    fn stems() {
        assert_eq!(module_stem("a.ko"), Some("a"));
        assert_eq!(module_stem("a.ko.zst"), Some("a"));
        assert_eq!(module_stem("a.ko.gz"), Some("a"));
        assert_eq!(module_stem("a.ko.xz"), Some("a"));
        assert_eq!(module_stem("modules.dep"), None);
    }
}
