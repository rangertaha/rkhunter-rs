//! The configuration file, /etc/rkhunter-rs/config.toml by default. Every
//! key is optional; a missing file means the defaults.

use std::fs;
use std::io;
use std::path::Path;

use serde::Deserialize;

pub const DEFAULT_PATH: &str = "/etc/rkhunter-rs/config.toml";
pub const DEFAULT_STATE: &str = "/var/lib/rkhunter-rs/baseline.json";

#[derive(Debug, Clone, Default, Deserialize, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    pub check: CheckSection,
    pub baseline: BaselineSection,
    pub hidden: HiddenSection,
    pub system: SystemSection,
    pub ssh: SshSection,
    pub kernel: KernelSection,
}

#[derive(Debug, Clone, Default, Deserialize, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct CheckSection {
    /// Check ids never run.
    pub skip: Vec<String>,
    /// Checks that are off by default to run anyway (package-verify).
    pub enable: Vec<String>,
}

#[derive(Debug, Clone, Deserialize, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct BaselineSection {
    /// Where `baseline` writes and `check` reads the state file.
    pub state: String,
    /// Extra files to record.
    pub files: Vec<String>,
    /// Extra directories whose files (not subdirectories) are recorded.
    pub dirs: Vec<String>,
    /// Paths (or `*` patterns on the full path) left out of the baseline.
    pub exclude: Vec<String>,
    /// Report changed config files (`c` in dpkg/rpm output) as well.
    pub package_conffiles: bool,
}

impl Default for BaselineSection {
    fn default() -> Self {
        BaselineSection {
            state: DEFAULT_STATE.into(),
            files: Vec::new(),
            dirs: Vec::new(),
            exclude: Vec::new(),
            package_conffiles: false,
        }
    }
}

#[derive(Debug, Clone, Default, Deserialize, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct HiddenSection {
    /// Highest PID probed; 0 means kernel.pid_max.
    pub max_pid: u32,
    /// Ports known to be in use without a socket in /proc/net (rare).
    pub allow_ports: Vec<u16>,
}

#[derive(Debug, Clone, Deserialize, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct SystemSection {
    /// Startup files changed within this many days are reported.
    pub recent_days: u32,
    /// Directories searched for world-writable files.
    pub world_writable_dirs: Vec<String>,
    /// Directories searched for SUID and SGID files.
    pub suid_dirs: Vec<String>,
    /// Directories whose entries are checked for hidden (dot) names.
    pub hidden_dirs: Vec<String>,
    /// Paths (or `*` patterns) allowed by the file checks.
    pub allow_paths: Vec<String>,
    /// memfd names allowed in executable mappings.
    pub allow_memfd: Vec<String>,
    /// LD_PRELOAD values allowed in process environments.
    pub allow_preload: Vec<String>,
    /// Kernel taint letters that are not reported.
    pub allow_taint: String,
}

impl Default for SystemSection {
    fn default() -> Self {
        let s = |v: &[&str]| v.iter().map(|x| x.to_string()).collect();
        SystemSection {
            recent_days: 7,
            world_writable_dirs: s(&[
                "/bin",
                "/sbin",
                "/usr/bin",
                "/usr/sbin",
                "/usr/local/bin",
                "/usr/local/sbin",
                "/usr/libexec",
                "/etc",
                "/boot",
            ]),
            suid_dirs: s(&[
                "/bin",
                "/sbin",
                "/usr/bin",
                "/usr/sbin",
                "/usr/local/bin",
                "/usr/local/sbin",
                "/usr/lib",
                "/usr/libexec",
                "/usr/lib64",
                "/opt",
                "/tmp",
                "/var/tmp",
                "/dev/shm",
            ]),
            hidden_dirs: s(&[
                "/",
                "/bin",
                "/sbin",
                "/usr",
                "/usr/bin",
                "/usr/sbin",
                "/usr/lib",
                "/usr/lib64",
                "/usr/local",
                "/usr/local/bin",
                "/usr/local/sbin",
                "/usr/local/lib",
                "/usr/share",
                "/lib",
                "/lib64",
                "/etc",
                "/dev",
                "/var",
                "/var/lib",
                "/boot",
            ]),
            allow_paths: Vec::new(),
            allow_memfd: Vec::new(),
            allow_preload: Vec::new(),
            allow_taint: String::new(),
        }
    }
}

#[derive(Debug, Clone, Deserialize, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct SshSection {
    /// Highest MaxAuthTries not reported.
    pub max_auth_tries: u32,
    /// Use `sshd -T` when it works (needs root to read the host keys).
    pub use_sshd: bool,
}

impl Default for SshSection {
    fn default() -> Self {
        SshSection {
            max_auth_tries: 6,
            use_sshd: true,
        }
    }
}

#[derive(Debug, Clone, Default, Deserialize, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct KernelSection {
    /// sysctl names whose checks are not run, e.g. "kernel.sysrq".
    pub ignore: Vec<String>,
}

impl Config {
    pub fn parse(text: &str) -> Result<Config, String> {
        toml::from_str(text).map_err(|e| e.to_string())
    }

    /// Loads a config file. A missing file at the default path gives the
    /// defaults; a missing file named on the command line is an error.
    pub fn load(path: &Path, explicit: bool) -> Result<Config, String> {
        match fs::read_to_string(path) {
            Ok(t) => Config::parse(&t).map_err(|e| format!("{}: {e}", path.display())),
            Err(e) if e.kind() == io::ErrorKind::NotFound && !explicit => Ok(Config::default()),
            Err(e) => Err(format!("{}: {e}", path.display())),
        }
    }

    /// Whether a path is allowed by `system.allow_paths`.
    pub fn allowed(&self, path: &str) -> bool {
        self.system
            .allow_paths
            .iter()
            .any(|p| p == path || crate::util::glob_match(p, path))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_and_parse() {
        let c = Config::parse("").unwrap();
        assert_eq!(c, Config::default());
        assert_eq!(c.baseline.state, DEFAULT_STATE);
        let c = Config::parse(
            "[check]\nskip = [\"ssh-x11-forwarding\"]\n[system]\nrecent_days = 3\nallow_paths = [\"/etc/.git*\"]\n",
        )
        .unwrap();
        assert_eq!(c.check.skip, vec!["ssh-x11-forwarding"]);
        assert_eq!(c.system.recent_days, 3);
        assert!(c.allowed("/etc/.gitignore"));
        assert!(!c.allowed("/etc/.hidden"));
        assert!(Config::parse("[nope]\n").is_err());
        assert!(Config::parse("[system]\nrecent_days = \"x\"\n").is_err());
    }

    #[test]
    fn shipped_config_parses() {
        let c = Config::parse(include_str!("../etc/config.toml")).unwrap();
        assert_eq!(c, Config::default());
    }

    #[test]
    fn load_missing() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("none.toml");
        assert_eq!(Config::load(&p, false).unwrap(), Config::default());
        assert!(Config::load(&p, true).is_err());
        fs::write(&p, "bad = ").unwrap();
        assert!(Config::load(&p, false).is_err());
    }
}
