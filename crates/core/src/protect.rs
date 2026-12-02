//! Built-in protected processes and ports.
//!
//! * [`ProtectionLevel::System`]: never killed without `--force` **and**
//!   typing the port number, never marked stale, hidden from `list` unless
//!   `--all` (except entries with `always_show`).
//! * [`ProtectionLevel::StaleOnly`]: databases and container backends. Never
//!   marked stale, but the user can kill them explicitly.

use crate::config::ProtectConfig;
use crate::model::{ProcessInfo, Protection, ProtectionLevel};

/// Operating system whose built-in list to use. Exposed so the per-OS lists
/// can be unit-tested on any platform.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Os {
    MacOs,
    Windows,
}

impl Os {
    pub fn current() -> Self {
        #[cfg(target_os = "windows")]
        {
            Os::Windows
        }
        #[cfg(not(target_os = "windows"))]
        {
            Os::MacOs
        }
    }
}

#[derive(Debug, Clone)]
struct Rule {
    /// Lower-case process name without a `.exe` suffix.
    name: Option<String>,
    pid: Option<u32>,
    port: Option<u16>,
    level: ProtectionLevel,
    reason: String,
    always_show: bool,
}

const AIRPLAY_REASON: &str = "AirPlay Receiver (ControlCenter) listens on ports 5000 and 7000, \
which often clash with Flask and other dev servers. To free them, turn off \
System Settings → General → AirDrop & Handoff → AirPlay Receiver.";

#[derive(Debug, Clone)]
pub struct ProtectList {
    rules: Vec<Rule>,
}

fn normalize(name: &str) -> String {
    let lower = name.to_ascii_lowercase();
    match lower.strip_suffix(".exe") {
        Some(stem) => stem.to_string(),
        None => lower,
    }
}

impl ProtectList {
    /// Built-in rules for the current OS, adjusted by the user's config.
    pub fn new(config: &ProtectConfig) -> Self {
        Self::for_os(Os::current(), config)
    }

    pub fn for_os(os: Os, config: &ProtectConfig) -> Self {
        let sys = |name: &str, reason: &str| Rule {
            name: Some(normalize(name)),
            pid: None,
            port: None,
            level: ProtectionLevel::System,
            reason: reason.to_string(),
            always_show: false,
        };
        let sys_pid = |pid: u32, reason: &str| Rule {
            name: None,
            pid: Some(pid),
            port: None,
            level: ProtectionLevel::System,
            reason: reason.to_string(),
            always_show: false,
        };
        let stale_only = |name: &str, reason: &str| Rule {
            name: Some(normalize(name)),
            pid: None,
            port: None,
            level: ProtectionLevel::StaleOnly,
            reason: reason.to_string(),
            always_show: false,
        };

        let mut rules = Vec::new();
        match os {
            Os::MacOs => {
                rules.push(sys_pid(1, "launchd, the macOS init process"));
                rules.push(sys("launchd", "launchd, the macOS init process"));
                rules.push(Rule {
                    always_show: true,
                    ..sys("ControlCenter", AIRPLAY_REASON)
                });
                rules.push(sys("rapportd", "macOS Continuity / Handoff service"));
                rules.push(sys("mDNSResponder", "macOS Bonjour / DNS service"));
                rules.push(sys("sharingd", "macOS AirDrop / sharing service"));
            }
            Os::Windows => {
                rules.push(sys_pid(0, "System Idle Process"));
                rules.push(sys_pid(
                    4,
                    "Windows kernel (System); holds 445, 139 and others",
                ));
                rules.push(sys("System", "Windows kernel (System)"));
                rules.push(sys(
                    "svchost.exe",
                    "Windows service host; holds 135 and many more",
                ));
                rules.push(sys("lsass.exe", "Windows Local Security Authority"));
                rules.push(sys("wininit.exe", "Windows startup process"));
                rules.push(sys("services.exe", "Windows Service Control Manager"));
                rules.push(sys("spoolsv.exe", "Windows print spooler"));
            }
        }

        const DB: &str = "database; never marked stale";
        const CONTAINERS: &str = "container / VM backend; never marked stale";
        for name in [
            "postgres",
            "postmaster",
            "mysqld",
            "mariadbd",
            "redis-server",
            "mongod",
        ] {
            rules.push(stale_only(name, DB));
        }
        for name in [
            "com.docker.backend",
            "com.docker.vpnkit",
            "vpnkit",
            "dockerd",
            "docker-proxy",
            "Docker Desktop",
            "OrbStack",
            "OrbStack Helper",
            "wslhost",
            "wslservice",
            "wslrelay",
            "vmmem",
            "vmmemWSL",
        ] {
            rules.push(stale_only(name, CONTAINERS));
        }

        // User adjustments from config.
        let removed: Vec<String> = config.remove.iter().map(|n| normalize(n)).collect();
        rules.retain(|r| r.name.as_ref().is_none_or(|n| !removed.contains(n)));
        for name in &config.processes {
            rules.push(sys(name, "protected in config"));
        }
        for name in &config.stale_only {
            rules.push(stale_only(name, "protected from stale detection in config"));
        }
        for &port in &config.ports {
            rules.push(Rule {
                name: None,
                pid: None,
                port: Some(port),
                level: ProtectionLevel::System,
                reason: "port protected in config".to_string(),
                always_show: false,
            });
        }
        Self { rules }
    }

    fn matches(rule: &Rule, port: u16, process: Option<&ProcessInfo>) -> bool {
        if let Some(p) = rule.port {
            return p == port;
        }
        let Some(proc_) = process else {
            return false;
        };
        if let Some(pid) = rule.pid {
            return pid == proc_.pid;
        }
        rule.name
            .as_ref()
            .is_some_and(|n| *n == normalize(&proc_.name))
    }

    /// The strongest protection that applies to a port and its processes.
    pub fn check(&self, port: u16, processes: &[ProcessInfo]) -> Option<Protection> {
        let mut best: Option<&Rule> = None;
        for rule in &self.rules {
            let hit = Self::matches(rule, port, None)
                || processes.iter().any(|p| Self::matches(rule, port, Some(p)));
            if !hit {
                continue;
            }
            let stronger = match best {
                None => true,
                Some(b) => {
                    b.level == ProtectionLevel::StaleOnly && rule.level == ProtectionLevel::System
                }
            };
            if stronger {
                best = Some(rule);
            }
        }
        best.map(|r| Protection {
            level: r.level,
            reason: r.reason.clone(),
            always_show: r.always_show,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn proc_named(pid: u32, name: &str) -> ProcessInfo {
        ProcessInfo {
            pid,
            name: name.into(),
            accessible: true,
            owned_by_current_user: true,
            ..Default::default()
        }
    }

    #[test]
    fn airplay_is_system_and_always_shown() {
        let list = ProtectList::for_os(Os::MacOs, &ProtectConfig::default());
        let p = list
            .check(5000, &[proc_named(600, "ControlCenter")])
            .unwrap();
        assert_eq!(p.level, ProtectionLevel::System);
        assert!(p.always_show);
        assert!(p.reason.contains("AirPlay"));
    }

    #[test]
    fn windows_names_match_case_insensitively_with_exe() {
        let list = ProtectList::for_os(Os::Windows, &ProtectConfig::default());
        let p = list.check(135, &[proc_named(900, "SvcHost.EXE")]).unwrap();
        assert_eq!(p.level, ProtectionLevel::System);
        assert!(list.check(445, &[proc_named(4, "System")]).is_some());
        // macOS rules don't leak into Windows.
        assert!(list
            .check(5000, &[proc_named(600, "ControlCenter")])
            .is_none());
    }

    #[test]
    fn databases_are_stale_only() {
        let list = ProtectList::for_os(Os::MacOs, &ProtectConfig::default());
        let p = list.check(5432, &[proc_named(77, "postgres")]).unwrap();
        assert_eq!(p.level, ProtectionLevel::StaleOnly);
        let w = ProtectList::for_os(Os::Windows, &ProtectConfig::default());
        assert_eq!(
            w.check(6379, &[proc_named(77, "redis-server.exe")])
                .unwrap()
                .level,
            ProtectionLevel::StaleOnly
        );
    }

    #[test]
    fn dev_servers_are_not_protected() {
        let list = ProtectList::for_os(Os::MacOs, &ProtectConfig::default());
        assert!(list.check(3000, &[proc_named(123, "node")]).is_none());
    }

    #[test]
    fn config_can_add_and_remove() {
        let cfg = ProtectConfig {
            processes: vec!["caddy".into()],
            stale_only: vec![],
            remove: vec!["postgres".into()],
            ports: vec![8443],
        };
        let list = ProtectList::for_os(Os::MacOs, &cfg);
        assert!(list.check(5432, &[proc_named(77, "postgres")]).is_none());
        assert_eq!(
            list.check(80, &[proc_named(5, "caddy")]).unwrap().level,
            ProtectionLevel::System
        );
        assert!(list.check(8443, &[proc_named(9, "node")]).is_some());
    }

    #[test]
    fn system_beats_stale_only() {
        let list = ProtectList::for_os(Os::MacOs, &ProtectConfig::default());
        let p = list
            .check(
                5000,
                &[proc_named(77, "postgres"), proc_named(600, "ControlCenter")],
            )
            .unwrap();
        assert_eq!(p.level, ProtectionLevel::System);
    }
}
