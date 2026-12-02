//! Built-in protected processes and ports.
//!
//! * [`ProtectionLevel::Os`]: part of macOS or Windows. Never stopped by
//!   Strayport (not even with `--force`), never marked stale, hidden from
//!   `list` unless `--all` (except entries with `always_show`). Matched by
//!   name (`rapportd`, `svchost.exe`, …) **and** by location: anything run
//!   from `/System`, `/usr/libexec`, `/usr/sbin`, `/sbin`, `/Library/Apple`
//!   on macOS, or from the Windows folder on Windows.
//! * [`ProtectionLevel::System`]: protected in config. Never killed without
//!   `--force` **and** typing the port number, never marked stale, hidden
//!   from `list` unless `--all`.
//! * [`ProtectionLevel::StaleOnly`]: databases and container backends. Never
//!   marked stale, but the user can kill them explicitly.

use crate::config::ProtectConfig;
use crate::model::{ProcessInfo, Protection, ProtectionLevel};
use std::path::Path;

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
    os: Os,
}

/// Folders that only hold parts of the operating system.
const MAC_OS_DIRS: &[&str] = &[
    "/System/",
    "/usr/libexec/",
    "/usr/sbin/",
    "/sbin/",
    "/Library/Apple/",
];

/// `true` when `exe` is part of the operating system itself. `/usr/bin` is
/// left out on purpose: tools like `ssh` or `python3` live there and their
/// tunnels and servers belong to the user.
pub fn is_os_executable(os: Os, exe: &Path) -> bool {
    let s = exe.to_string_lossy();
    match os {
        Os::MacOs => MAC_OS_DIRS.iter().any(|d| s.starts_with(d)),
        Os::Windows => {
            let root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
            let mut root = root.to_ascii_lowercase();
            if !root.ends_with('\\') {
                root.push('\\');
            }
            s.to_ascii_lowercase().starts_with(&root)
        }
    }
}

fn os_reason(os: Os, p: &ProcessInfo) -> String {
    let what = match os {
        Os::MacOs => "Part of macOS",
        Os::Windows => "Part of Windows",
    };
    match &p.exe {
        Some(exe) => format!("{what} ({})", exe.display()),
        None => what.to_string(),
    }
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
            level: ProtectionLevel::Os,
            reason: reason.to_string(),
            always_show: false,
        };
        let sys_pid = |pid: u32, reason: &str| Rule {
            name: None,
            pid: Some(pid),
            port: None,
            level: ProtectionLevel::Os,
            reason: reason.to_string(),
            always_show: false,
        };
        let configured = |name: &str, reason: &str| Rule {
            level: ProtectionLevel::System,
            ..sys(name, reason)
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
            rules.push(configured(name, "protected in config"));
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
        Self { rules, os }
    }

    /// The OS whose rules this list holds.
    pub fn os(&self) -> Os {
        self.os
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
        let by_name = self.check_rules(port, processes);
        if by_name
            .as_ref()
            .is_some_and(|p| p.level == ProtectionLevel::Os)
        {
            return by_name;
        }
        let os_proc = processes.iter().find(|p| {
            p.exe
                .as_deref()
                .is_some_and(|e| is_os_executable(self.os, e))
        });
        match os_proc {
            Some(p) => Some(Protection {
                level: ProtectionLevel::Os,
                reason: os_reason(self.os, p),
                always_show: false,
            }),
            None => by_name,
        }
    }

    fn check_rules(&self, port: u16, processes: &[ProcessInfo]) -> Option<Protection> {
        let mut best: Option<&Rule> = None;
        for rule in &self.rules {
            let hit = Self::matches(rule, port, None)
                || processes.iter().any(|p| Self::matches(rule, port, Some(p)));
            if !hit {
                continue;
            }
            let stronger = match best {
                None => true,
                Some(b) => strength(rule.level) > strength(b.level),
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

fn strength(level: ProtectionLevel) -> u8 {
    match level {
        ProtectionLevel::Os => 3,
        ProtectionLevel::System => 2,
        ProtectionLevel::StaleOnly => 1,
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
        assert_eq!(p.level, ProtectionLevel::Os);
        assert!(p.always_show);
        assert!(p.reason.contains("AirPlay"));
    }

    #[test]
    fn windows_names_match_case_insensitively_with_exe() {
        let list = ProtectList::for_os(Os::Windows, &ProtectConfig::default());
        let p = list.check(135, &[proc_named(900, "SvcHost.EXE")]).unwrap();
        assert_eq!(p.level, ProtectionLevel::Os);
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
        assert_eq!(p.level, ProtectionLevel::Os);
    }

    fn proc_at(pid: u32, name: &str, exe: &str) -> ProcessInfo {
        ProcessInfo {
            exe: Some(exe.into()),
            ..proc_named(pid, name)
        }
    }

    #[test]
    fn anything_run_from_os_folders_is_locked() {
        let mac = ProtectList::for_os(Os::MacOs, &ProtectConfig::default());
        for exe in [
            "/usr/libexec/somethingd",
            "/System/Library/CoreServices/Foo.app/Contents/MacOS/Foo",
            "/usr/sbin/httpd",
        ] {
            let p = mac.check(9999, &[proc_at(50, "x", exe)]).unwrap();
            assert_eq!(p.level, ProtectionLevel::Os, "{exe}");
            assert!(p.reason.contains("Part of macOS"));
        }
        // User tools in /usr/bin (ssh tunnels, python3 -m http.server) and
        // Homebrew stay stoppable.
        for exe in ["/usr/bin/ssh", "/usr/bin/python3", "/opt/homebrew/bin/node"] {
            assert!(mac.check(9999, &[proc_at(50, "x", exe)]).is_none(), "{exe}");
        }

        let win = ProtectList::for_os(Os::Windows, &ProtectConfig::default());
        let p = win
            .check(5357, &[proc_at(50, "x", r"C:\Windows\System32\foo.exe")])
            .unwrap();
        assert_eq!(p.level, ProtectionLevel::Os);
        assert!(win
            .check(
                3000,
                &[proc_at(50, "node.exe", r"C:\Program Files\nodejs\node.exe")]
            )
            .is_none());
    }

    #[test]
    fn config_cannot_unlock_os_services() {
        let cfg = ProtectConfig {
            remove: vec!["rapportd".into()],
            ..Default::default()
        };
        let list = ProtectList::for_os(Os::MacOs, &cfg);
        let p = list
            .check(51503, &[proc_at(70, "rapportd", "/usr/libexec/rapportd")])
            .unwrap();
        assert_eq!(p.level, ProtectionLevel::Os);
    }

    #[test]
    fn configured_processes_need_typed_confirmation() {
        let cfg = ProtectConfig {
            processes: vec!["caddy".into()],
            ..Default::default()
        };
        let list = ProtectList::for_os(Os::MacOs, &cfg);
        let p = list.check(80, &[proc_named(5, "caddy")]).unwrap();
        assert_eq!(p.level, ProtectionLevel::System);
    }
}
