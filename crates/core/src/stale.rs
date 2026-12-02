//! Forgotten-server detection.
//!
//! A listener is **stale** when it is a dev process (a framework was detected,
//! or the runtime is node/bun/deno/python/ruby/php/go/dotnet), it is not
//! protected, every owning process belongs to the current user, **and** one of:
//!
//! * **Orphaned.** First climb through any launchers that started it
//!   (`npm run dev` → `sh` → `node`, `nodemon`, …), then look at what started
//!   that chain:
//!   - macOS: its parent is `launchd` (PID 1) and it has no controlling TTY.
//!   - Windows: its parent PID no longer exists, or now belongs to a newer
//!     process (Windows reuses PIDs, so start times are compared).
//!
//!   Closing a terminal re-parents `npm`, not the server under it, which is
//!   why the launcher chain is climbed first.
//! * **Idle.** Uptime is above the threshold (default 2h) and every recent
//!   sample saw zero established connections *into* its listening ports.
//!
//! Users need to trust this list, so keep CLAUDE.md in sync with any change.

use crate::kill::{is_launcher, is_shell};
use crate::model::{Listener, ProcessInfo, Scan};
use crate::project::is_dev_runtime;
use crate::protect::Os;
use crate::sys::ProcessSource;
use serde::Serialize;
use std::collections::{HashMap, VecDeque};

/// Default idle threshold: 2 hours.
pub const DEFAULT_OLDER_THAN_SECS: u64 = 2 * 60 * 60;
/// Connection samples kept per process.
const MAX_SAMPLES: usize = 30;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum StaleReason {
    /// The terminal or tool that started it is gone.
    Orphaned,
    /// Up for `uptime_secs` with no client connections in any recent sample.
    Idle { uptime_secs: u64 },
}

impl StaleReason {
    pub fn label(&self) -> String {
        match self {
            StaleReason::Orphaned => "orphaned".into(),
            StaleReason::Idle { .. } => "idle".into(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct StaleServer {
    pub listener: Listener,
    pub reasons: Vec<StaleReason>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct StaleReport {
    pub servers: Vec<StaleServer>,
    /// Total resident memory held by the stale servers.
    pub memory_bytes: u64,
    /// Number of connection samples the idle check is based on.
    pub samples: usize,
}

impl StaleReport {
    pub fn ports(&self) -> Vec<u16> {
        self.servers.iter().map(|s| s.listener.port).collect()
    }
}

/// Whether a listener is a dev server (the only kind we ever call stale).
pub fn is_dev_listener(l: &Listener) -> bool {
    l.project.as_ref().is_some_and(|p| p.framework.is_some())
        || l.processes.iter().any(|p| is_dev_runtime(&p.name))
}

/// Orphan rule for one process. `parent` is the process currently holding the
/// parent PID, if any.
pub fn is_orphaned(os: Os, process: &ProcessInfo, parent: Option<&ProcessInfo>) -> bool {
    match os {
        Os::MacOs => process.parent_pid == Some(1) && process.has_tty == Some(false),
        Os::Windows => {
            if process.parent_pid.is_none() {
                return false;
            }
            match parent {
                None => true,
                // A parent that started after the child is a different
                // process that reused the PID.
                Some(par) => matches!(
                    (par.start_time, process.start_time),
                    (Some(p), Some(c)) if p > c
                ),
            }
        }
    }
}

/// Climb from `process` through the launchers that started it. Returns the
/// top of that chain and its parent (if the parent still exists).
fn chain_root<S: ProcessSource>(
    source: &S,
    process: &ProcessInfo,
) -> (ProcessInfo, Option<ProcessInfo>) {
    let mut cur = process.clone();
    for _ in 0..6 {
        let parent = cur.parent_pid.and_then(|pp| source.process_info(pp));
        let Some(par) = parent else {
            return (cur, None);
        };
        let climb = is_launcher(&par)
            || (is_shell(&par.name)
                && par
                    .parent_pid
                    .and_then(|gp| source.process_info(gp))
                    .is_some_and(|gp| is_launcher(&gp)));
        if !climb || par.pid <= 1 {
            return (cur, Some(par));
        }
        cur = par;
    }
    let parent = cur.parent_pid.and_then(|pp| source.process_info(pp));
    (cur, parent)
}

/// Keeps recent inbound-connection samples per process so the idle check
/// isn't fooled by a single quiet moment. Long-running front-ends (TUI,
/// desktop app) keep one tracker and call [`StaleTracker::sample`] on every
/// scan; the CLI takes a few samples over about a second.
#[derive(Debug, Default)]
pub struct StaleTracker {
    samples: HashMap<u32, VecDeque<u32>>,
    rounds: usize,
}

impl StaleTracker {
    pub fn new() -> Self {
        Self::default()
    }

    /// Record inbound connection counts for every dev listener in `scan`.
    pub fn sample<S: ProcessSource>(&mut self, source: &S, scan: &Scan) {
        let mut ports_by_pid: HashMap<u32, Vec<u16>> = HashMap::new();
        for l in scan.listeners.iter().filter(|l| is_dev_listener(l)) {
            for p in &l.processes {
                ports_by_pid.entry(p.pid).or_default().push(l.port);
            }
        }
        // Forget processes that are gone.
        self.samples.retain(|pid, _| ports_by_pid.contains_key(pid));
        for (pid, ports) in ports_by_pid {
            let Some(count) = source.inbound_connections(pid, &ports) else {
                continue;
            };
            let history = self.samples.entry(pid).or_default();
            history.push_back(count);
            while history.len() > MAX_SAMPLES {
                history.pop_front();
            }
        }
        self.rounds = (self.rounds + 1).min(MAX_SAMPLES);
    }

    fn idle(&self, pid: u32) -> bool {
        self.samples
            .get(&pid)
            .is_some_and(|h| !h.is_empty() && h.iter().all(|&c| c == 0))
    }

    /// Apply the stale rules to `scan`.
    pub fn evaluate<S: ProcessSource>(
        &self,
        source: &S,
        scan: &Scan,
        older_than_secs: u64,
        os: Os,
        now: u64,
    ) -> StaleReport {
        let mut servers = Vec::new();
        for l in &scan.listeners {
            if !is_dev_listener(l)
                || l.protection.is_some()
                || l.processes.is_empty()
                || !l.processes.iter().all(|p| p.owned_by_current_user)
            {
                continue;
            }
            let mut reasons = Vec::new();
            let orphaned = l.processes.iter().all(|p| {
                let (root, parent) = chain_root(source, p);
                is_orphaned(os, &root, parent.as_ref())
            });
            if orphaned {
                reasons.push(StaleReason::Orphaned);
            }
            let uptime = l
                .primary()
                .and_then(|p| p.start_time)
                .map(|s| now.saturating_sub(s));
            if let Some(up) = uptime {
                if up > older_than_secs && l.processes.iter().all(|p| self.idle(p.pid)) {
                    reasons.push(StaleReason::Idle { uptime_secs: up });
                }
            }
            if !reasons.is_empty() {
                servers.push(StaleServer {
                    listener: l.clone(),
                    reasons,
                });
            }
        }
        let memory_bytes = servers
            .iter()
            .filter_map(|s| s.listener.memory_bytes())
            .sum();
        StaleReport {
            servers,
            memory_bytes,
            samples: self.rounds,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::ProtectConfig;
    use crate::project::ProjectDetector;
    use crate::protect::ProtectList;
    use crate::scan::fake::FakeSource;
    use crate::scan::Scanner;

    const NOW: u64 = 1_800_000_000;
    const HOUR: u64 = 3600;

    fn proc_(pid: u32, name: &str, parent: u32, tty: bool, up_secs: u64) -> ProcessInfo {
        ProcessInfo {
            pid,
            parent_pid: Some(parent),
            name: name.into(),
            start_time: Some(NOW - up_secs),
            has_tty: Some(tty),
            owned_by_current_user: true,
            accessible: true,
            memory_bytes: Some(100 << 20),
            ..Default::default()
        }
    }

    fn scanner(src: FakeSource, os: Os) -> Scanner<FakeSource> {
        Scanner::with_parts(
            src,
            ProjectDetector::with_home(None),
            ProtectList::for_os(os, &ProtectConfig::default()),
        )
    }

    fn report(s: &Scanner<FakeSource>, os: Os, rounds: usize) -> StaleReport {
        let scan = s.scan().unwrap();
        let mut t = StaleTracker::new();
        for _ in 0..rounds {
            t.sample(s.source(), &scan);
        }
        t.evaluate(s.source(), &scan, 2 * HOUR, os, NOW)
    }

    #[test]
    fn macos_orphan_needs_launchd_parent_and_no_tty() {
        let src = FakeSource::default();
        src.add(3000, "::", proc_(10, "node", 1, false, 60)); // orphaned
        src.add(3001, "::", proc_(11, "node", 1, true, 60)); // still has a terminal
        src.add(3002, "::", proc_(12, "node", 500, false, 60)); // parent alive
        let r = report(&scanner(src, Os::MacOs), Os::MacOs, 1);
        assert_eq!(r.ports(), vec![3000]);
        assert_eq!(r.servers[0].reasons, vec![StaleReason::Orphaned]);
        assert_eq!(r.memory_bytes, 100 << 20);
    }

    #[test]
    fn idle_needs_threshold_and_zero_inbound_in_every_sample() {
        let src = FakeSource::default();
        src.add(3000, "::", proc_(10, "node", 500, true, 3 * HOUR)); // idle
        src.add(3001, "::", proc_(11, "node", 500, true, 30 * 60)); // too young
        src.add(3002, "::", proc_(12, "node", 500, true, 3 * HOUR)); // has a client
        src.inbound.borrow_mut().insert(12, 1);
        let s = scanner(src, Os::MacOs);
        let r = report(&s, Os::MacOs, 3);
        assert_eq!(r.ports(), vec![3000]);
        assert!(matches!(r.servers[0].reasons[0], StaleReason::Idle { .. }));
        assert_eq!(r.samples, 3);
    }

    #[test]
    fn one_busy_sample_keeps_it_alive() {
        let src = FakeSource::default();
        src.add(3000, "::", proc_(10, "node", 500, true, 3 * HOUR));
        let s = scanner(src, Os::MacOs);
        let scan = s.scan().unwrap();
        let mut t = StaleTracker::new();
        t.sample(s.source(), &scan);
        s.source().inbound.borrow_mut().insert(10, 2);
        t.sample(s.source(), &scan);
        s.source().inbound.borrow_mut().insert(10, 0);
        t.sample(s.source(), &scan);
        assert!(t
            .evaluate(s.source(), &scan, 2 * HOUR, Os::MacOs, NOW)
            .servers
            .is_empty());
    }

    #[test]
    fn non_dev_protected_and_other_users_are_never_stale() {
        let src = FakeSource::default();
        src.add(5432, "::", proc_(20, "postgres", 1, false, 9 * HOUR)); // protected db
        src.add(4000, "::", proc_(21, "Local", 1, false, 9 * HOUR)); // not a dev runtime
        let mut theirs = proc_(22, "node", 1, false, 9 * HOUR);
        theirs.owned_by_current_user = false;
        src.add(3000, "::", theirs);
        let r = report(&scanner(src, Os::MacOs), Os::MacOs, 2);
        assert!(r.servers.is_empty(), "{:?}", r.ports());
    }

    #[test]
    fn orphaned_npm_chain_counts_for_the_server_under_it() {
        // launchd(1) → npm(10, no tty) → sh(20) → node(30, :3000)
        let src = FakeSource::default();
        src.add(3000, "::", proc_(30, "node", 20, false, 60));
        let mut sh = proc_(20, "sh", 10, false, 60);
        sh.cmd = vec!["sh".into(), "-c".into(), "node server.js".into()];
        let mut npm = proc_(10, "node", 1, false, 60);
        npm.cmd = vec![
            "node".into(),
            "/x/npm/bin/npm-cli.js".into(),
            "run".into(),
            "dev".into(),
        ];
        src.others.borrow_mut().insert(20, sh);
        src.others.borrow_mut().insert(10, npm);
        let r = report(&scanner(src, Os::MacOs), Os::MacOs, 1);
        assert_eq!(r.ports(), vec![3000]);
    }

    #[test]
    fn npm_chain_with_live_terminal_is_not_orphaned() {
        // Terminal(4) → zsh(5, tty) → npm(10, tty) → node(30, :3000)
        let src = FakeSource::default();
        src.add(3000, "::", proc_(30, "node", 10, true, 60));
        let mut npm = proc_(10, "npm", 5, true, 60);
        npm.cmd = vec!["npm".into(), "run".into(), "dev".into()];
        src.others.borrow_mut().insert(10, npm);
        src.others
            .borrow_mut()
            .insert(5, proc_(5, "zsh", 4, true, 600));
        src.others
            .borrow_mut()
            .insert(4, proc_(4, "Terminal", 1, false, 900));
        let r = report(&scanner(src, Os::MacOs), Os::MacOs, 1);
        assert!(r.servers.is_empty());
    }

    #[test]
    fn windows_orphan_when_parent_gone_or_pid_reused() {
        let child = proc_(10, "node.exe", 500, false, HOUR);
        assert!(is_orphaned(Os::Windows, &child, None));
        let older_parent = proc_(500, "WindowsTerminal.exe", 1, false, 2 * HOUR);
        assert!(!is_orphaned(Os::Windows, &child, Some(&older_parent)));
        let reused = proc_(500, "svchost.exe", 1, false, 60); // started after child
        assert!(is_orphaned(Os::Windows, &child, Some(&reused)));
        // No TTY concept on Windows: has_tty is ignored.
        let mut no_parent_info = child.clone();
        no_parent_info.parent_pid = None;
        assert!(!is_orphaned(Os::Windows, &no_parent_info, None));
    }

    #[test]
    fn windows_scan_finds_orphan_through_source() {
        let src = FakeSource::default();
        src.add(5173, "::", proc_(10, "node.exe", 777, false, 60)); // parent 777 gone
        src.add(5174, "::", proc_(11, "node.exe", 600, false, 60));
        src.others
            .borrow_mut()
            .insert(600, proc_(600, "Code.exe", 1, false, 5 * HOUR));
        let r = report(&scanner(src, Os::Windows), Os::Windows, 1);
        assert_eq!(r.ports(), vec![5173]);
    }
}
