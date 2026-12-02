//! Terminating the processes behind ports.
//!
//! 1. [`plan`] decides what would be terminated and what is refused (other
//!    users' processes, protected processes without `force`). Front-ends show
//!    the plan; `--dry-run` stops here.
//! 2. [`execute`] terminates.
//!    * macOS: `SIGTERM`, wait up to the grace period, then `SIGKILL`.
//!    * Windows: there is no reliable graceful stop for another console
//!      process, so it calls `TerminateProcess` directly.
//! 3. The caller re-scans and checks [`still_listening`].

use crate::model::{ProtectionLevel, Scan};
use crate::sys::{ProcessSource, Signal, SignalOutcome};
use serde::Serialize;
use std::collections::BTreeMap;
use std::fmt;
use std::time::{Duration, Instant};

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PlannedKill {
    pub pid: u32,
    pub name: String,
    pub ports: Vec<u16>,
    /// Project name, for showing the user exactly what will stop.
    pub project: Option<String>,
    /// Protected system process: the user must type the port number to
    /// confirm, even with `--yes`.
    pub needs_typed_confirmation: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum Refusal {
    NotListening {
        port: u16,
    },
    Protected {
        port: u16,
        pid: u32,
        name: String,
        reason: String,
    },
    OtherUser {
        port: u16,
        pid: u32,
        name: String,
    },
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Refusal::NotListening { port } => write!(f, "nothing is listening on port {port}"),
            Refusal::Protected {
                port,
                pid,
                name,
                reason,
            } => write!(
                f,
                "port {port}: {name} (pid {pid}) is protected ({reason}); use --force to kill it anyway"
            ),
            Refusal::OtherUser { port, pid, name } => {
                let how = if cfg!(target_os = "windows") {
                    "run Strayport as administrator"
                } else {
                    "run it with sudo"
                };
                write!(
                    f,
                    "port {port}: {name} (pid {pid}) belongs to another user; {how} to kill it"
                )
            }
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct KillPlan {
    pub targets: Vec<PlannedKill>,
    pub refused: Vec<Refusal>,
}

impl KillPlan {
    /// Ports the user must type to confirm.
    pub fn ports_needing_typed_confirmation(&self) -> Vec<u16> {
        let mut ports: Vec<u16> = self
            .targets
            .iter()
            .filter(|t| t.needs_typed_confirmation)
            .flat_map(|t| t.ports.iter().copied())
            .collect();
        ports.sort_unstable();
        ports.dedup();
        ports
    }
}

/// Work out what killing `ports` would do. `elevated` allows other users'
/// processes (root / administrator).
pub fn plan(scan: &Scan, ports: &[u16], force: bool, elevated: bool) -> KillPlan {
    let mut out = KillPlan::default();
    let mut targets: BTreeMap<u32, PlannedKill> = BTreeMap::new();
    for &port in ports {
        let Some(listener) = scan.listeners.iter().find(|l| l.port == port) else {
            out.refused.push(Refusal::NotListening { port });
            continue;
        };
        let system = listener
            .protection
            .as_ref()
            .filter(|p| p.level == ProtectionLevel::System);
        for p in &listener.processes {
            if let (Some(prot), false) = (system, force) {
                out.refused.push(Refusal::Protected {
                    port,
                    pid: p.pid,
                    name: p.name.clone(),
                    reason: prot.reason.clone(),
                });
                continue;
            }
            if !p.owned_by_current_user && !elevated {
                out.refused.push(Refusal::OtherUser {
                    port,
                    pid: p.pid,
                    name: p.name.clone(),
                });
                continue;
            }
            let entry = targets.entry(p.pid).or_insert_with(|| PlannedKill {
                pid: p.pid,
                name: p.name.clone(),
                ports: Vec::new(),
                project: listener.project.as_ref().map(|pr| pr.name.clone()),
                needs_typed_confirmation: false,
            });
            if !entry.ports.contains(&port) {
                entry.ports.push(port);
            }
            entry.needs_typed_confirmation |= system.is_some();
        }
    }
    out.targets = targets.into_values().collect();
    out
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum KillOutcome {
    /// Exited after the graceful request (macOS `SIGTERM`).
    Terminated,
    /// Needed a forced kill (`SIGKILL` / `TerminateProcess`).
    Forced,
    AlreadyGone,
    PermissionDenied,
    StillRunning,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct KillResult {
    pub pid: u32,
    pub name: String,
    pub outcome: KillOutcome,
}

fn wait_for_exit<S: ProcessSource>(source: &S, pids: &[u32], timeout: Duration) {
    let deadline = Instant::now() + timeout;
    while pids.iter().any(|&p| source.is_alive(p)) && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(25));
    }
}

/// Terminate every target in the plan. `grace` is the macOS wait between
/// `SIGTERM` and `SIGKILL`; Windows terminates immediately.
pub fn execute<S: ProcessSource>(source: &S, plan: &KillPlan, grace: Duration) -> Vec<KillResult> {
    let mut outcomes: BTreeMap<u32, KillOutcome> = BTreeMap::new();
    let pids: Vec<u32> = plan.targets.iter().map(|t| t.pid).collect();

    let graceful_first = !cfg!(target_os = "windows");
    let mut pending: Vec<u32> = Vec::new();
    if graceful_first {
        for &pid in &pids {
            match source.signal(pid, Signal::Graceful) {
                SignalOutcome::Sent => pending.push(pid),
                SignalOutcome::NotFound => {
                    outcomes.insert(pid, KillOutcome::AlreadyGone);
                }
                SignalOutcome::PermissionDenied => {
                    outcomes.insert(pid, KillOutcome::PermissionDenied);
                }
            }
        }
        wait_for_exit(source, &pending, grace);
        for &pid in &pending {
            if !source.is_alive(pid) {
                outcomes.insert(pid, KillOutcome::Terminated);
            }
        }
        pending.retain(|p| !outcomes.contains_key(p));
    } else {
        pending = pids.clone();
    }

    let mut forced = Vec::new();
    for &pid in &pending {
        match source.signal(pid, Signal::Force) {
            SignalOutcome::Sent => forced.push(pid),
            SignalOutcome::NotFound => {
                // Exited on its own just before the forced kill.
                let o = if graceful_first {
                    KillOutcome::Terminated
                } else {
                    KillOutcome::AlreadyGone
                };
                outcomes.insert(pid, o);
            }
            SignalOutcome::PermissionDenied => {
                outcomes.insert(pid, KillOutcome::PermissionDenied);
            }
        }
    }
    wait_for_exit(source, &forced, Duration::from_secs(1));
    for &pid in &forced {
        let o = if source.is_alive(pid) {
            KillOutcome::StillRunning
        } else {
            KillOutcome::Forced
        };
        outcomes.insert(pid, o);
    }

    plan.targets
        .iter()
        .map(|t| KillResult {
            pid: t.pid,
            name: t.name.clone(),
            outcome: outcomes
                .get(&t.pid)
                .copied()
                .unwrap_or(KillOutcome::StillRunning),
        })
        .collect()
}

/// Ports from `ports` that are still listening in `scan`.
pub fn still_listening(scan: &Scan, ports: &[u16]) -> Vec<u16> {
    ports
        .iter()
        .copied()
        .filter(|p| scan.listeners.iter().any(|l| l.port == *p))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::ProtectConfig;
    use crate::model::ProcessInfo;
    use crate::project::ProjectDetector;
    use crate::protect::{Os, ProtectList};
    use crate::scan::fake::FakeSource;
    use crate::scan::Scanner;

    fn proc_(pid: u32, name: &str, mine: bool) -> ProcessInfo {
        ProcessInfo {
            pid,
            name: name.into(),
            accessible: true,
            owned_by_current_user: mine,
            ..Default::default()
        }
    }

    fn setup(src: FakeSource) -> Scanner<FakeSource> {
        src.add(3000, "0.0.0.0", proc_(20, "node", true));
        src.add(3000, "::", proc_(20, "node", true));
        src.add(5000, "0.0.0.0", proc_(600, "ControlCenter", true));
        src.add(8080, "0.0.0.0", proc_(70, "nginx", false));
        src.add(5432, "127.0.0.1", proc_(80, "postgres", true));
        Scanner::with_parts(
            src,
            ProjectDetector::with_home(None),
            ProtectList::for_os(Os::MacOs, &ProtectConfig::default()),
        )
    }

    #[test]
    fn plan_refuses_protected_other_user_and_missing() {
        let s = setup(FakeSource::default());
        let scan = s.scan().unwrap();
        let p = plan(&scan, &[3000, 5000, 8080, 9999], false, false);
        assert_eq!(p.targets.len(), 1);
        assert_eq!(p.targets[0].pid, 20);
        assert_eq!(p.targets[0].ports, vec![3000]);
        assert!(matches!(
            p.refused[0],
            Refusal::Protected { port: 5000, .. }
        ));
        assert!(matches!(
            p.refused[1],
            Refusal::OtherUser { port: 8080, .. }
        ));
        assert!(matches!(p.refused[2], Refusal::NotListening { port: 9999 }));
    }

    #[test]
    fn force_requires_typed_confirmation_for_system() {
        let s = setup(FakeSource::default());
        let scan = s.scan().unwrap();
        let p = plan(&scan, &[5000, 5432], true, false);
        assert_eq!(p.ports_needing_typed_confirmation(), vec![5000]);
        // Databases are stale-only: killable without typed confirmation.
        let db = p.targets.iter().find(|t| t.pid == 80).unwrap();
        assert!(!db.needs_typed_confirmation);
    }

    #[test]
    fn elevated_allows_other_users() {
        let s = setup(FakeSource::default());
        let scan = s.scan().unwrap();
        let p = plan(&scan, &[8080], false, true);
        assert_eq!(p.targets.len(), 1);
        assert!(p.refused.is_empty());
    }

    #[test]
    fn execute_then_port_is_free() {
        let s = setup(FakeSource::default());
        let scan = s.scan().unwrap();
        let p = plan(&scan, &[3000], false, false);
        let results = execute(s.source(), &p, Duration::from_millis(100));
        assert_eq!(results.len(), 1);
        assert_ne!(results[0].outcome, KillOutcome::StillRunning);
        let after = s.scan().unwrap();
        assert!(still_listening(&after, &[3000]).is_empty());
    }

    #[cfg(not(target_os = "windows"))]
    #[test]
    fn stubborn_process_gets_sigkill_after_grace() {
        let src = FakeSource {
            stubborn: vec![20],
            ..Default::default()
        };
        let s = setup(src);
        let scan = s.scan().unwrap();
        let p = plan(&scan, &[3000], false, false);
        let results = execute(s.source(), &p, Duration::from_millis(50));
        assert_eq!(results[0].outcome, KillOutcome::Forced);
        let signals = s.source().signals.borrow();
        assert_eq!(*signals, vec![(20, Signal::Graceful), (20, Signal::Force)]);
    }
}
