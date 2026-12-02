//! Public, OS-independent scan API.

use crate::config::Config;
use crate::display::now_secs;
use crate::error::Result;
use crate::model::{Listener, ProcessInfo, ProtectionLevel, Scan};
use crate::origin::OriginFinder;
use crate::project::ProjectDetector;
use crate::protect::ProtectList;
use crate::sys::{NativeSource, ProcessSource};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::IpAddr;
use std::time::Instant;

/// Holds the OS source plus session caches (project detection). Create one
/// and reuse it for repeated scans.
pub struct Scanner<S: ProcessSource = NativeSource> {
    source: S,
    projects: ProjectDetector,
    protect: ProtectList,
}

impl Scanner<NativeSource> {
    pub fn new(config: &Config) -> Self {
        Self::with_source(NativeSource::new(), config)
    }
}

impl<S: ProcessSource> Scanner<S> {
    pub fn with_source(source: S, config: &Config) -> Self {
        Self::with_parts(
            source,
            ProjectDetector::new(),
            ProtectList::new(&config.protect),
        )
    }

    pub fn with_parts(source: S, projects: ProjectDetector, protect: ProtectList) -> Self {
        Self {
            source,
            projects,
            protect,
        }
    }

    pub fn source(&self) -> &S {
        &self.source
    }

    /// Scan every listening TCP port and enrich it with process, project and
    /// protection info. Processes that exit mid-scan are skipped.
    pub fn scan(&self) -> Result<Scan> {
        let started = Instant::now();
        let sockets = self.source.listening_sockets()?;

        let mut by_port: BTreeMap<u16, (BTreeSet<IpAddr>, BTreeSet<u32>)> = BTreeMap::new();
        for s in sockets {
            let entry = by_port.entry(s.port).or_default();
            entry.0.insert(s.address);
            entry.1.insert(s.pid);
        }

        let mut processes: HashMap<u32, Option<ProcessInfo>> = HashMap::new();
        let mut origins = OriginFinder::default();
        let mut listeners = Vec::with_capacity(by_port.len());
        for (port, (addresses, pids)) in by_port {
            let procs: Vec<ProcessInfo> = pids
                .iter()
                .filter_map(|&pid| {
                    processes
                        .entry(pid)
                        .or_insert_with(|| self.source.process_info(pid))
                        .clone()
                })
                .collect();
            if procs.is_empty() {
                // Every owner exited between the socket and process lookups.
                continue;
            }
            let project = procs
                .iter()
                .filter(|p| p.accessible)
                .find_map(|p| self.projects.detect(p));
            let protection = self.protect.check(port, &procs);
            let os_service = protection
                .as_ref()
                .is_some_and(|p| p.level == ProtectionLevel::Os);
            let origin = procs
                .first()
                .filter(|p| p.accessible && p.owned_by_current_user && !os_service)
                .and_then(|p| origins.find(&self.source, self.protect.os(), p));
            listeners.push(Listener {
                port,
                addresses: addresses.into_iter().collect(),
                processes: procs,
                project,
                protection,
                origin,
            });
        }

        Ok(Scan {
            listeners,
            scanned_at: now_secs(),
            duration_us: started.elapsed().as_micros() as u64,
        })
    }
}

#[cfg(test)]
pub(crate) mod fake {
    use crate::error::Result;
    use crate::model::{ProcessBrief, ProcessInfo, RawSocket};
    use crate::sys::{ProcessSource, Signal, SignalOutcome};
    use std::cell::RefCell;
    use std::collections::HashMap;

    /// In-memory `ProcessSource` for OS-independent tests.
    #[derive(Default)]
    pub struct FakeSource {
        pub sockets: RefCell<Vec<RawSocket>>,
        pub processes: RefCell<HashMap<u32, ProcessInfo>>,
        /// PIDs that ignore SIGTERM and need SIGKILL.
        pub stubborn: Vec<u32>,
        pub signals: RefCell<Vec<(u32, Signal)>>,
        pub elevated: bool,
        /// Inbound connection counts per PID (default 0).
        pub inbound: RefCell<HashMap<u32, u32>>,
        /// Extra processes that own no sockets (parents, children).
        pub others: RefCell<HashMap<u32, ProcessInfo>>,
    }

    impl FakeSource {
        pub fn add(&self, port: u16, addr: &str, process: ProcessInfo) {
            self.sockets.borrow_mut().push(RawSocket {
                port,
                address: addr.parse().unwrap(),
                pid: process.pid,
            });
            self.processes.borrow_mut().insert(process.pid, process);
        }
    }

    impl ProcessSource for FakeSource {
        fn listening_sockets(&self) -> Result<Vec<RawSocket>> {
            Ok(self.sockets.borrow().clone())
        }
        fn process_info(&self, pid: u32) -> Option<ProcessInfo> {
            let found = self.processes.borrow().get(&pid).cloned();
            found.or_else(|| self.others.borrow().get(&pid).cloned())
        }
        fn is_alive(&self, pid: u32) -> bool {
            self.processes.borrow().contains_key(&pid) || self.others.borrow().contains_key(&pid)
        }
        fn inbound_connections(&self, pid: u32, _ports: &[u16]) -> Option<u32> {
            Some(self.inbound.borrow().get(&pid).copied().unwrap_or(0))
        }
        fn process_table(&self) -> Vec<ProcessBrief> {
            let all = self.processes.borrow();
            let others = self.others.borrow();
            all.values()
                .chain(others.values())
                .map(|p| ProcessBrief {
                    pid: p.pid,
                    parent_pid: p.parent_pid,
                    name: p.name.clone(),
                    start_time: p.start_time,
                    owned_by_current_user: p.owned_by_current_user,
                })
                .collect()
        }
        fn is_elevated(&self) -> bool {
            self.elevated
        }
        fn signal(&self, pid: u32, signal: Signal) -> SignalOutcome {
            self.signals.borrow_mut().push((pid, signal));
            if !self.is_alive(pid) {
                return SignalOutcome::NotFound;
            }
            if signal == Signal::Force || !self.stubborn.contains(&pid) {
                self.processes.borrow_mut().remove(&pid);
                self.others.borrow_mut().remove(&pid);
                self.sockets.borrow_mut().retain(|s| s.pid != pid);
            }
            SignalOutcome::Sent
        }
    }
}

#[cfg(test)]
mod tests {
    use super::fake::FakeSource;
    use super::*;
    use crate::config::ProtectConfig;
    use crate::model::ProtectionLevel;
    use crate::protect::Os;

    fn proc_(pid: u32, name: &str) -> ProcessInfo {
        ProcessInfo {
            pid,
            name: name.into(),
            accessible: true,
            owned_by_current_user: true,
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

    #[test]
    fn groups_by_port_across_families_and_pids() {
        let src = FakeSource::default();
        src.add(3000, "0.0.0.0", proc_(20, "node"));
        src.add(3000, "::", proc_(20, "node"));
        src.add(3000, "::", proc_(21, "node"));
        src.add(8080, "127.0.0.1", proc_(30, "python3"));
        let scan = scanner(src, Os::MacOs).scan().unwrap();
        assert_eq!(scan.listeners.len(), 2);
        let l = &scan.listeners[0];
        assert_eq!(l.port, 3000);
        assert_eq!(l.addresses.len(), 2);
        assert_eq!(
            l.processes.iter().map(|p| p.pid).collect::<Vec<_>>(),
            vec![20, 21]
        );
        assert_eq!(scan.listeners[1].port, 8080);
    }

    #[test]
    fn exited_processes_are_skipped() {
        let src = FakeSource::default();
        src.add(3000, "0.0.0.0", proc_(20, "node"));
        src.add(4000, "0.0.0.0", proc_(40, "node"));
        src.processes.borrow_mut().remove(&40);
        let scan = scanner(src, Os::MacOs).scan().unwrap();
        assert_eq!(scan.listeners.len(), 1);
        assert_eq!(scan.listeners[0].port, 3000);
    }

    #[test]
    fn system_and_other_user_listeners_are_flagged() {
        let src = FakeSource::default();
        src.add(445, "0.0.0.0", proc_(4, "System"));
        let mut other = proc_(50, "node");
        other.owned_by_current_user = false;
        src.add(3001, "0.0.0.0", other);
        src.add(3000, "0.0.0.0", proc_(20, "node"));
        let scan = scanner(src, Os::Windows).scan().unwrap();
        let by_port = |p| scan.listeners.iter().find(|l| l.port == p).unwrap();
        assert!(by_port(445).is_system());
        assert_eq!(
            by_port(445).protection.as_ref().unwrap().level,
            ProtectionLevel::Os
        );
        assert!(by_port(3001).is_system());
        assert!(!by_port(3000).is_system());
    }

    #[test]
    fn airplay_receiver_is_visible_by_default() {
        let src = FakeSource::default();
        src.add(5000, "0.0.0.0", proc_(600, "ControlCenter"));
        let scan = scanner(src, Os::MacOs).scan().unwrap();
        assert!(!scan.listeners[0].is_system());
    }
}
