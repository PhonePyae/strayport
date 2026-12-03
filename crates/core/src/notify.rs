//! When the desktop app should show a notification. The decisions live here
//! (not in the app) so they're unit-tested and follow the same rules as
//! everything else.
//!
//! * **Forgotten servers** (on by default): a server that newly counts as
//!   forgotten. Each server is announced once per run. Several at once become
//!   one summary. Idle servers are only announced once the idle check has
//!   [`MIN_IDLE_SAMPLES`] samples, so a fresh start doesn't guess.
//! * **New dev servers** (off by default): a dev server starts listening on a
//!   port. The first scan only records what's already running.

use crate::config::NotifyConfig;
use crate::display::{display_path, format_bytes};
use crate::model::{Listener, Scan};
use crate::stale::{is_dev_listener, StaleReason, StaleReport};
use serde::Serialize;
use std::collections::HashSet;
use std::path::Path;

/// Samples the idle check needs before an idle server is announced.
pub const MIN_IDLE_SAMPLES: usize = 5;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Notice {
    pub title: String,
    pub body: String,
}

/// A port and the process holding it. A restarted server gets a new PID, so
/// it counts as new.
type Key = (u16, u32);

fn key(l: &Listener) -> Option<Key> {
    l.primary().map(|p| (l.port, p.pid))
}

fn name(l: &Listener) -> String {
    match (&l.project, l.primary()) {
        (Some(p), _) => match p.framework {
            Some(fw) => format!("{} ({})", p.name, fw.label()),
            None => p.name.clone(),
        },
        (None, Some(p)) => p.name.clone(),
        (None, None) => "a server".into(),
    }
}

#[derive(Debug, Default)]
pub struct NoticeTracker {
    forgotten: HashSet<Key>,
    /// Dev servers seen so far; `None` until the first scan.
    servers: Option<HashSet<Key>>,
}

impl NoticeTracker {
    pub fn new() -> Self {
        Self::default()
    }

    /// Notices for this scan. Call after every scan, even when notifications
    /// are off, so turning them on later doesn't replay old events.
    pub fn update(
        &mut self,
        scan: &Scan,
        report: &StaleReport,
        config: &NotifyConfig,
        home: Option<&Path>,
    ) -> Vec<Notice> {
        let mut out = Vec::new();

        // Forgotten servers.
        let announceable = report.servers.iter().filter(|s| {
            s.reasons.contains(&StaleReason::Orphaned) || report.samples >= MIN_IDLE_SAMPLES
        });
        let mut fresh = Vec::new();
        let mut current = HashSet::new();
        for s in announceable {
            let Some(k) = key(&s.listener) else { continue };
            current.insert(k);
            if !self.forgotten.contains(&k) {
                fresh.push(s);
            }
        }
        // Forget servers that are gone or active again, so they're announced
        // if they become forgotten later.
        let still_stale: HashSet<Key> = report
            .servers
            .iter()
            .filter_map(|s| key(&s.listener))
            .collect();
        self.forgotten.retain(|k| still_stale.contains(k));
        self.forgotten.extend(current);
        if config.forgotten {
            match fresh.as_slice() {
                [] => {}
                [one] => {
                    let l = &one.listener;
                    let mut body = vec![one
                        .reasons
                        .iter()
                        .map(|r| r.label())
                        .collect::<Vec<_>>()
                        .join(", ")];
                    if let Some(m) = l.memory_bytes() {
                        body.push(format_bytes(m));
                    }
                    if let Some(o) = &l.origin {
                        body.push(format!("from {}", o.label()));
                    }
                    out.push(Notice {
                        title: format!("Forgotten: {} on :{}", name(l), l.port),
                        body: format!("{}. Open Strayport to clean it up.", body.join(" · ")),
                    });
                }
                many => {
                    let memory: u64 = many.iter().filter_map(|s| s.listener.memory_bytes()).sum();
                    let mut names: Vec<String> = many
                        .iter()
                        .take(3)
                        .map(|s| format!("{} :{}", name(&s.listener), s.listener.port))
                        .collect();
                    if many.len() > 3 {
                        names.push(format!("{} more", many.len() - 3));
                    }
                    out.push(Notice {
                        title: format!(
                            "{} forgotten servers · {}",
                            many.len(),
                            format_bytes(memory)
                        ),
                        body: format!("{}. Open Strayport to clean them up.", names.join(", ")),
                    });
                }
            }
        }

        // New dev servers.
        let now: HashSet<Key> = scan
            .listeners
            .iter()
            .filter(|l| is_dev_listener(l) && l.processes.iter().all(|p| p.owned_by_current_user))
            .filter_map(key)
            .collect();
        if let Some(before) = &self.servers {
            if config.new_servers {
                for l in &scan.listeners {
                    let Some(k) = key(l) else { continue };
                    if now.contains(&k) && !before.contains(&k) {
                        let mut body = Vec::new();
                        if let Some(p) = &l.project {
                            body.push(display_path(&p.root, home));
                        }
                        if let Some(o) = &l.origin {
                            body.push(format!("from {}", o.label()));
                        }
                        out.push(Notice {
                            title: format!("{} started on :{}", name(l), l.port),
                            body: body.join(" · "),
                        });
                    }
                }
            }
        }
        self.servers = Some(now);
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Framework, ProcessInfo, Project};
    use crate::stale::StaleServer;

    fn listener(port: u16, pid: u32, name: &str) -> Listener {
        Listener {
            port,
            addresses: vec!["127.0.0.1".parse().unwrap()],
            processes: vec![ProcessInfo {
                pid,
                name: "node".into(),
                accessible: true,
                owned_by_current_user: true,
                memory_bytes: Some(100 * 1024 * 1024),
                ..Default::default()
            }],
            project: Some(Project {
                name: name.into(),
                framework: Some(Framework::NextJs),
                root: format!("/Users/me/Projects/{name}").into(),
            }),
            protection: None,
            origin: None,
        }
    }

    fn scan(listeners: Vec<Listener>) -> Scan {
        Scan {
            listeners,
            scanned_at: 0,
            duration_us: 0,
        }
    }

    fn report(servers: Vec<(Listener, StaleReason)>, samples: usize) -> StaleReport {
        StaleReport {
            memory_bytes: 0,
            samples,
            servers: servers
                .into_iter()
                .map(|(listener, r)| StaleServer {
                    listener,
                    reasons: vec![r],
                })
                .collect(),
        }
    }

    const ON: NotifyConfig = NotifyConfig {
        forgotten: true,
        new_servers: true,
    };

    #[test]
    fn forgotten_announced_once() {
        let mut t = NoticeTracker::new();
        let shop = listener(3000, 10, "shop");
        let r = report(vec![(shop.clone(), StaleReason::Orphaned)], 1);
        let n = t.update(&scan(vec![shop.clone()]), &r, &ON, None);
        assert_eq!(n.len(), 1);
        assert_eq!(n[0].title, "Forgotten: shop (Next.js) on :3000");
        assert!(n[0].body.starts_with("orphaned · 100 MB"));
        assert!(t.update(&scan(vec![shop]), &r, &ON, None).is_empty());
    }

    #[test]
    fn several_become_one_summary() {
        let mut t = NoticeTracker::new();
        let ls: Vec<Listener> = (0..5)
            .map(|i| listener(3000 + i, 10 + i as u32, "app"))
            .collect();
        let r = report(
            ls.iter()
                .map(|l| (l.clone(), StaleReason::Orphaned))
                .collect(),
            1,
        );
        let n = t.update(&scan(ls), &r, &ON, None);
        assert_eq!(n.len(), 1);
        assert_eq!(n[0].title, "5 forgotten servers · 500 MB");
        assert!(n[0].body.contains("2 more"));
    }

    #[test]
    fn idle_waits_for_enough_samples() {
        let mut t = NoticeTracker::new();
        let api = listener(4000, 20, "api");
        let idle = StaleReason::Idle { uptime_secs: 9000 };
        let early = report(vec![(api.clone(), idle.clone())], 2);
        assert!(t
            .update(&scan(vec![api.clone()]), &early, &ON, None)
            .is_empty());
        let later = report(vec![(api.clone(), idle)], MIN_IDLE_SAMPLES);
        assert_eq!(t.update(&scan(vec![api]), &later, &ON, None).len(), 1);
    }

    #[test]
    fn off_means_silent_and_no_replay_when_turned_on() {
        let mut t = NoticeTracker::new();
        let off = NotifyConfig {
            forgotten: false,
            new_servers: false,
        };
        let shop = listener(3000, 10, "shop");
        let r = report(vec![(shop.clone(), StaleReason::Orphaned)], 1);
        assert!(t
            .update(&scan(vec![shop.clone()]), &r, &off, None)
            .is_empty());
        assert!(t.update(&scan(vec![shop]), &r, &ON, None).is_empty());
    }

    #[test]
    fn new_servers_after_the_first_scan() {
        let mut t = NoticeTracker::new();
        let empty = StaleReport::default();
        let shop = listener(3000, 10, "shop");
        // Already running at launch: not announced.
        assert!(t
            .update(&scan(vec![shop.clone()]), &empty, &ON, None)
            .is_empty());
        let api = listener(4000, 20, "api");
        let n = t.update(&scan(vec![shop.clone(), api.clone()]), &empty, &ON, None);
        assert_eq!(n.len(), 1);
        assert_eq!(n[0].title, "api (Next.js) started on :4000");
        // Restarted with a new PID: announced again.
        let api2 = listener(4000, 21, "api");
        assert_eq!(
            t.update(&scan(vec![shop, api2]), &empty, &ON, None).len(),
            1
        );
    }
}
