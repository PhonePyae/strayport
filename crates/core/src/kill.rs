//! Terminating the processes behind ports.
//!
//! 1. [`plan`] decides what would be terminated and what is refused (OS
//!    services always, other users' processes, protected processes without
//!    `force`). Front-ends show
//!    the plan; `--dry-run` stops here.
//! 2. [`execute`] terminates.
//!    * macOS: `SIGTERM`, wait up to the grace period, then `SIGKILL`.
//!    * Windows: there is no reliable graceful stop for another console
//!      process, so it calls `TerminateProcess` directly.
//! 3. The caller re-scans and checks [`still_listening`].
//!
//! [`expand_tree`] widens a plan to the whole process tree: children of each
//! target, and launcher parents (`npm run dev`, `nodemon`, …) that would
//! otherwise restart the server. On Windows this replaces `taskkill /T`.

use crate::model::{ProcessBrief, ProcessInfo, ProtectionLevel, Scan};
use crate::sys::{ProcessSource, Signal, SignalOutcome};
use serde::Serialize;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt;
use std::time::{Duration, Instant};

/// Why a process is in the plan.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Role {
    /// Owns one of the requested ports.
    #[default]
    Listener,
    /// A child of a listener (worker, compiler).
    Child,
    /// A parent that started the listener and could restart it.
    Launcher,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PlannedKill {
    pub pid: u32,
    pub name: String,
    pub role: Role,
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
    /// Part of macOS / Windows. Refused even with `force`.
    OsService {
        port: u16,
        pid: u32,
        name: String,
        reason: String,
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
            Refusal::OsService {
                port,
                pid,
                name,
                reason,
            } => write!(
                f,
                "port {port}: {name} (pid {pid}) is a system service, which Strayport never stops. {reason}"
            ),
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
        if let Some(prot) = listener
            .protection
            .as_ref()
            .filter(|p| p.level == ProtectionLevel::Os)
        {
            for p in &listener.processes {
                out.refused.push(Refusal::OsService {
                    port,
                    pid: p.pid,
                    name: p.name.clone(),
                    reason: prot.reason.clone(),
                });
            }
            continue;
        }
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
                role: Role::Listener,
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

fn base_name(name: &str) -> String {
    let lower = name.to_ascii_lowercase();
    lower.strip_suffix(".exe").unwrap_or(&lower).to_string()
}

/// Tools that start a dev server and may keep it alive or restart it.
const LAUNCHERS: &[&str] = &[
    "npm",
    "npx",
    "pnpm",
    "yarn",
    "bunx",
    "nodemon",
    "turbo",
    "concurrently",
    "next",
    "nuxi",
    "nuxt",
];
const SHELLS: &[&str] = &[
    "sh",
    "bash",
    "zsh",
    "dash",
    "fish",
    "cmd",
    "powershell",
    "pwsh",
];

/// `npm`, `nodemon`, … either as the process name or as the script a
/// node/bun process is running (`node …/npm-cli.js run dev`).
pub fn is_launcher(p: &ProcessInfo) -> bool {
    let name = base_name(&p.name);
    if LAUNCHERS.contains(&name.as_str()) {
        return true;
    }
    if !matches!(name.as_str(), "node" | "bun") {
        return false;
    }
    // npm and friends rewrite their title (`npm run dev`), which replaces
    // argv[0]; otherwise the script path is in argv[1] or argv[2].
    let title = p
        .cmd
        .first()
        .and_then(|a| a.split_whitespace().next())
        .unwrap_or("");
    std::iter::once(title)
        .chain(p.cmd.iter().skip(1).take(2).map(String::as_str))
        .any(|arg| {
            // Command lines may use either separator, whatever the host OS.
            let file = arg
                .rsplit(['/', '\\'])
                .next()
                .unwrap_or("")
                .to_ascii_lowercase();
            let stem = file
                .trim_end_matches(".js")
                .trim_end_matches(".cjs")
                .trim_end_matches(".mjs")
                .trim_end_matches("-cli");
            LAUNCHERS.contains(&stem)
        })
}

/// `npm run dev` rather than `node` when a process has retitled itself.
fn display_name(p: &ProcessInfo) -> String {
    match p.cmd.first() {
        Some(title) if title.contains(' ') && p.cmd.iter().skip(1).all(|a| a.is_empty()) => {
            title.trim().to_string()
        }
        _ => p.name.clone(),
    }
}

pub(crate) fn is_shell(name: &str) -> bool {
    SHELLS.contains(&base_name(name).as_str())
}

/// Widen `plan` to the process tree. Children are listed first (deepest
/// first), then the listeners, then launcher parents (closest first), which
/// is the order [`execute`] terminates them in. Strayport itself and its own
/// parents (your shell) are never included.
pub fn expand_tree<S: ProcessSource>(plan: &KillPlan, source: &S, elevated: bool) -> KillPlan {
    let table = source.process_table();
    let mut exclude: HashSet<u32> = HashSet::from([0, 1]);
    let parent_of: HashMap<u32, Option<u32>> =
        table.iter().map(|p| (p.pid, p.parent_pid)).collect();
    let mut cur = Some(std::process::id());
    while let Some(pid) = cur {
        if !exclude.insert(pid) {
            break;
        }
        cur = parent_of.get(&pid).copied().flatten();
    }
    expand_tree_excluding(plan, source, &table, elevated, &exclude)
}

fn expand_tree_excluding<S: ProcessSource>(
    plan: &KillPlan,
    source: &S,
    table: &[ProcessBrief],
    elevated: bool,
    exclude: &HashSet<u32>,
) -> KillPlan {
    let allowed = |pid: u32, owned: bool| !exclude.contains(&pid) && (owned || elevated);
    let mut seen: HashSet<u32> = plan.targets.iter().map(|t| t.pid).collect();

    // Children, breadth-first, then reversed so the deepest go first.
    let mut children_of: HashMap<u32, Vec<&ProcessBrief>> = HashMap::new();
    for p in table {
        if let Some(pp) = p.parent_pid {
            children_of.entry(pp).or_default().push(p);
        }
    }
    let mut children = Vec::new();
    let mut queue: Vec<u32> = plan.targets.iter().map(|t| t.pid).collect();
    while let Some(pid) = queue.pop() {
        for c in children_of.get(&pid).into_iter().flatten() {
            if allowed(c.pid, c.owned_by_current_user) && seen.insert(c.pid) {
                children.push(PlannedKill {
                    pid: c.pid,
                    name: c.name.clone(),
                    role: Role::Child,
                    ports: Vec::new(),
                    project: None,
                    needs_typed_confirmation: false,
                });
                queue.push(c.pid);
            }
        }
    }
    children.reverse();

    // Launchers: walk up while the parent is a launcher, or a shell that a
    // launcher started (`npm` → `sh -c "next dev"` → `node`).
    let mut launchers = Vec::new();
    for t in &plan.targets {
        let mut child = source.process_info(t.pid);
        for _ in 0..6 {
            let Some(pp) = child.as_ref().and_then(|c| c.parent_pid) else {
                break;
            };
            let Some(parent) = source.process_info(pp) else {
                break;
            };
            let take = if is_launcher(&parent) {
                true
            } else if is_shell(&parent.name) {
                parent
                    .parent_pid
                    .and_then(|gp| source.process_info(gp))
                    .is_some_and(|gp| is_launcher(&gp))
            } else {
                false
            };
            if !take || !allowed(parent.pid, parent.owned_by_current_user) {
                break;
            }
            if seen.insert(parent.pid) {
                launchers.push(PlannedKill {
                    pid: parent.pid,
                    name: display_name(&parent),
                    role: Role::Launcher,
                    ports: Vec::new(),
                    project: t.project.clone(),
                    needs_typed_confirmation: false,
                });
            }
            child = Some(parent);
        }
    }

    let mut targets = children;
    targets.extend(plan.targets.iter().cloned());
    targets.extend(launchers);
    KillPlan {
        targets,
        refused: plan.refused.clone(),
    }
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
            Refusal::OsService { port: 5000, .. }
        ));
        assert!(matches!(
            p.refused[1],
            Refusal::OtherUser { port: 8080, .. }
        ));
        assert!(matches!(p.refused[2], Refusal::NotListening { port: 9999 }));
    }

    #[test]
    fn force_requires_typed_confirmation_for_system() {
        let src = FakeSource::default();
        src.add(80, "0.0.0.0", proc_(90, "caddy", true));
        src.add(5000, "0.0.0.0", proc_(600, "ControlCenter", true));
        src.add(5432, "127.0.0.1", proc_(80, "postgres", true));
        let cfg = ProtectConfig {
            processes: vec!["caddy".into()],
            ..Default::default()
        };
        let s = Scanner::with_parts(
            src,
            ProjectDetector::with_home(None),
            ProtectList::for_os(Os::MacOs, &cfg),
        );
        let scan = s.scan().unwrap();
        let p = plan(&scan, &[80, 5000, 5432], true, false);
        assert_eq!(p.ports_needing_typed_confirmation(), vec![80]);
        // OS services stay refused even with force.
        assert!(matches!(
            p.refused[..],
            [Refusal::OsService { port: 5000, .. }]
        ));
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

    fn info(pid: u32, name: &str, parent: u32, cmd: &[&str]) -> ProcessInfo {
        ProcessInfo {
            pid,
            parent_pid: Some(parent),
            name: name.into(),
            cmd: cmd.iter().map(|s| s.to_string()).collect(),
            accessible: true,
            owned_by_current_user: true,
            ..Default::default()
        }
    }

    /// zsh(5) → npm(10) → sh(20) → node next dev(30, :3000) → worker(31)
    fn npm_chain() -> Scanner<FakeSource> {
        let src = FakeSource::default();
        src.add(
            3000,
            "::",
            info(
                30,
                "node",
                20,
                &["node", "/p/node_modules/.bin/next", "dev"],
            ),
        );
        let mut o = src.others.borrow_mut();
        o.insert(31, info(31, "node", 30, &["node", "worker.js"]));
        o.insert(20, info(20, "sh", 10, &["sh", "-c", "next dev"]));
        o.insert(
            10,
            info(
                10,
                "node",
                5,
                &[
                    "node",
                    "/usr/local/lib/node_modules/npm/bin/npm-cli.js",
                    "run",
                    "dev",
                ],
            ),
        );
        o.insert(5, info(5, "zsh", 4, &["-zsh"]));
        o.insert(4, info(4, "Terminal", 1, &[]));
        drop(o);
        Scanner::with_parts(
            src,
            ProjectDetector::with_home(None),
            ProtectList::for_os(Os::MacOs, &ProtectConfig::default()),
        )
    }

    #[test]
    fn tree_adds_children_first_and_launchers_last() {
        let s = npm_chain();
        let scan = s.scan().unwrap();
        let base = plan(&scan, &[3000], false, false);
        let table = s.source().process_table();
        let tree = expand_tree_excluding(&base, s.source(), &table, false, &HashSet::from([0, 1]));
        let order: Vec<(u32, Role)> = tree.targets.iter().map(|t| (t.pid, t.role)).collect();
        assert_eq!(
            order,
            vec![
                (31, Role::Child),
                (30, Role::Listener),
                (20, Role::Launcher),
                (10, Role::Launcher),
            ]
        );
    }

    #[test]
    fn tree_never_includes_strayport_or_its_shell() {
        let s = npm_chain();
        let scan = s.scan().unwrap();
        let base = plan(&scan, &[3000], false, false);
        let table = s.source().process_table();
        // Pretend Strayport runs as a child of npm's shell chain.
        let tree =
            expand_tree_excluding(&base, s.source(), &table, false, &HashSet::from([0, 1, 10]));
        assert!(!tree.targets.iter().any(|t| t.pid == 10 || t.pid == 5));
    }

    #[test]
    fn launcher_detection() {
        assert!(is_launcher(&info(1, "npm", 0, &[])));
        assert!(is_launcher(&info(
            1,
            "node.exe",
            0,
            &["node", "C:\\npm\\npm-cli.js", "run", "dev"]
        )));
        assert!(is_launcher(&info(
            1,
            "node",
            0,
            &["node", "/x/nodemon/bin/nodemon.js"]
        )));
        // npm retitles itself: argv becomes ["npm run dev", "", "", ""].
        assert!(is_launcher(&info(
            1,
            "node",
            0,
            &["npm run dev", "", "", ""]
        )));
        assert!(!is_launcher(&info(1, "node", 0, &["node", "server.js"])));
        assert!(!is_launcher(&info(1, "zsh", 0, &[])));
    }

    #[test]
    fn a_shell_alone_is_not_a_launcher() {
        // zsh → node: killing node must not take the user's shell with it.
        let src = FakeSource::default();
        src.add(3000, "::", info(30, "node", 5, &["node", "server.js"]));
        src.others
            .borrow_mut()
            .insert(5, info(5, "zsh", 4, &["-zsh"]));
        src.others
            .borrow_mut()
            .insert(4, info(4, "Terminal", 1, &[]));
        let s = Scanner::with_parts(
            src,
            ProjectDetector::with_home(None),
            ProtectList::for_os(Os::MacOs, &ProtectConfig::default()),
        );
        let scan = s.scan().unwrap();
        let base = plan(&scan, &[3000], false, false);
        let table = s.source().process_table();
        let tree = expand_tree_excluding(&base, s.source(), &table, false, &HashSet::from([0, 1]));
        assert_eq!(tree.targets.len(), 1);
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
