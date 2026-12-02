//! Formatting shared by the CLI, TUI and (via JSON) the desktop app, so every
//! front-end shows the same strings.

use crate::model::{Listener, Protection, ProtectionLevel, Scan};
use crate::stale::StaleReport;
use serde::Serialize;
use std::net::IpAddr;
use std::path::Path;

/// `45s`, `12m`, `2h`, `2h 5m`, `3d 4h`.
pub fn format_duration(secs: u64) -> String {
    const MIN: u64 = 60;
    const HOUR: u64 = 60 * MIN;
    const DAY: u64 = 24 * HOUR;
    if secs < MIN {
        format!("{secs}s")
    } else if secs < HOUR {
        format!("{}m", secs / MIN)
    } else if secs < DAY {
        let (h, m) = (secs / HOUR, (secs % HOUR) / MIN);
        if m == 0 {
            format!("{h}h")
        } else {
            format!("{h}h {m}m")
        }
    } else {
        let (d, h) = (secs / DAY, (secs % DAY) / HOUR);
        if h == 0 {
            format!("{d}d")
        } else {
            format!("{d}d {h}h")
        }
    }
}

/// Parse `30s`, `15m`, `2h`, `1d` or combinations like `1h30m` into seconds.
pub fn parse_duration(text: &str) -> Option<u64> {
    let text = text.trim();
    if text.is_empty() {
        return None;
    }
    let mut total: u64 = 0;
    let mut number = String::new();
    for c in text.chars() {
        if c.is_ascii_digit() {
            number.push(c);
            continue;
        }
        let n: u64 = number.parse().ok()?;
        number.clear();
        let unit = match c {
            's' => 1,
            'm' => 60,
            'h' => 3600,
            'd' => 86_400,
            _ => return None,
        };
        total = total.checked_add(n.checked_mul(unit)?)?;
    }
    // A trailing number without a unit is ambiguous; reject it.
    number.is_empty().then_some(total)
}

/// `312 MB`, `1.4 GB`.
pub fn format_bytes(bytes: u64) -> String {
    const KB: f64 = 1024.0;
    let b = bytes as f64;
    if b < KB * KB {
        format!("{:.0} KB", b / KB)
    } else if b < KB * KB * KB {
        format!("{:.0} MB", b / (KB * KB))
    } else {
        format!("{:.1} GB", b / (KB * KB * KB))
    }
}

/// Show paths with `~` on macOS; as-is on Windows.
pub fn display_path(path: &Path, home: Option<&Path>) -> String {
    if cfg!(target_os = "windows") {
        return path.display().to_string();
    }
    if let Some(home) = home {
        if let Ok(rest) = path.strip_prefix(home) {
            if rest.as_os_str().is_empty() {
                return "~".to_string();
            }
            return Path::new("~").join(rest).display().to_string();
        }
    }
    path.display().to_string()
}

/// The user's home directory, used for `~` display and project detection.
pub fn home_dir() -> Option<std::path::PathBuf> {
    dirs::home_dir()
}

/// Seconds since the Unix epoch.
pub fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Uptime of the listener's primary process, e.g. `up 2h`.
pub fn uptime(listener: &Listener, now: u64) -> Option<String> {
    let start = listener.primary()?.start_time?;
    Some(format_duration(now.saturating_sub(start)))
}

/// `*` for all interfaces, `localhost` for loopback, otherwise the address.
pub fn address_label(addrs: &[IpAddr]) -> String {
    if addrs.iter().any(|a| a.is_unspecified()) {
        "*".into()
    } else if !addrs.is_empty() && addrs.iter().all(|a| a.is_loopback()) {
        "localhost".into()
    } else {
        addrs
            .iter()
            .map(|a| a.to_string())
            .collect::<Vec<_>>()
            .join(",")
    }
}

/// A listener with every display string already formatted, so the desktop
/// app shows exactly what the terminal shows without its own formatting.
#[derive(Debug, Clone, Serialize)]
pub struct ListenerView {
    pub port: u16,
    pub address: String,
    pub process: String,
    pub pids: Vec<u32>,
    pub command: String,
    pub project: Option<String>,
    pub framework: Option<&'static str>,
    pub path: Option<String>,
    pub uptime: Option<String>,
    pub memory: Option<String>,
    pub memory_bytes: Option<u64>,
    /// Hidden unless "show system services" is on.
    pub system: bool,
    pub accessible: bool,
    pub owned: bool,
    pub protection: Option<Protection>,
    /// Part of macOS / Windows: Strayport never stops it, so no stop button.
    pub locked: bool,
    /// Requires typing the port to stop.
    pub needs_typed_confirmation: bool,
    /// The app or terminal that started it: `iTerm2`, `Claude Code in Zed`,
    /// `Terminal (closed)`.
    pub started_from: Option<String>,
    /// Forgotten-server reasons (`orphaned`, `idle`), empty if not stale.
    pub stale: Vec<String>,
    /// `school-system (Next.js) · ~/Projects/school-system · up 2h`
    pub summary: String,
}

/// Build display views for every listener in `scan`.
pub fn views(scan: &Scan, stale: &StaleReport, home: Option<&Path>, now: u64) -> Vec<ListenerView> {
    scan.listeners
        .iter()
        .map(|l| {
            let p = l.primary();
            let stale_reasons = stale
                .servers
                .iter()
                .find(|s| s.listener.port == l.port)
                .map(|s| s.reasons.iter().map(|r| r.label()).collect())
                .unwrap_or_default();
            ListenerView {
                port: l.port,
                address: address_label(&l.addresses),
                process: p.map(|p| p.name.clone()).unwrap_or_default(),
                pids: l.processes.iter().map(|p| p.pid).collect(),
                command: p
                    .map(|p| {
                        if p.cmd.is_empty() {
                            p.name.clone()
                        } else {
                            p.cmd.join(" ")
                        }
                    })
                    .unwrap_or_default(),
                project: l.project.as_ref().map(|pr| pr.name.clone()),
                framework: l
                    .project
                    .as_ref()
                    .and_then(|pr| pr.framework)
                    .map(|f| f.label()),
                path: l.project.as_ref().map(|pr| display_path(&pr.root, home)),
                uptime: uptime(l, now),
                memory: l.memory_bytes().map(format_bytes),
                memory_bytes: l.memory_bytes(),
                system: l.is_system(),
                accessible: p.is_some_and(|p| p.accessible),
                owned: l.processes.iter().all(|p| p.owned_by_current_user),
                locked: l
                    .protection
                    .as_ref()
                    .is_some_and(|pr| pr.level == ProtectionLevel::Os),
                needs_typed_confirmation: l
                    .protection
                    .as_ref()
                    .is_some_and(|pr| pr.level == ProtectionLevel::System),
                started_from: l.origin.as_ref().map(|o| o.label()),
                protection: l.protection.clone(),
                stale: stale_reasons,
                summary: summary(l, home, now),
            }
        })
        .collect()
}

/// The project-aware one-liner:
/// `school-system (Next.js) · ~/Projects/school-system · up 2h`.
pub fn summary(listener: &Listener, home: Option<&Path>, now: u64) -> String {
    let mut parts = Vec::new();
    match (&listener.project, listener.primary()) {
        (Some(project), _) => {
            let mut s = project.name.clone();
            if let Some(fw) = project.framework {
                s.push_str(&format!(" ({})", fw.label()));
            }
            parts.push(s);
            parts.push(display_path(&project.root, home));
        }
        (None, Some(p)) if !p.accessible => parts.push(format!("{} (system)", p.name)),
        (None, Some(p)) => parts.push(p.name.clone()),
        (None, None) => parts.push("(unknown)".into()),
    }
    if let Some(up) = uptime(listener, now) {
        parts.push(format!("up {up}"));
    }
    parts.join(" · ")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn durations() {
        assert_eq!(format_duration(5), "5s");
        assert_eq!(format_duration(125), "2m");
        assert_eq!(format_duration(7200), "2h");
        assert_eq!(format_duration(7500), "2h 5m");
        assert_eq!(format_duration(3 * 86400 + 4 * 3600 + 10), "3d 4h");
    }

    #[test]
    fn parses_durations() {
        assert_eq!(parse_duration("2h"), Some(7200));
        assert_eq!(parse_duration("90m"), Some(5400));
        assert_eq!(parse_duration("1h30m"), Some(5400));
        assert_eq!(parse_duration("1d"), Some(86_400));
        assert_eq!(parse_duration(" 45s "), Some(45));
        assert_eq!(parse_duration("2"), None);
        assert_eq!(parse_duration("2x"), None);
        assert_eq!(parse_duration(""), None);
    }

    #[test]
    fn bytes() {
        assert_eq!(format_bytes(300 * 1024 * 1024), "300 MB");
        assert_eq!(format_bytes(1503238553), "1.4 GB");
        assert_eq!(format_bytes(2048), "2 KB");
    }

    #[cfg(not(target_os = "windows"))]
    #[test]
    fn tilde_paths() {
        let home = std::path::PathBuf::from("/Users/me");
        assert_eq!(
            display_path(Path::new("/Users/me/Projects/x"), Some(&home)),
            "~/Projects/x"
        );
        assert_eq!(display_path(Path::new("/opt/x"), Some(&home)), "/opt/x");
    }
}
