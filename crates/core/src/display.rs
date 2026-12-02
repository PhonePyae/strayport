//! Formatting shared by the CLI, TUI and (via JSON) the desktop app, so every
//! front-end shows the same strings.

use crate::model::Listener;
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
