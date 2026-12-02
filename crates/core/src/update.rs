//! Version info and "is there a newer release?" for the CLI and TUI.
//!
//! The latest version comes from GitHub's `releases/latest` redirect
//! (`…/releases/tag/v0.3.0`), fetched with the system `curl` (built into
//! macOS and Windows 10+), so the CLI needs no HTTP or TLS library. Nothing is
//! sent except that one request. The answer is cached for a day.
//!
//! The desktop app updates itself with Tauri's updater instead.

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

/// The version of this build.
pub const CURRENT: &str = env!("CARGO_PKG_VERSION");

pub const RELEASES_URL: &str = "https://github.com/PhonePyae/strayport/releases/latest";

/// How long a cached answer is trusted before asking GitHub again.
pub const CACHE_TTL: Duration = Duration::from_secs(24 * 60 * 60);

/// A newer release than the running one.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct UpdateInfo {
    pub current: String,
    pub latest: String,
    /// How to update this particular install, e.g. `brew upgrade strayport`.
    pub how: String,
}

/// `v1.2.3`, `1.2.3` or `1.2.3-beta.1` → `(1, 2, 3)`.
pub fn parse_version(v: &str) -> Option<(u64, u64, u64)> {
    let v = v.trim().trim_start_matches('v');
    let core = v.split(['-', '+']).next()?;
    let mut parts = core.split('.').map(|p| p.parse::<u64>().ok());
    let version = (parts.next()??, parts.next()??, parts.next()??);
    parts.next().is_none().then_some(version)
}

/// `true` when `latest` is a higher version than `current`.
pub fn is_newer(latest: &str, current: &str) -> bool {
    match (parse_version(latest), parse_version(current)) {
        (Some(l), Some(c)) => l > c,
        _ => false,
    }
}

/// The version in a `Location: …/releases/tag/v0.3.0` header block.
pub fn version_from_headers(headers: &str) -> Option<String> {
    headers.lines().find_map(|line| {
        let (name, value) = line.split_once(':')?;
        if !name.trim().eq_ignore_ascii_case("location") {
            return None;
        }
        let tag = value.trim().rsplit_once("/tag/")?.1;
        parse_version(tag)?;
        Some(tag.trim_start_matches('v').to_string())
    })
}

/// Ask GitHub for the latest release version. `None` when offline, when
/// `curl` is missing, or on any unexpected answer.
pub fn fetch_latest() -> Option<String> {
    let out = Command::new("curl")
        .args(["-sSI", "--max-time", "5", RELEASES_URL])
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    version_from_headers(&String::from_utf8_lossy(&out.stdout))
}

fn cache_file() -> Option<PathBuf> {
    dirs::cache_dir().map(|d| d.join("strayport").join("latest-version"))
}

/// Cache contents: `<unix seconds> <version>`.
fn read_cache(path: &Path, now: u64) -> Option<String> {
    let text = std::fs::read_to_string(path).ok()?;
    let (at, version) = text.trim().split_once(' ')?;
    let at: u64 = at.parse().ok()?;
    (now.saturating_sub(at) < CACHE_TTL.as_secs() && parse_version(version).is_some())
        .then(|| version.to_string())
}

fn write_cache(path: &Path, now: u64, version: &str) {
    if let Some(dir) = path.parent() {
        let _ = std::fs::create_dir_all(dir);
    }
    let _ = std::fs::write(path, format!("{now} {version}\n"));
}

/// The latest version, from the day-old cache when possible.
/// `fresh` skips the cache (`strayport update`).
pub fn latest(fresh: bool) -> Option<String> {
    let now = crate::display::now_secs();
    let cache = cache_file();
    if !fresh {
        if let Some(v) = cache.as_deref().and_then(|c| read_cache(c, now)) {
            return Some(v);
        }
    }
    let version = fetch_latest()?;
    if let Some(c) = &cache {
        write_cache(c, now, &version);
    }
    Some(version)
}

/// How to update an install at `exe`.
pub fn how_to_update(exe: Option<&Path>) -> String {
    let path = exe
        .map(|e| e.to_string_lossy().into_owned())
        .unwrap_or_default();
    if path.contains("/Cellar/") || path.contains("/homebrew/") {
        "brew upgrade strayport".into()
    } else if path.contains(".cargo") {
        "cargo install --git https://github.com/PhonePyae/strayport strayport-cli --force".into()
    } else {
        format!("download it from {RELEASES_URL}")
    }
}

/// A newer release, if there is one. `fresh` skips the cache.
pub fn check(fresh: bool) -> Option<UpdateInfo> {
    let latest = latest(fresh)?;
    is_newer(&latest, CURRENT).then(|| {
        let exe = std::env::current_exe()
            .ok()
            .map(|e| std::fs::canonicalize(&e).unwrap_or(e));
        UpdateInfo {
            current: CURRENT.to_string(),
            latest,
            how: how_to_update(exe.as_deref()),
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn versions() {
        assert_eq!(parse_version("v0.2.0"), Some((0, 2, 0)));
        assert_eq!(parse_version("1.10.3-beta.1"), Some((1, 10, 3)));
        assert_eq!(parse_version("1.2"), None);
        assert_eq!(parse_version("1.2.3.4"), None);
        assert!(is_newer("0.10.0", "0.9.9"));
        assert!(is_newer("v0.3.0", "0.2.0"));
        assert!(!is_newer("0.2.0", "0.2.0"));
        assert!(!is_newer("0.1.0", "0.2.0"));
        assert!(!is_newer("garbage", "0.2.0"));
    }

    #[test]
    fn reads_the_redirect() {
        let headers = "HTTP/2 302 \r\ndate: x\r\nLocation: https://github.com/PhonePyae/strayport/releases/tag/v0.3.1\r\n\r\n";
        assert_eq!(version_from_headers(headers).as_deref(), Some("0.3.1"));
        // No release yet: GitHub redirects to the releases page.
        let none = "HTTP/2 302 \r\nlocation: https://github.com/PhonePyae/strayport/releases\r\n";
        assert_eq!(version_from_headers(none), None);
    }

    #[test]
    fn cache_expires() {
        let dir = std::env::temp_dir().join(format!("strayport-cache-{}", std::process::id()));
        let file = dir.join("latest-version");
        write_cache(&file, 1_000, "0.3.0");
        assert_eq!(read_cache(&file, 1_000 + 60).as_deref(), Some("0.3.0"));
        assert_eq!(read_cache(&file, 1_000 + CACHE_TTL.as_secs() + 1), None);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn update_hint_matches_install() {
        assert_eq!(
            how_to_update(Some(Path::new(
                "/opt/homebrew/Cellar/strayport/0.2.0/bin/strayport"
            ))),
            "brew upgrade strayport"
        );
        assert!(how_to_update(Some(Path::new("/usr/local/bin/strayport"))).contains("releases"));
    }
}
