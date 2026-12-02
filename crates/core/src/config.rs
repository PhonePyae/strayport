//! User configuration, shared by the CLI and the desktop app.
//!
//! Location: macOS `~/.config/strayport/config.toml`,
//! Windows `%APPDATA%\strayport\config.toml`. A missing file means defaults.
//!
//! ```toml
//! [protect]
//! processes  = ["caddy"]        # treat like a system process (needs --force)
//! stale_only = ["meilisearch"]  # never mark stale, but allow killing
//! remove     = ["redis-server"] # drop a built-in entry
//! ports      = [8443]           # protect a port whatever owns it
//!
//! [kill]
//! grace_period_ms = 2000        # macOS: wait between SIGTERM and SIGKILL
//! ```

use crate::error::{Error, Result};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ProtectConfig {
    pub processes: Vec<String>,
    pub stale_only: Vec<String>,
    pub remove: Vec<String>,
    pub ports: Vec<u16>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct KillConfig {
    pub grace_period_ms: u64,
}

impl Default for KillConfig {
    fn default() -> Self {
        Self {
            grace_period_ms: 2000,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    pub protect: ProtectConfig,
    pub kill: KillConfig,
}

impl Config {
    /// Path of the config file for the current OS.
    pub fn path() -> Option<PathBuf> {
        #[cfg(target_os = "windows")]
        let base = dirs::config_dir();
        #[cfg(not(target_os = "windows"))]
        let base = dirs::home_dir().map(|h| h.join(".config"));
        base.map(|b| b.join("strayport").join("config.toml"))
    }

    pub fn parse(text: &str) -> std::result::Result<Self, String> {
        toml::from_str(text).map_err(|e| e.to_string())
    }

    /// Load the config file, or defaults if it doesn't exist.
    pub fn load() -> Result<Self> {
        let Some(path) = Self::path() else {
            return Ok(Self::default());
        };
        match std::fs::read_to_string(&path) {
            Ok(text) => Self::parse(&text).map_err(|message| Error::Config {
                path: path.display().to_string(),
                message,
            }),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
            Err(e) => Err(e.into()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_is_default() {
        assert_eq!(Config::parse("").unwrap(), Config::default());
    }

    #[test]
    fn parses_sections() {
        let c = Config::parse(
            "[protect]\nprocesses = [\"caddy\"]\nports = [8443]\n[kill]\ngrace_period_ms = 500\n",
        )
        .unwrap();
        assert_eq!(c.protect.processes, vec!["caddy"]);
        assert_eq!(c.protect.ports, vec![8443]);
        assert_eq!(c.kill.grace_period_ms, 500);
    }

    #[test]
    fn rejects_typos() {
        assert!(Config::parse("[protect]\nproceses = []\n").is_err());
    }
}
