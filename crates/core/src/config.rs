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
//!
//! [stale]
//! older_than = "2h"             # idle threshold for forgotten servers
//!
//! [update]
//! check = true                  # look for new releases on GitHub
//!
//! [notify]                      # desktop app notifications
//! forgotten   = true            # a server becomes forgotten
//! new_servers = false           # a dev server starts listening
//! ```
//!
//! **Forward compatible.** The CLI and the desktop app update separately, so
//! a newer one may write settings an older one doesn't know. Unknown settings
//! are ignored when reading and kept when saving, never an error.

use crate::error::{Error, Result};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ProtectConfig {
    pub processes: Vec<String>,
    pub stale_only: Vec<String>,
    pub remove: Vec<String>,
    pub ports: Vec<u16>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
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

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct StaleConfig {
    /// Idle threshold, e.g. `"2h"` or `"90m"`.
    pub older_than: String,
}

impl Default for StaleConfig {
    fn default() -> Self {
        Self {
            older_than: "2h".into(),
        }
    }
}

impl StaleConfig {
    pub fn older_than_secs(&self) -> u64 {
        crate::display::parse_duration(&self.older_than)
            .unwrap_or(crate::stale::DEFAULT_OLDER_THAN_SECS)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct UpdateConfig {
    /// Look for new releases (the TUI once a day, the desktop app every few
    /// hours). `strayport update` and "Check for updates" always check.
    pub check: bool,
}

impl Default for UpdateConfig {
    fn default() -> Self {
        Self { check: true }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct NotifyConfig {
    /// Notify when a server newly counts as forgotten.
    pub forgotten: bool,
    /// Notify when a dev server starts listening.
    pub new_servers: bool,
}

impl Default for NotifyConfig {
    fn default() -> Self {
        Self {
            forgotten: true,
            new_servers: false,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Config {
    pub protect: ProtectConfig,
    pub kill: KillConfig,
    pub stale: StaleConfig,
    pub update: UpdateConfig,
    pub notify: NotifyConfig,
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
        let config: Self = toml::from_str(text).map_err(|e| e.to_string())?;
        if crate::display::parse_duration(&config.stale.older_than).is_none() {
            return Err(format!(
                "stale.older_than = {:?} is not a duration like \"2h\" or \"90m\"",
                config.stale.older_than
            ));
        }
        Ok(config)
    }

    /// Write the config file (used by the desktop app's settings).
    pub fn save(&self) -> Result<()> {
        let Some(path) = Self::path() else {
            return Err(Error::Config {
                path: "(no config directory)".into(),
                message: "could not find a config directory".into(),
            });
        };
        let existing = std::fs::read_to_string(&path).unwrap_or_default();
        let text = self
            .to_toml_keeping(&existing)
            .map_err(|message| Error::Config {
                path: path.display().to_string(),
                message,
            })?;
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        std::fs::write(&path, text)?;
        Ok(())
    }

    /// Serialize, keeping any settings in `existing` this version doesn't
    /// know about (written by a newer Strayport).
    pub fn to_toml_keeping(&self, existing: &str) -> std::result::Result<String, String> {
        let ours = toml::Table::try_from(self).map_err(|e| e.to_string())?;
        let mut merged: toml::Table = existing.parse().unwrap_or_default();
        for (section, value) in ours {
            match (merged.get_mut(&section), value) {
                (Some(toml::Value::Table(old)), toml::Value::Table(new)) => old.extend(new),
                (_, value) => {
                    merged.insert(section, value);
                }
            }
        }
        toml::to_string_pretty(&merged).map_err(|e| e.to_string())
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
    fn stale_threshold() {
        assert_eq!(Config::default().stale.older_than_secs(), 7200);
        let c = Config::parse("[stale]\nolder_than = \"45m\"\n").unwrap();
        assert_eq!(c.stale.older_than_secs(), 2700);
        assert!(Config::parse("[stale]\nolder_than = \"soon\"\n").is_err());
    }

    #[test]
    fn round_trips_through_toml() {
        let mut c = Config::default();
        c.protect.ports = vec![8443];
        c.stale.older_than = "90m".into();
        let text = toml::to_string_pretty(&c).unwrap();
        assert_eq!(Config::parse(&text).unwrap(), c);
    }

    #[test]
    fn ignores_settings_from_newer_versions() {
        let c = Config::parse(
            "[stale]\nolder_than = \"3h\"\nfuture_key = 1\n[someday]\nshiny = true\n",
        )
        .unwrap();
        assert_eq!(c.stale.older_than, "3h");
    }

    #[test]
    fn saving_keeps_unknown_settings() {
        let existing = "[stale]\nolder_than = \"3h\"\nfuture_key = 1\n\n[someday]\nshiny = true\n";
        let mut c = Config::parse(existing).unwrap();
        c.stale.older_than = "45m".into();
        let text = c.to_toml_keeping(existing).unwrap();
        assert!(text.contains("future_key = 1"), "{text}");
        assert!(text.contains("[someday]"), "{text}");
        let back = Config::parse(&text).unwrap();
        assert_eq!(back.stale.older_than, "45m");
        // Garbage in the old file never blocks saving.
        assert!(c.to_toml_keeping("not [valid").is_ok());
    }
}
