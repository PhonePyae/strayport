//! Data types shared by every front-end.
//!
//! Everything here derives `Serialize`, so `strayport list --json` and the
//! desktop app's Tauri commands return exactly the same shape.

use serde::{Deserialize, Serialize};
use std::net::IpAddr;
use std::path::PathBuf;

/// One listening TCP socket as reported by the OS, before grouping.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RawSocket {
    pub port: u16,
    pub address: IpAddr,
    pub pid: u32,
}

/// Everything we could learn about a process. Fields are optional because
/// processes owned by other users (or SYSTEM) only expose part of this.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessInfo {
    pub pid: u32,
    pub parent_pid: Option<u32>,
    /// Short process name, e.g. `node` or `svchost.exe`.
    pub name: String,
    pub exe: Option<PathBuf>,
    pub cmd: Vec<String>,
    pub cwd: Option<PathBuf>,
    /// Resident memory in bytes.
    pub memory_bytes: Option<u64>,
    /// Process start time, seconds since the Unix epoch.
    pub start_time: Option<u64>,
    /// `true` when the process belongs to the user running Strayport.
    pub owned_by_current_user: bool,
    /// `false` when the OS refused to give us details (other users, services,
    /// SYSTEM). Shown as `(system)`.
    pub accessible: bool,
    /// Whether the process has a controlling terminal. `None` when unknown
    /// (always `None` on Windows).
    pub has_tty: Option<bool>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Framework {
    #[serde(rename = "nextjs")]
    NextJs,
    Vite,
    Nuxt,
    Remix,
    Astro,
    SvelteKit,
    Express,
    #[serde(rename = "nestjs")]
    NestJs,
    Node,
    Rust,
    Go,
    Django,
    Python,
    Rails,
    Ruby,
    Laravel,
    Php,
    #[serde(rename = "dotnet")]
    DotNet,
}

impl Framework {
    /// Human-facing name, e.g. `Next.js`.
    pub fn label(self) -> &'static str {
        match self {
            Framework::NextJs => "Next.js",
            Framework::Vite => "Vite",
            Framework::Nuxt => "Nuxt",
            Framework::Remix => "Remix",
            Framework::Astro => "Astro",
            Framework::SvelteKit => "SvelteKit",
            Framework::Express => "Express",
            Framework::NestJs => "NestJS",
            Framework::Node => "Node.js",
            Framework::Rust => "Rust",
            Framework::Go => "Go",
            Framework::Django => "Django",
            Framework::Python => "Python",
            Framework::Rails => "Rails",
            Framework::Ruby => "Ruby",
            Framework::Laravel => "Laravel",
            Framework::Php => "PHP",
            Framework::DotNet => ".NET",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Project {
    pub name: String,
    pub framework: Option<Framework>,
    /// Directory the project was detected in (where the manifest lives, or
    /// the process directory when we fell back to the folder name).
    pub root: PathBuf,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ProtectionLevel {
    /// OS-critical: never killed without `--force` plus typing the port.
    System,
    /// Databases, Docker and similar: killable on request, never marked stale.
    StaleOnly,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Protection {
    pub level: ProtectionLevel,
    /// Why it is protected, suitable for showing in a UI.
    pub reason: String,
    /// Show this listener even without `--all`, because it commonly blocks
    /// dev ports (e.g. AirPlay Receiver on 5000/7000).
    pub always_show: bool,
}

/// One listening port, grouped across address families and processes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Listener {
    pub port: u16,
    /// Every local address the port is bound on (e.g. `0.0.0.0` and `::`).
    pub addresses: Vec<IpAddr>,
    /// Owning processes, ordered by PID. Usually one.
    pub processes: Vec<ProcessInfo>,
    pub project: Option<Project>,
    pub protection: Option<Protection>,
}

impl Listener {
    /// The process that best represents this listener (lowest PID, which is
    /// normally the parent of any forked workers).
    pub fn primary(&self) -> Option<&ProcessInfo> {
        self.processes.first()
    }

    /// Total resident memory of all owning processes.
    pub fn memory_bytes(&self) -> Option<u64> {
        let mut total = None;
        for p in &self.processes {
            if let Some(m) = p.memory_bytes {
                *total.get_or_insert(0) += m;
            }
        }
        total
    }

    /// `true` when this is a system service a developer usually doesn't
    /// care about; hidden from `list` unless `--all` is given.
    pub fn is_system(&self) -> bool {
        if let Some(p) = &self.protection {
            if p.always_show {
                return false;
            }
            if p.level == ProtectionLevel::System {
                return true;
            }
        }
        !self.processes.iter().any(|p| p.owned_by_current_user)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Scan {
    pub listeners: Vec<Listener>,
    /// Seconds since the Unix epoch when the scan finished.
    pub scanned_at: u64,
    /// Time the scan took, in microseconds.
    pub duration_us: u64,
}
