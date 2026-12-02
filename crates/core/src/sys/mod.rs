//! Platform access. Everything OS-specific (and every `unsafe` block) lives
//! under this module. The rest of the crate only sees [`ProcessSource`].

use crate::error::Result;
use crate::model::{ProcessInfo, RawSocket};

#[cfg(target_os = "macos")]
mod macos;
#[cfg(target_os = "windows")]
mod windows;

/// Result of asking the OS to terminate a process.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignalOutcome {
    Sent,
    /// The process was already gone.
    NotFound,
    /// The OS refused (another user's process, or a protected one).
    PermissionDenied,
}

/// How hard to ask a process to stop.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Signal {
    /// macOS: `SIGTERM`. Windows has no equivalent, so it terminates.
    Graceful,
    /// macOS: `SIGKILL`. Windows: `TerminateProcess`.
    Force,
}

/// Abstraction over the OS so scan / protect / project logic can be tested
/// with fake data on any platform.
pub trait ProcessSource {
    /// Every listening TCP socket (IPv4 and IPv6) with its owning PID.
    fn listening_sockets(&self) -> Result<Vec<RawSocket>>;

    /// Details for one process. Returns `None` when the process has exited;
    /// returns partial info with `accessible: false` when the OS won't tell us.
    fn process_info(&self, pid: u32) -> Option<ProcessInfo>;

    /// Whether a PID currently exists.
    fn is_alive(&self, pid: u32) -> bool;

    /// Running as root (macOS) or an elevated administrator (Windows), so
    /// other users' processes can be terminated.
    fn is_elevated(&self) -> bool;

    /// Send a termination request.
    fn signal(&self, pid: u32, signal: Signal) -> SignalOutcome;
}

/// The real OS-backed source for the current platform.
#[cfg(target_os = "macos")]
pub use macos::MacSource as NativeSource;
#[cfg(target_os = "windows")]
pub use windows::WindowsSource as NativeSource;

#[cfg(not(any(target_os = "macos", target_os = "windows")))]
compile_error!("Strayport currently supports macOS and Windows only.");
