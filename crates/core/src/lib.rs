//! `strayport-core`: every piece of Strayport logic lives here. The CLI, TUI
//! and desktop app are thin front-ends over this crate.

pub mod config;
pub mod display;
pub mod error;
pub mod kill;
pub mod model;
pub mod notify;
pub mod origin;
pub mod project;
pub mod protect;
pub mod scan;
pub mod stale;
pub mod sys;
pub mod update;

pub use config::Config;
pub use error::{Error, Result};
pub use model::{
    Framework, Listener, Origin, ProcessInfo, Project, Protection, ProtectionLevel, Scan,
};
pub use scan::Scanner;
