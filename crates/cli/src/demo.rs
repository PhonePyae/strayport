//! README screenshot mode (`--features docs-demo`). Keeps only listeners whose
//! project lives under `$STRAYPORT_DEMO_ROOT` (plus always-shown notices such
//! as AirPlay), so screenshots don't expose the machine's other ports.
//! Compiled out entirely without the feature.

use strayport_core::Scan;

#[cfg(feature = "docs-demo")]
pub fn filter(mut scan: Scan) -> Scan {
    if let Some(root) = std::env::var_os("STRAYPORT_DEMO_ROOT") {
        let root = std::path::PathBuf::from(root);
        scan.listeners.retain(|l| {
            l.project
                .as_ref()
                .is_some_and(|p| p.root.starts_with(&root))
                || l.protection.as_ref().is_some_and(|p| p.always_show)
        });
    }
    scan
}

#[cfg(not(feature = "docs-demo"))]
pub fn filter(scan: Scan) -> Scan {
    scan
}
