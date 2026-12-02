//! Which app or terminal started a server ("started from iTerm2").
//!
//! Two sources, best first:
//! 1. **The parent chain.** Walk up from the server until a terminal or
//!    editor shows up (`node` → `zsh` → `login` → `Terminal`). On macOS any
//!    ancestor inside a `.app` bundle counts, named after the outermost
//!    bundle, so `Code Helper (Plugin).app` inside `Visual Studio Code.app`
//!    reads as VS Code. On Windows a fixed list of known executables is used.
//!    An app found this way is still running.
//! 2. **The inherited environment.** Terminals set `TERM_PROGRAM`, macOS sets
//!    `__CFBundleIdentifier` for everything an app starts, Windows Terminal
//!    sets `WT_SESSION`. A server keeps these after its terminal is closed,
//!    so they still name the app once the parent chain is gone. An app found
//!    only this way is reported as "window closed" (or "session ended" for
//!    an agent): the window that started it is gone, even if the app runs.
//!
//! `CLAUDECODE=1` marks commands run by Claude Code, reported as the agent.

use crate::model::{Ancestor, Origin, ProcessInfo};
use crate::protect::Os;
use crate::sys::ProcessSource;
use std::collections::{BTreeMap, HashMap};
use std::path::Path;

/// The only environment variables Strayport reads from other processes.
/// None of them hold secrets.
pub const ENV_KEYS: &[&str] = &[
    "TERM_PROGRAM",
    "__CFBundleIdentifier",
    "TERMINAL_EMULATOR",
    "WT_SESSION",
    "ZED_TERM",
    "KITTY_WINDOW_ID",
    "ALACRITTY_WINDOW_ID",
    "CLAUDECODE",
];

/// How far up the parent chain to look.
const MAX_DEPTH: usize = 16;

/// Friendly names for macOS bundle identifiers.
const BUNDLES: &[(&str, &str)] = &[
    ("com.apple.Terminal", "Terminal"),
    ("com.googlecode.iterm2", "iTerm2"),
    ("dev.warp.Warp-Stable", "Warp"),
    ("com.mitchellh.ghostty", "Ghostty"),
    ("dev.zed.Zed", "Zed"),
    ("dev.zed.Zed-Preview", "Zed Preview"),
    ("com.microsoft.VSCode", "VS Code"),
    ("com.microsoft.VSCodeInsiders", "VS Code Insiders"),
    ("com.todesktop.230313mzl4w4u92", "Cursor"),
    ("com.exafunction.windsurf", "Windsurf"),
    ("net.kovidgoyal.kitty", "kitty"),
    ("org.alacritty", "Alacritty"),
    ("com.github.wez.wezterm", "WezTerm"),
    ("co.zeit.hyper", "Hyper"),
    ("com.jetbrains.intellij", "IntelliJ IDEA"),
    ("com.jetbrains.intellij.ce", "IntelliJ IDEA"),
    ("com.jetbrains.WebStorm", "WebStorm"),
    ("com.jetbrains.pycharm", "PyCharm"),
    ("com.jetbrains.pycharm.ce", "PyCharm"),
    ("com.jetbrains.goland", "GoLand"),
    ("com.jetbrains.rider", "Rider"),
    ("com.jetbrains.PhpStorm", "PhpStorm"),
    ("com.jetbrains.rubymine", "RubyMine"),
];

/// Known terminal / editor executables on Windows (lower-case file stem).
const WINDOWS_APPS: &[(&str, &str)] = &[
    ("windowsterminal", "Windows Terminal"),
    ("code", "VS Code"),
    ("code - insiders", "VS Code Insiders"),
    ("cursor", "Cursor"),
    ("windsurf", "Windsurf"),
    ("zed", "Zed"),
    ("idea64", "IntelliJ IDEA"),
    ("webstorm64", "WebStorm"),
    ("pycharm64", "PyCharm"),
    ("goland64", "GoLand"),
    ("rider64", "Rider"),
    ("phpstorm64", "PhpStorm"),
    ("rubymine64", "RubyMine"),
    ("wezterm-gui", "WezTerm"),
    ("alacritty", "Alacritty"),
    ("hyper", "Hyper"),
    ("warp", "Warp"),
    ("tabby", "Tabby"),
];

/// macOS bundle names that read better shortened.
const BUNDLE_RENAMES: &[(&str, &str)] = &[
    ("Visual Studio Code", "VS Code"),
    ("Visual Studio Code - Insiders", "VS Code Insiders"),
];

fn bundle_id_name(id: &str) -> String {
    if let Some((_, name)) = BUNDLES.iter().find(|(b, _)| *b == id) {
        return name.to_string();
    }
    id.rsplit('.').next().unwrap_or(id).to_string()
}

/// The terminal or editor named by a process's inherited environment.
pub fn app_from_env(env: &BTreeMap<String, String>) -> Option<String> {
    let get = |k: &str| env.get(k).map(String::as_str).filter(|v| !v.is_empty());
    let bundle = get("__CFBundleIdentifier");
    if let Some(term) = get("TERM_PROGRAM") {
        let name = match term {
            "Apple_Terminal" => "Terminal",
            "iTerm.app" => "iTerm2",
            "WarpTerminal" => "Warp",
            "ghostty" => "Ghostty",
            "WezTerm" => "WezTerm",
            "Hyper" => "Hyper",
            "zed" => "Zed",
            "tmux" => "tmux",
            // VS Code forks (Cursor, Windsurf) all say `vscode`.
            "vscode" => return Some(bundle.map_or("VS Code".into(), bundle_id_name)),
            other => other,
        };
        return Some(name.to_string());
    }
    if get("TERMINAL_EMULATOR").is_some_and(|t| t.starts_with("JetBrains")) {
        return Some(bundle.map_or("JetBrains IDE".into(), bundle_id_name));
    }
    if get("KITTY_WINDOW_ID").is_some() {
        return Some("kitty".into());
    }
    if get("ALACRITTY_WINDOW_ID").is_some() {
        return Some("Alacritty".into());
    }
    if get("WT_SESSION").is_some() {
        return Some("Windows Terminal".into());
    }
    if get("ZED_TERM").is_some() {
        return Some("Zed".into());
    }
    bundle.map(bundle_id_name)
}

/// The outermost `.app` bundle an executable lives in, e.g. `Visual Studio
/// Code` for `…/Visual Studio Code.app/Contents/Frameworks/Code Helper.app/…`.
fn outer_bundle(exe: &Path) -> Option<String> {
    exe.components().find_map(|c| {
        let s = c.as_os_str().to_string_lossy();
        s.strip_suffix(".app").map(|n| n.to_string())
    })
}

fn base_name(name: &str) -> String {
    let lower = name.to_ascii_lowercase();
    lower.strip_suffix(".exe").unwrap_or(&lower).to_string()
}

/// The terminal or editor an ancestor process is, if any.
pub fn app_from_ancestor(os: Os, a: &Ancestor) -> Option<String> {
    let name = base_name(&a.name);
    if name == "tmux" || name == "screen" {
        return Some(name);
    }
    match os {
        Os::MacOs => {
            let bundle = outer_bundle(a.exe.as_deref()?)?;
            let renamed = BUNDLE_RENAMES
                .iter()
                .find(|(from, _)| *from == bundle)
                .map_or(bundle.clone(), |(_, to)| to.to_string());
            Some(renamed)
        }
        Os::Windows => {
            // Split by hand so Windows paths also parse in tests on macOS.
            let stem = a
                .exe
                .as_deref()
                .map(|e| {
                    let s = e.to_string_lossy();
                    base_name(s.rsplit(['\\', '/']).next().unwrap_or(&s))
                })
                .unwrap_or(name);
            WINDOWS_APPS
                .iter()
                .find(|(exe, _)| *exe == stem)
                .map(|(_, n)| n.to_string())
        }
    }
}

/// Remembers ancestors across the listeners of one scan, so shared parents
/// (one terminal, many servers) are looked up once.
#[derive(Default)]
pub struct OriginFinder {
    ancestors: HashMap<u32, Option<Ancestor>>,
}

impl OriginFinder {
    /// Which app started `process`. `None` for apps themselves (anything
    /// inside a macOS `.app` bundle) and when nothing is known.
    pub fn find<S: ProcessSource>(
        &mut self,
        source: &S,
        os: Os,
        process: &ProcessInfo,
    ) -> Option<Origin> {
        if os == Os::MacOs && process.exe.as_deref().and_then(outer_bundle).is_some() {
            return None;
        }
        let agent = (process.launch_env.get("CLAUDECODE").map(String::as_str) == Some("1"))
            .then(|| "Claude Code".to_string());

        let mut live = None;
        let mut cur = process.parent_pid;
        let mut child_start = process.start_time;
        for _ in 0..MAX_DEPTH {
            // Stop at launchd / the Windows kernel.
            let Some(pid) = cur.filter(|&p| p > 1 && !(os == Os::Windows && p == 4)) else {
                break;
            };
            let Some(a) = self
                .ancestors
                .entry(pid)
                .or_insert_with(|| source.ancestor(pid))
                .clone()
            else {
                break;
            };
            // Windows reuses PIDs: a "parent" that started after its child
            // is an unrelated process.
            if let (Some(parent), Some(child)) = (a.start_time, child_start) {
                if parent > child {
                    break;
                }
            }
            if let Some(app) = app_from_ancestor(os, &a) {
                live = Some(app);
                break;
            }
            child_start = a.start_time;
            cur = a.parent_pid;
        }

        let (app, app_running) = match (live, app_from_env(&process.launch_env)) {
            (Some(app), _) => (Some(app), true),
            (None, Some(app)) => (Some(app), false),
            (None, None) => (None, true),
        };
        if app.is_none() && agent.is_none() {
            return None;
        }
        Some(Origin {
            app,
            agent,
            app_running,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scan::fake::FakeSource;

    fn env(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
        pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    fn proc_(pid: u32, ppid: u32, name: &str, exe: &str, start: u64) -> ProcessInfo {
        ProcessInfo {
            pid,
            parent_pid: Some(ppid),
            name: name.into(),
            exe: Some(exe.into()),
            start_time: Some(start),
            accessible: true,
            owned_by_current_user: true,
            ..Default::default()
        }
    }

    #[test]
    fn env_names() {
        assert_eq!(
            app_from_env(&env(&[("TERM_PROGRAM", "iTerm.app")])).as_deref(),
            Some("iTerm2")
        );
        assert_eq!(
            app_from_env(&env(&[
                ("TERM_PROGRAM", "vscode"),
                ("__CFBundleIdentifier", "com.todesktop.230313mzl4w4u92")
            ]))
            .as_deref(),
            Some("Cursor")
        );
        assert_eq!(
            app_from_env(&env(&[("__CFBundleIdentifier", "dev.zed.Zed")])).as_deref(),
            Some("Zed")
        );
        assert_eq!(
            app_from_env(&env(&[("WT_SESSION", "abc")])).as_deref(),
            Some("Windows Terminal")
        );
        assert_eq!(
            app_from_env(&env(&[("__CFBundleIdentifier", "com.example.Nova")])).as_deref(),
            Some("Nova")
        );
        assert_eq!(app_from_env(&env(&[])), None);
    }

    #[test]
    fn running_terminal_found_through_parent_chain() {
        let src = FakeSource::default();
        let term = proc_(
            100,
            1,
            "Terminal",
            "/System/Applications/Utilities/Terminal.app/Contents/MacOS/Terminal",
            10,
        );
        let login = proc_(110, 100, "login", "/usr/bin/login", 11);
        let zsh = proc_(120, 110, "zsh", "/bin/zsh", 12);
        for p in [term, login, zsh] {
            src.others.borrow_mut().insert(p.pid, p);
        }
        let mut node = proc_(130, 120, "node", "/opt/homebrew/bin/node", 13);
        node.launch_env = env(&[("TERM_PROGRAM", "Apple_Terminal")]);
        let o = OriginFinder::default()
            .find(&src, Os::MacOs, &node)
            .unwrap();
        assert_eq!(o.label(), "Terminal");
        assert!(o.app_running);
    }

    #[test]
    fn closed_terminal_named_from_env() {
        let src = FakeSource::default();
        let mut node = proc_(130, 1, "node", "/opt/homebrew/bin/node", 13);
        node.launch_env = env(&[("TERM_PROGRAM", "iTerm.app")]);
        let o = OriginFinder::default()
            .find(&src, Os::MacOs, &node)
            .unwrap();
        assert_eq!(o.label(), "iTerm2 (window closed)");
    }

    #[test]
    fn claude_code_in_an_editor_helper() {
        let src = FakeSource::default();
        let code = proc_(
            200,
            1,
            "Code Helper (Plugin)",
            "/Applications/Visual Studio Code.app/Contents/Frameworks/Code Helper (Plugin).app/Contents/MacOS/Code Helper (Plugin)",
            10,
        );
        let claude = proc_(210, 200, "claude", "/Users/me/.local/bin/claude", 11);
        let zsh = proc_(220, 210, "zsh", "/bin/zsh", 12);
        for p in [code, claude, zsh] {
            src.others.borrow_mut().insert(p.pid, p);
        }
        let mut node = proc_(230, 220, "node", "/opt/homebrew/bin/node", 13);
        node.launch_env = env(&[("CLAUDECODE", "1"), ("TERM_PROGRAM", "vscode")]);
        let o = OriginFinder::default()
            .find(&src, Os::MacOs, &node)
            .unwrap();
        assert_eq!(o.label(), "Claude Code in VS Code");
    }

    #[test]
    fn apps_themselves_have_no_origin() {
        let src = FakeSource::default();
        let mut zed = proc_(300, 1, "zed", "/Applications/Zed.app/Contents/MacOS/zed", 5);
        zed.launch_env = env(&[("__CFBundleIdentifier", "dev.zed.Zed")]);
        assert_eq!(OriginFinder::default().find(&src, Os::MacOs, &zed), None);
    }

    #[test]
    fn windows_known_apps_and_reused_pids() {
        let src = FakeSource::default();
        let wt = proc_(
            500,
            400,
            "WindowsTerminal.exe",
            r"C:\Program Files\WindowsApps\WT\WindowsTerminal.exe",
            10,
        );
        let pwsh = proc_(
            510,
            500,
            "pwsh.exe",
            r"C:\Program Files\PowerShell\7\pwsh.exe",
            11,
        );
        for p in [wt, pwsh] {
            src.others.borrow_mut().insert(p.pid, p);
        }
        let node = proc_(
            520,
            510,
            "node.exe",
            r"C:\Program Files\nodejs\node.exe",
            12,
        );
        let o = OriginFinder::default()
            .find(&src, Os::Windows, &node)
            .unwrap();
        assert_eq!(o.label(), "Windows Terminal");

        // Parent PID now belongs to a process that started later: the real
        // parent is gone, so fall back to the environment.
        let mut late = proc_(530, 510, "node.exe", r"C:\Program Files\nodejs\node.exe", 5);
        late.launch_env = env(&[("WT_SESSION", "x")]);
        let o = OriginFinder::default()
            .find(&src, Os::Windows, &late)
            .unwrap();
        assert_eq!(o.label(), "Windows Terminal (window closed)");
    }
}
