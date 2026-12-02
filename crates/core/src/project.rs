//! Framework / project detection.
//!
//! Starting from the process's project directory (its cwd, or a path derived
//! from the command line when the cwd is unknown or unhelpful), walk up at
//! most 5 levels, stopping at the home directory, looking for a manifest.
//! Results are cached by directory for the life of the detector.

use crate::model::{Framework, ProcessInfo, Project};
use std::collections::{HashMap, HashSet};
use std::path::{Component, Path, PathBuf};
use std::sync::Mutex;

const MAX_LEVELS_UP: usize = 5;

/// Runtimes treated as dev processes (also used by stale detection).
pub const DEV_RUNTIMES: &[&str] = &[
    "node", "bun", "deno", "python", "python3", "ruby", "php", "go", "dotnet",
];

/// Lower-case process name without `.exe`, with version suffixes trimmed
/// (`python3.12` → `python3`).
fn runtime_name(name: &str) -> String {
    let lower = name.to_ascii_lowercase();
    let stem = lower.strip_suffix(".exe").unwrap_or(&lower);
    match stem.find('.') {
        Some(i) if stem.starts_with("python") => stem[..i].to_string(),
        _ => stem.to_string(),
    }
}

/// `true` for node / bun / deno / python / ruby / php / go / dotnet.
pub fn is_dev_runtime(process_name: &str) -> bool {
    DEV_RUNTIMES.contains(&runtime_name(process_name).as_str())
}

fn is_js_runtime(process_name: &str) -> bool {
    matches!(runtime_name(process_name).as_str(), "node" | "bun" | "deno")
}

/// What the process could be, which decides how a directory is inspected.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct Hints {
    /// JS runtime: check `package.json` first.
    js: bool,
}

impl Hints {
    fn for_process(process: &ProcessInfo) -> Self {
        Self {
            js: is_js_runtime(&process.name),
        }
    }
}

/// A directory inside a system or installed-app location never holds a project.
fn is_system_dir(dir: &Path) -> bool {
    is_system_location(&dir.join("_"))
}

/// Executables in these locations are system tools or installed apps, never
/// a project's own compiled binary.
fn is_system_location(exe: &Path) -> bool {
    const PREFIXES: &[&str] = &[
        "/usr/",
        "/bin/",
        "/sbin/",
        "/System/",
        "/Library/",
        "/Applications/",
        "/opt/homebrew/",
        "/opt/local/",
    ];
    let s = exe.to_string_lossy();
    if PREFIXES.iter().any(|p| s.starts_with(p)) {
        return true;
    }
    let lower = s.to_ascii_lowercase();
    ["\\windows\\", "\\program files", "\\programdata\\"]
        .iter()
        .any(|p| lower.contains(p))
}

/// Whether `process` can plausibly be a server of this framework.
fn framework_fits_process(fw: Framework, process: &ProcessInfo) -> bool {
    let rt = runtime_name(&process.name);
    match fw {
        Framework::NextJs
        | Framework::Vite
        | Framework::Nuxt
        | Framework::Remix
        | Framework::Astro
        | Framework::SvelteKit
        | Framework::Express
        | Framework::NestJs
        | Framework::Node => matches!(rt.as_str(), "node" | "bun" | "deno"),
        Framework::Django | Framework::Python => rt.starts_with("python"),
        Framework::Rails | Framework::Ruby => rt == "ruby",
        Framework::Laravel | Framework::Php => rt == "php",
        // Compiled projects run under their own binary name: accept anything
        // that isn't another runtime or a system-installed tool.
        Framework::DotNet | Framework::Rust | Framework::Go => {
            rt == "dotnet"
                || rt == "go"
                || (!is_dev_runtime(&process.name)
                    && !process.exe.as_deref().is_some_and(is_system_location))
        }
    }
}

fn is_root(path: &Path) -> bool {
    path.parent().is_none()
}

/// Derive a project directory from command-line arguments: the first
/// absolute path argument that exists. Paths inside `node_modules` are cut
/// just before it, so `node C:\dev\shop\node_modules\next\dist\bin\next dev`
/// gives `C:\dev\shop`. Files give their parent directory.
pub fn dir_from_command_line(cmd: &[String]) -> Option<PathBuf> {
    for arg in cmd.iter().skip(1) {
        let path = Path::new(arg);
        if !path.is_absolute() {
            continue;
        }
        let mut before_modules = PathBuf::new();
        let mut cut = false;
        for comp in path.components() {
            if matches!(comp, Component::Normal(c) if c == "node_modules") {
                cut = true;
                break;
            }
            before_modules.push(comp);
        }
        if cut {
            return Some(before_modules);
        }
        if path.is_dir() {
            return Some(path.to_path_buf());
        }
        if path.is_file() {
            return path.parent().map(Path::to_path_buf);
        }
    }
    None
}

/// Candidate directories to search, best first. The `bool` says whether a
/// folder-name fallback is acceptable for that candidate.
fn candidate_dirs(process: &ProcessInfo, home: Option<&Path>) -> Vec<(PathBuf, bool)> {
    let mut out = Vec::new();
    let useful_cwd = process
        .cwd
        .as_ref()
        .filter(|c| !is_root(c) && Some(c.as_path()) != home);
    if let Some(cwd) = useful_cwd {
        out.push((cwd.clone(), true));
    }
    if let Some(dir) = dir_from_command_line(&process.cmd) {
        if !is_root(&dir) && Some(dir.as_path()) != home {
            out.push((dir, true));
        }
    }
    // Last resort: the executable's folder (e.g. `target/debug/app`). Only
    // accepted if a manifest is found, because `/usr/local/bin` or
    // `C:\Program Files\nodejs` would make useless folder names.
    if let Some(parent) = process.exe.as_ref().and_then(|e| e.parent()) {
        out.push((parent.to_path_buf(), false));
    }
    // Skipping system and app-bundle locations avoids walking up through
    // `/Applications/…/Contents/Frameworks` for every desktop app.
    out.retain(|(dir, _)| !is_system_dir(dir));
    out
}

pub struct ProjectDetector {
    home: Option<PathBuf>,
    cache: Mutex<HashMap<(PathBuf, Hints), Option<Project>>>,
}

impl Default for ProjectDetector {
    fn default() -> Self {
        Self::new()
    }
}

impl ProjectDetector {
    pub fn new() -> Self {
        Self::with_home(dirs::home_dir())
    }

    pub fn with_home(home: Option<PathBuf>) -> Self {
        Self {
            home,
            cache: Mutex::new(HashMap::new()),
        }
    }

    pub fn detect(&self, process: &ProcessInfo) -> Option<Project> {
        let hints = Hints::for_process(process);
        for (dir, allow_fallback) in candidate_dirs(process, self.home.as_deref()) {
            if let Some(mut found) = self.find_manifest(&dir, hints) {
                // `ssh` started from a Next.js folder is not a Next.js server:
                // keep the project, drop a framework the process can't be.
                if let Some(fw) = found.framework {
                    if !framework_fits_process(fw, process) {
                        found.framework = None;
                    }
                }
                return Some(found);
            }
            if allow_fallback {
                return folder_fallback(&dir);
            }
        }
        None
    }

    /// Walk up from `start` looking for a manifest. Each directory's result is
    /// cached, so processes sharing parent folders don't re-read them.
    fn find_manifest(&self, start: &Path, hints: Hints) -> Option<Project> {
        for dir in start.ancestors().take(MAX_LEVELS_UP + 1) {
            if Some(dir) == self.home.as_deref() || is_root(dir) {
                break;
            }
            if let Some(p) = self.inspect_cached(dir, hints) {
                return Some(p);
            }
        }
        None
    }

    fn inspect_cached(&self, dir: &Path, hints: Hints) -> Option<Project> {
        let key = (dir.to_path_buf(), hints);
        if let Ok(cache) = self.cache.lock() {
            if let Some(hit) = cache.get(&key) {
                return hit.clone();
            }
        }
        let found = inspect_dir(dir, hints);
        if let Ok(mut cache) = self.cache.lock() {
            cache.insert(key, found.clone());
        }
        found
    }
}

fn folder_name(dir: &Path) -> Option<String> {
    dir.file_name().map(|n| n.to_string_lossy().into_owned())
}

fn folder_fallback(dir: &Path) -> Option<Project> {
    Some(Project {
        name: folder_name(dir)?,
        framework: None,
        root: dir.to_path_buf(),
    })
}

fn project(dir: &Path, name: Option<String>, framework: Framework) -> Option<Project> {
    let name = name
        .filter(|n| !n.trim().is_empty())
        .or_else(|| folder_name(dir))?;
    Some(Project {
        name,
        framework: Some(framework),
        root: dir.to_path_buf(),
    })
}

/// Look for a manifest in one directory. JS runtimes check `package.json`
/// first; otherwise the more specific manifests (Laravel, Django, Rails) win
/// over a `package.json` that is only there for front-end assets.
fn inspect_dir(dir: &Path, hints: Hints) -> Option<Project> {
    // One directory listing instead of a `stat` per manifest name.
    let names: HashSet<String> = std::fs::read_dir(dir)
        .ok()?
        .flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    let has = |n: &str| names.contains(n);
    let read = |n: &str| {
        if has(n) {
            std::fs::read_to_string(dir.join(n)).ok()
        } else {
            None
        }
    };

    if hints.js && has("package.json") {
        if let Some(p) = from_package_json(dir) {
            return Some(p);
        }
    }
    if has("artisan") && has("composer.json") {
        return project(dir, composer_name(dir), Framework::Laravel);
    }
    if has("manage.py") {
        return project(dir, None, Framework::Django);
    }
    if has("Gemfile") && dir.join("config").join("application.rb").is_file() {
        return project(dir, None, Framework::Rails);
    }
    if !hints.js && has("package.json") {
        if let Some(p) = from_package_json(dir) {
            return Some(p);
        }
    }
    if let Some(text) = read("Cargo.toml") {
        let name = toml::from_str::<toml::Table>(&text)
            .ok()
            .and_then(|t| t.get("package")?.get("name")?.as_str().map(str::to_string));
        return project(dir, name, Framework::Rust);
    }
    if let Some(text) = read("go.mod") {
        let name = text.lines().find_map(|l| {
            let module = l.trim().strip_prefix("module ")?.trim().trim_matches('"');
            module.rsplit('/').next().map(str::to_string)
        });
        return project(dir, name, Framework::Go);
    }
    if let Some(text) = read("pyproject.toml") {
        let name = toml::from_str::<toml::Table>(&text).ok().and_then(|t| {
            let from_project = t.get("project").and_then(|p| p.get("name"));
            let from_poetry = t
                .get("tool")
                .and_then(|p| p.get("poetry"))
                .and_then(|p| p.get("name"));
            from_project.or(from_poetry)?.as_str().map(str::to_string)
        });
        return project(dir, name, Framework::Python);
    }
    if has("Gemfile") {
        return project(dir, None, Framework::Ruby);
    }
    if has("composer.json") {
        return project(dir, composer_name(dir), Framework::Php);
    }
    let csproj = names
        .iter()
        .find(|n| n.to_ascii_lowercase().ends_with(".csproj"))?;
    let stem = Path::new(csproj)
        .file_stem()
        .map(|s| s.to_string_lossy().into_owned());
    project(dir, stem, Framework::DotNet)
}

fn composer_name(dir: &Path) -> Option<String> {
    let text = std::fs::read_to_string(dir.join("composer.json")).ok()?;
    let v: serde_json::Value = serde_json::from_str(&text).ok()?;
    let full = v.get("name")?.as_str()?;
    full.rsplit('/').next().map(str::to_string)
}

fn from_package_json(dir: &Path) -> Option<Project> {
    let text = std::fs::read_to_string(dir.join("package.json")).ok()?;
    let v: serde_json::Value = serde_json::from_str(&text).ok()?;
    let name = v.get("name").and_then(|n| n.as_str()).map(str::to_string);
    let has = |dep: &str| {
        ["dependencies", "devDependencies"].iter().any(|k| {
            v.get(k)
                .and_then(|d| d.as_object())
                .is_some_and(|d| d.contains_key(dep))
        })
    };
    let has_prefix = |prefix: &str| {
        ["dependencies", "devDependencies"].iter().any(|k| {
            v.get(k)
                .and_then(|d| d.as_object())
                .is_some_and(|d| d.keys().any(|key| key.starts_with(prefix)))
        })
    };
    // Meta-frameworks first: Nuxt, Astro, SvelteKit and Remix also depend on Vite.
    let framework = if has("next") {
        Framework::NextJs
    } else if has("nuxt") {
        Framework::Nuxt
    } else if has_prefix("@remix-run/") {
        Framework::Remix
    } else if has("astro") {
        Framework::Astro
    } else if has("@sveltejs/kit") {
        Framework::SvelteKit
    } else if has("@nestjs/core") {
        Framework::NestJs
    } else if has("vite") {
        Framework::Vite
    } else if has("express") {
        Framework::Express
    } else {
        Framework::Node
    };
    project(dir, name, framework)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::sync::atomic::{AtomicU32, Ordering};

    /// A unique scratch directory that is removed on drop.
    struct Scratch(PathBuf);
    impl Scratch {
        fn new() -> Self {
            static N: AtomicU32 = AtomicU32::new(0);
            let dir = std::env::temp_dir().join(format!(
                "strayport-test-{}-{}",
                std::process::id(),
                N.fetch_add(1, Ordering::SeqCst)
            ));
            fs::create_dir_all(&dir).unwrap();
            // Canonicalize so macOS /var → /private/var doesn't confuse comparisons.
            Self(dir.canonicalize().unwrap())
        }
        fn write(&self, rel: &str, body: &str) -> PathBuf {
            let p = self.0.join(rel);
            fs::create_dir_all(p.parent().unwrap()).unwrap();
            fs::write(&p, body).unwrap();
            p
        }
    }
    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn node_in(cwd: PathBuf) -> ProcessInfo {
        ProcessInfo {
            pid: 1,
            name: "node".into(),
            cwd: Some(cwd),
            accessible: true,
            ..Default::default()
        }
    }

    #[test]
    fn detects_next_from_package_json() {
        let s = Scratch::new();
        s.write(
            "school-system/package.json",
            r#"{"name":"school-system","dependencies":{"next":"15","react":"19"}}"#,
        );
        let d = ProjectDetector::with_home(None);
        let p = d.detect(&node_in(s.0.join("school-system"))).unwrap();
        assert_eq!(p.name, "school-system");
        assert_eq!(p.framework, Some(Framework::NextJs));
    }

    #[test]
    fn meta_frameworks_beat_vite() {
        let s = Scratch::new();
        s.write(
            "a/package.json",
            r#"{"name":"a","devDependencies":{"vite":"6","@sveltejs/kit":"2"}}"#,
        );
        let d = ProjectDetector::with_home(None);
        let p = d.detect(&node_in(s.0.join("a"))).unwrap();
        assert_eq!(p.framework, Some(Framework::SvelteKit));
    }

    #[test]
    fn walks_up_from_subdirectory() {
        let s = Scratch::new();
        s.write("api/Cargo.toml", "[package]\nname = \"billing-api\"\n");
        fs::create_dir_all(s.0.join("api/src/bin")).unwrap();
        let d = ProjectDetector::with_home(None);
        let mut proc_ = node_in(s.0.join("api/src/bin"));
        proc_.name = "billing".into();
        let p = d.detect(&proc_).unwrap();
        assert_eq!(p.name, "billing-api");
        assert_eq!(p.framework, Some(Framework::Rust));
        assert_eq!(p.root, s.0.join("api"));
    }

    #[test]
    fn stops_at_home() {
        let s = Scratch::new();
        // A manifest *in* home must not be picked up.
        s.write("package.json", r#"{"name":"home-junk"}"#);
        fs::create_dir_all(s.0.join("Projects/plain")).unwrap();
        let d = ProjectDetector::with_home(Some(s.0.clone()));
        let p = d.detect(&node_in(s.0.join("Projects/plain"))).unwrap();
        assert_eq!(p.name, "plain");
        assert_eq!(p.framework, None);
    }

    #[test]
    fn laravel_beats_package_json_for_php() {
        let s = Scratch::new();
        s.write("shop/artisan", "");
        s.write("shop/composer.json", r#"{"name":"acme/shop"}"#);
        s.write("shop/package.json", r#"{"devDependencies":{"vite":"6"}}"#);
        let d = ProjectDetector::with_home(None);
        let mut proc_ = node_in(s.0.join("shop"));
        proc_.name = "php".into();
        let p = d.detect(&proc_).unwrap();
        assert_eq!(p.framework, Some(Framework::Laravel));
        assert_eq!(p.name, "shop");
        // …but the Vite dev server in the same folder is a Vite project.
        let p = d.detect(&node_in(s.0.join("shop"))).unwrap();
        assert_eq!(p.framework, Some(Framework::Vite));
    }

    #[test]
    fn command_line_cuts_at_node_modules() {
        let s = Scratch::new();
        let script = s.write("shop/node_modules/next/dist/bin/next", "");
        s.write(
            "shop/package.json",
            r#"{"name":"shop","dependencies":{"next":"15"}}"#,
        );
        let cmd = vec![
            "node".to_string(),
            script.to_string_lossy().into_owned(),
            "dev".into(),
        ];
        assert_eq!(dir_from_command_line(&cmd), Some(s.0.join("shop")));

        // No cwd (as on Windows): detection uses the command line.
        let proc_ = ProcessInfo {
            pid: 1,
            name: "node.exe".into(),
            cmd,
            ..Default::default()
        };
        let p = ProjectDetector::with_home(None).detect(&proc_).unwrap();
        assert_eq!(p.name, "shop");
        assert_eq!(p.framework, Some(Framework::NextJs));
    }

    #[test]
    fn exe_folder_needs_a_manifest() {
        let s = Scratch::new();
        let exe = s.write("bin/node", "");
        let proc_ = ProcessInfo {
            pid: 1,
            name: "node".into(),
            exe: Some(exe),
            ..Default::default()
        };
        assert!(ProjectDetector::with_home(None).detect(&proc_).is_none());
    }

    #[test]
    fn framework_dropped_when_process_cannot_be_it() {
        let s = Scratch::new();
        s.write(
            "web/package.json",
            r#"{"name":"web","dependencies":{"next":"15"}}"#,
        );
        let d = ProjectDetector::with_home(None);
        let ssh = ProcessInfo {
            pid: 1,
            name: "ssh".into(),
            exe: Some(PathBuf::from("/usr/bin/ssh")),
            cwd: Some(s.0.join("web")),
            ..Default::default()
        };
        let p = d.detect(&ssh).unwrap();
        assert_eq!(p.name, "web");
        assert_eq!(p.framework, None);
        // The same folder still gives Next.js for node.
        let p = d.detect(&node_in(s.0.join("web"))).unwrap();
        assert_eq!(p.framework, Some(Framework::NextJs));
    }

    #[test]
    fn compiled_binary_keeps_rust_framework() {
        let s = Scratch::new();
        s.write("api/Cargo.toml", "[package]\nname = \"api\"\n");
        let exe = s.write("api/target/debug/api", "");
        let proc_ = ProcessInfo {
            pid: 1,
            name: "api".into(),
            exe: Some(exe),
            cwd: Some(s.0.join("api")),
            ..Default::default()
        };
        let p = ProjectDetector::with_home(None).detect(&proc_).unwrap();
        assert_eq!(p.framework, Some(Framework::Rust));
    }

    #[test]
    fn csproj_detected_for_dotnet_binaries() {
        let s = Scratch::new();
        s.write("Inventory/Inventory.Api.csproj", "<Project/>");
        let d = ProjectDetector::with_home(None);
        let mut app = node_in(s.0.join("Inventory"));
        app.name = "Inventory.Api".into();
        let p = d.detect(&app).unwrap();
        assert_eq!(p.name, "Inventory.Api");
        assert_eq!(p.framework, Some(Framework::DotNet));
        // A node process in the same folder is not a .NET server.
        let p = d.detect(&node_in(s.0.join("Inventory"))).unwrap();
        assert_eq!(p.framework, None);
    }

    #[test]
    fn system_locations_are_never_searched() {
        let app = ProcessInfo {
            pid: 1,
            name: "Code Helper".into(),
            exe: Some(PathBuf::from(
                "/Applications/Visual Studio Code.app/Contents/Frameworks/Code Helper.app/Contents/MacOS/Code Helper",
            )),
            cwd: Some(PathBuf::from("/Applications/Visual Studio Code.app")),
            ..Default::default()
        };
        assert!(ProjectDetector::with_home(None).detect(&app).is_none());
    }

    #[test]
    fn dev_runtime_names() {
        assert!(is_dev_runtime("node"));
        assert!(is_dev_runtime("Python3.12"));
        assert!(is_dev_runtime("dotnet.exe"));
        assert!(!is_dev_runtime("postgres"));
    }
}
