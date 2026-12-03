//! Strayport desktop app: a menu bar (macOS) / system tray (Windows) popover.
//! A thin front-end: every rule lives in `strayport-core`, so it shows the
//! same data as the terminal.

use serde::Serialize;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError, Sender};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use strayport_core::display::{
    self, format_bytes, home_dir, now_secs, parse_duration, ListenerView,
};
use strayport_core::kill::{self, KillPlan, KillResult};
use strayport_core::model::Listener;
use strayport_core::notify::{Notice, NoticeTracker};
use strayport_core::protect::Os;
use strayport_core::stale::{StaleReport, StaleTracker};
use strayport_core::sys::ProcessSource;
use strayport_core::{Config, Scan, Scanner};
use tauri::image::Image;
use tauri::menu::{Menu, MenuItem, PredefinedMenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIcon, TrayIconBuilder, TrayIconEvent};
use tauri::{AppHandle, Emitter, Manager, State, WindowEvent};
use tauri_plugin_autostart::{MacosLauncher, ManagerExt};
use tauri_plugin_notification::NotificationExt;
use tauri_plugin_positioner::{Position, WindowExt};
use tauri_plugin_updater::UpdaterExt;

const VISIBLE_INTERVAL: Duration = Duration::from_secs(2);
const HIDDEN_INTERVAL: Duration = Duration::from_secs(15);
const TRAY_ID: &str = "main";
/// First automatic update check after launch, then how often to repeat it.
const UPDATE_FIRST_CHECK: Duration = Duration::from_secs(20);
const UPDATE_INTERVAL: Duration = Duration::from_secs(6 * 60 * 60);

/// What the popover renders: display-ready views plus the forgotten-server
/// summary. Strings come from `strayport_core::display`, so they match the CLI.
#[derive(Debug, Clone, Serialize)]
struct Snapshot {
    listeners: Vec<ListenerView>,
    forgotten: usize,
    forgotten_memory: String,
    forgotten_ports: Vec<u16>,
    scan_ms: f64,
}

#[derive(Debug, Clone, Serialize)]
struct KillSummary {
    results: Vec<KillResult>,
    refused: Vec<String>,
    still_listening: Vec<u16>,
    freed: Vec<u16>,
}

struct Core {
    scanner: Scanner,
    tracker: Mutex<StaleTracker>,
    notices: Mutex<NoticeTracker>,
    /// Notifications waiting for the scan loop to show them.
    pending: Mutex<Vec<Notice>>,
    config: Mutex<Config>,
    latest: Mutex<Option<(Scan, StaleReport, Snapshot)>>,
    visible: AtomicBool,
    wake: Mutex<Sender<()>>,
}

type Shared = Arc<Core>;

impl Core {
    fn older_than(&self) -> u64 {
        self.config
            .lock()
            .map(|c| c.stale.older_than_secs())
            .unwrap_or(strayport_core::stale::DEFAULT_OLDER_THAN_SECS)
    }

    /// Scan, update the idle samples, queue any notifications this scan
    /// calls for, and build the snapshot.
    fn refresh(&self) -> Result<Snapshot, String> {
        let scan = self.scanner.scan().map_err(|e| e.to_string())?;
        let report = {
            let mut tracker = self.tracker.lock().map_err(|e| e.to_string())?;
            tracker.sample(self.scanner.source(), &scan);
            tracker.evaluate(
                self.scanner.source(),
                &scan,
                self.older_than(),
                Os::current(),
                now_secs(),
            )
        };
        let home = home_dir();
        let notify = self
            .config
            .lock()
            .map(|c| c.notify.clone())
            .unwrap_or_default();
        let notices = self
            .notices
            .lock()
            .map(|mut t| t.update(&scan, &report, &notify, home.as_deref()))
            .unwrap_or_default();
        if let Ok(mut pending) = self.pending.lock() {
            pending.extend(notices);
        }
        let snapshot = Snapshot {
            listeners: display::views(&scan, &report, home.as_deref(), now_secs()),
            forgotten: report.servers.len(),
            forgotten_memory: format_bytes(report.memory_bytes),
            forgotten_ports: report.ports(),
            scan_ms: scan.duration_us as f64 / 1000.0,
        };
        if let Ok(mut latest) = self.latest.lock() {
            *latest = Some((scan, report, snapshot.clone()));
        }
        Ok(snapshot)
    }

    fn wake(&self) {
        if let Ok(tx) = self.wake.lock() {
            let _ = tx.send(());
        }
    }
}

fn tray_label(s: &Snapshot) -> (String, String) {
    let listening = s.listeners.iter().filter(|l| !l.system).count();
    let mut tooltip = format!("Strayport · {listening} listening");
    if s.forgotten > 0 {
        tooltip.push_str(&format!(
            " · {} forgotten ({})",
            s.forgotten, s.forgotten_memory
        ));
    }
    (listening.to_string(), tooltip)
}

fn update_tray(app: &AppHandle, s: &Snapshot) {
    let Some(tray) = app.tray_by_id(TRAY_ID) else {
        return;
    };
    let (count, tooltip) = tray_label(s);
    let _ = tray.set_tooltip(Some(tooltip));
    // macOS shows the count next to the menu bar icon; Windows uses the tooltip.
    #[cfg(target_os = "macos")]
    let _ = tray.set_title(Some(count));
    #[cfg(not(target_os = "macos"))]
    let _ = count;
}

/// Background scanning: every 2 s while the popover is open, every 15 s
/// while hidden. Results go to the UI as `snapshot` events.
fn start_scanning(app: AppHandle, core: Shared, wake: mpsc::Receiver<()>) {
    std::thread::spawn(move || loop {
        match core.refresh() {
            Ok(snapshot) => {
                let notices = core
                    .pending
                    .lock()
                    .map(|mut p| std::mem::take(&mut *p))
                    .unwrap_or_default();
                for n in notices {
                    if let Err(e) = app
                        .notification()
                        .builder()
                        .title(n.title)
                        .body(n.body)
                        .show()
                    {
                        eprintln!("strayport: notification failed: {e}");
                    }
                }
                update_tray(&app, &snapshot);
                let _ = app.emit("snapshot", &snapshot);
            }
            Err(e) => {
                let _ = app.emit("scan-error", e);
            }
        }
        let interval = if core.visible.load(Ordering::Relaxed) {
            VISIBLE_INTERVAL
        } else {
            HIDDEN_INTERVAL
        };
        match wake.recv_timeout(interval) {
            Ok(()) | Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => return,
        }
    });
}

fn show_popover(app: &AppHandle) {
    let Some(win) = app.get_webview_window("main") else {
        return;
    };
    #[cfg(target_os = "macos")]
    let _ = win.move_window(Position::TrayCenter);
    #[cfg(not(target_os = "macos"))]
    let _ = win.move_window(Position::TrayBottomCenter);
    let _ = win.show();
    let _ = win.set_focus();
    if let Some(core) = app.try_state::<Shared>() {
        core.visible.store(true, Ordering::Relaxed);
        core.wake();
    }
}

fn hide_popover(app: &AppHandle) {
    if let Some(win) = app.get_webview_window("main") {
        let _ = win.hide();
    }
    if let Some(core) = app.try_state::<Shared>() {
        core.visible.store(false, Ordering::Relaxed);
    }
}

fn toggle_popover(app: &AppHandle) {
    let visible = app
        .get_webview_window("main")
        .and_then(|w| w.is_visible().ok())
        .unwrap_or(false);
    if visible {
        hide_popover(app);
    } else {
        show_popover(app);
    }
}

fn build_tray(app: &AppHandle) -> tauri::Result<TrayIcon> {
    let open = MenuItem::with_id(app, "open", "Open Strayport", true, None::<&str>)?;
    let quit = MenuItem::with_id(app, "quit", "Quit Strayport", true, None::<&str>)?;
    let menu = Menu::with_items(app, &[&open, &PredefinedMenuItem::separator(app)?, &quit])?;

    // macOS: a monochrome template the menu bar tints for light/dark.
    #[cfg(target_os = "macos")]
    let builder = TrayIconBuilder::with_id(TRAY_ID).icon_templated(Image::from_bytes(
        include_bytes!("../icons/tray-template.png"),
    )?);
    #[cfg(not(target_os = "macos"))]
    let builder = TrayIconBuilder::with_id(TRAY_ID)
        .icon(Image::from_bytes(include_bytes!("../icons/32x32.png"))?);

    builder
        .tooltip("Strayport")
        .menu(&menu)
        .show_menu_on_left_click(false)
        .on_menu_event(|app, event| match event.id.as_ref() {
            "open" => show_popover(app),
            "quit" => app.exit(0),
            _ => {}
        })
        .on_tray_icon_event(|tray, event| {
            tauri_plugin_positioner::on_tray_event(tray.app_handle(), &event);
            if let TrayIconEvent::Click {
                button: MouseButton::Left,
                button_state: MouseButtonState::Up,
                ..
            } = event
            {
                toggle_popover(tray.app_handle());
            }
        })
        .build(app)
}

// ---- Commands (mirror the CLI) -------------------------------------------

/// Display-ready data for the popover (latest scan, or a fresh one).
#[tauri::command]
fn snapshot(core: State<'_, Shared>) -> Result<Snapshot, String> {
    if let Ok(latest) = core.latest.lock() {
        if let Some((_, _, s)) = latest.as_ref() {
            return Ok(s.clone());
        }
    }
    core.refresh()
}

/// Same shape as `strayport list --json`.
#[tauri::command]
fn list_listeners(core: State<'_, Shared>) -> Result<Scan, String> {
    core.scanner.scan().map_err(|e| e.to_string())
}

/// Same shape as `strayport who <port> --json`.
#[tauri::command]
fn who(core: State<'_, Shared>, port: u16) -> Result<Option<Listener>, String> {
    let scan = core.scanner.scan().map_err(|e| e.to_string())?;
    Ok(scan.listeners.into_iter().find(|l| l.port == port))
}

/// Same shape as `strayport stale --json`.
#[tauri::command]
fn stale(core: State<'_, Shared>) -> Result<StaleReport, String> {
    core.refresh()?;
    let latest = core.latest.lock().map_err(|e| e.to_string())?;
    Ok(latest
        .as_ref()
        .map(|(_, r, _)| r.clone())
        .unwrap_or_default())
}

fn build_plan(core: &Core, ports: &[u16], tree: bool) -> Result<KillPlan, String> {
    let scan = core.scanner.scan().map_err(|e| e.to_string())?;
    let elevated = core.scanner.source().is_elevated();
    // `force` here only lets protected processes into the plan; `kill`
    // still refuses them unless the user typed the port.
    let plan = kill::plan(&scan, ports, true, elevated);
    Ok(if tree {
        kill::expand_tree(&plan, core.scanner.source(), elevated)
    } else {
        plan
    })
}

/// What `kill` would stop, for the confirmation UI.
#[tauri::command]
fn preview_kill(core: State<'_, Shared>, ports: Vec<u16>, tree: bool) -> Result<KillPlan, String> {
    build_plan(&core, &ports, tree)
}

/// Stop the processes on `ports`. Protected ports must be listed in
/// `confirmed_ports` (the user typed them), matching `--force` + typing the
/// port on the command line.
#[tauri::command]
fn kill(
    app: AppHandle,
    core: State<'_, Shared>,
    ports: Vec<u16>,
    tree: bool,
    confirmed_ports: Vec<u16>,
) -> Result<KillSummary, String> {
    let plan = build_plan(&core, &ports, tree)?;
    let unconfirmed: Vec<u16> = plan
        .ports_needing_typed_confirmation()
        .into_iter()
        .filter(|p| !confirmed_ports.contains(p))
        .collect();
    if !unconfirmed.is_empty() {
        return Err(format!(
            "type the port number to stop a protected process: {unconfirmed:?}"
        ));
    }
    if plan.targets.is_empty() {
        let why = plan
            .refused
            .first()
            .map(|r| r.to_string())
            .unwrap_or_else(|| "nothing to stop".into());
        return Err(why);
    }
    let grace = core
        .config
        .lock()
        .map(|c| Duration::from_millis(c.kill.grace_period_ms))
        .unwrap_or(Duration::from_secs(2));
    let results = kill::execute(core.scanner.source(), &plan, grace);

    // Re-scan to confirm the ports are free, and push the new state.
    let wanted: Vec<u16> = plan
        .targets
        .iter()
        .flat_map(|t| t.ports.iter().copied())
        .collect();
    let snapshot = core.refresh()?;
    let still_listening: Vec<u16> = wanted
        .iter()
        .copied()
        .filter(|p| snapshot.listeners.iter().any(|l| l.port == *p))
        .collect();
    update_tray(&app, &snapshot);
    let _ = app.emit("snapshot", &snapshot);
    Ok(KillSummary {
        results,
        refused: plan.refused.iter().map(|r| r.to_string()).collect(),
        freed: wanted
            .iter()
            .copied()
            .filter(|p| !still_listening.contains(p))
            .collect(),
        still_listening,
    })
}

/// The shared config file (same one the CLI reads).
#[tauri::command]
fn get_config(core: State<'_, Shared>) -> Result<Config, String> {
    core.config
        .lock()
        .map(|c| c.clone())
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn set_config(core: State<'_, Shared>, config: Config) -> Result<(), String> {
    if parse_duration(&config.stale.older_than).is_none() {
        return Err(format!(
            "{:?} is not a duration like 2h or 90m",
            config.stale.older_than
        ));
    }
    config.save().map_err(|e| e.to_string())?;
    if let Ok(mut c) = core.config.lock() {
        *c = config;
    }
    core.wake();
    Ok(())
}

/// A newer release than the running app.
#[derive(Debug, Clone, Serialize)]
struct UpdateAvailable {
    version: String,
    notes: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
struct Progress {
    downloaded: u64,
    total: Option<u64>,
}

/// The running app's version, shown in the footer and settings.
#[tauri::command]
fn app_version(app: AppHandle) -> String {
    app.package_info().version.to_string()
}

async fn find_update(app: &AppHandle) -> Result<Option<tauri_plugin_updater::Update>, String> {
    let updater = app.updater().map_err(|e| e.to_string())?;
    updater.check().await.map_err(|e| e.to_string())
}

/// Look for a newer release (the signed `latest.json` on GitHub Releases).
#[tauri::command]
async fn check_update(app: AppHandle) -> Result<Option<UpdateAvailable>, String> {
    Ok(find_update(&app).await?.map(|u| UpdateAvailable {
        version: u.version.clone(),
        notes: u.body.clone(),
    }))
}

/// Download, verify (signature) and install the update. The new version
/// runs after `restart_app`. On Windows the installer closes the app itself.
#[tauri::command]
async fn install_update(app: AppHandle) -> Result<String, String> {
    let update = find_update(&app)
        .await?
        .ok_or_else(|| "Strayport is already up to date".to_string())?;
    let version = update.version.clone();
    let mut downloaded: u64 = 0;
    let progress = app.clone();
    update
        .download_and_install(
            move |chunk, total| {
                downloaded += chunk as u64;
                let _ = progress.emit("update-progress", Progress { downloaded, total });
            },
            || {},
        )
        .await
        .map_err(|e| e.to_string())?;
    Ok(version)
}

/// Whether Strayport opens at login (a LaunchAgent on macOS, the Run key on
/// Windows). The OS setting is the source of truth, so it's not in config.
#[tauri::command]
fn get_autostart(app: AppHandle) -> Result<bool, String> {
    app.autolaunch().is_enabled().map_err(|e| e.to_string())
}

#[tauri::command]
fn set_autostart(app: AppHandle, enabled: bool) -> Result<bool, String> {
    let manager = app.autolaunch();
    if enabled {
        manager.enable()
    } else {
        manager.disable()
    }
    .map_err(|e| e.to_string())?;
    manager.is_enabled().map_err(|e| e.to_string())
}

#[tauri::command]
fn restart_app(app: AppHandle) {
    app.restart();
}

/// Quietly check for updates now and then, unless `[update] check = false`.
fn start_update_checks(app: AppHandle, core: Shared) {
    tauri::async_runtime::spawn(async move {
        let mut wait = UPDATE_FIRST_CHECK;
        loop {
            sleep_async(wait).await;
            wait = UPDATE_INTERVAL;
            let enabled = core.config.lock().map(|c| c.update.check).unwrap_or(true);
            if !enabled {
                continue;
            }
            if let Ok(Some(u)) = check_update(app.clone()).await {
                let _ = app.emit("update-available", u);
            }
        }
    });
}

/// Sleep without blocking the async runtime's threads.
async fn sleep_async(d: Duration) {
    let _ = tauri::async_runtime::spawn_blocking(move || std::thread::sleep(d)).await;
}

#[tauri::command]
fn hide(app: AppHandle) {
    hide_popover(&app);
}

#[tauri::command]
fn quit(app: AppHandle) {
    app.exit(0);
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let config = Config::load().unwrap_or_default();
    let (wake_tx, wake_rx) = mpsc::channel();
    let core: Shared = Arc::new(Core {
        scanner: Scanner::new(&config),
        tracker: Mutex::new(StaleTracker::new()),
        notices: Mutex::new(NoticeTracker::new()),
        pending: Mutex::new(Vec::new()),
        config: Mutex::new(config),
        latest: Mutex::new(None),
        visible: AtomicBool::new(false),
        wake: Mutex::new(wake_tx),
    });

    let result = tauri::Builder::default()
        .plugin(tauri_plugin_positioner::init())
        .plugin(tauri_plugin_updater::Builder::new().build())
        .plugin(tauri_plugin_notification::init())
        // Opened at login: start hidden in the menu bar / tray.
        .plugin(tauri_plugin_autostart::init(
            MacosLauncher::LaunchAgent,
            Some(vec!["--hidden"]),
        ))
        .manage(core.clone())
        .invoke_handler(tauri::generate_handler![
            snapshot,
            list_listeners,
            who,
            stale,
            preview_kill,
            kill,
            get_config,
            set_config,
            hide,
            quit,
            app_version,
            check_update,
            install_update,
            restart_app,
            get_autostart,
            set_autostart
        ])
        .setup(move |app| {
            // Menu bar app: no Dock icon.
            #[cfg(target_os = "macos")]
            app.set_activation_policy(tauri::ActivationPolicy::Accessory);
            build_tray(app.handle())?;
            start_scanning(app.handle().clone(), core.clone(), wake_rx);
            start_update_checks(app.handle().clone(), core.clone());
            // Open once on launch so people see where the app lives. Launch
            // at login will pass --hidden.
            if !std::env::args().any(|a| a == "--hidden") {
                let handle = app.handle().clone();
                std::thread::spawn(move || {
                    // Give the tray icon a moment to get its screen position.
                    std::thread::sleep(Duration::from_millis(600));
                    let h = handle.clone();
                    let _ = handle.run_on_main_thread(move || show_popover(&h));
                });
            }
            Ok(())
        })
        .on_window_event(|window, event| {
            // Behave like a popover: hide when it loses focus, and never quit
            // when the window is closed.
            match event {
                WindowEvent::Focused(false) => hide_popover(window.app_handle()),
                WindowEvent::CloseRequested { api, .. } => {
                    api.prevent_close();
                    hide_popover(window.app_handle());
                }
                _ => {}
            }
        })
        .run(tauri::generate_context!());
    if let Err(e) = result {
        eprintln!("strayport desktop: {e}");
        std::process::exit(1);
    }
}
