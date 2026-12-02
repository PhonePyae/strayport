//! `strayport`: CLI + TUI front-end. All logic lives in `strayport-core`.

mod demo;
mod output;
mod tui;

use anyhow::{bail, Context, Result};
use clap::{Parser, Subcommand};
use std::io::{BufRead, IsTerminal, Write};
use std::time::{Duration, Instant};
use strayport_core::display::{now_secs, parse_duration};
use strayport_core::kill::{self, KillOutcome, KillPlan, Role};
use strayport_core::protect::Os;
use strayport_core::stale::StaleTracker;
use strayport_core::sys::ProcessSource;
use strayport_core::{update, Config, Scan, Scanner};

use output::Style;

#[derive(Parser)]
#[command(
    name = "strayport",
    version,
    about = "Find the dev servers you forgot about.",
    long_about = "Find the dev servers you forgot about.\n\nRun without a command to open the interactive TUI."
)]
struct Cli {
    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Subcommand)]
enum Command {
    /// List listening ports and the projects that own them
    List {
        /// Print JSON (same shape the desktop app uses)
        #[arg(long)]
        json: bool,
        /// Include system services and other users' processes
        #[arg(long)]
        all: bool,
    },
    /// Show details for one port
    Who {
        port: u16,
        #[arg(long)]
        json: bool,
    },
    /// Stop the processes listening on the given ports
    Kill {
        #[arg(required = true)]
        ports: Vec<u16>,
        /// Allow processes protected in config (you will still type the port to
        /// confirm). macOS and Windows services are never stopped
        #[arg(long)]
        force: bool,
        /// Don't ask for confirmation (protected processes still need the typed port)
        #[arg(short, long)]
        yes: bool,
        /// Show what would be stopped, then exit
        #[arg(long)]
        dry_run: bool,
        /// Also stop child processes and the launcher that started it (npm run dev, nodemon…)
        #[arg(long)]
        tree: bool,
    },
    /// Find dev servers you forgot about: orphaned, or idle for a long time
    Stale {
        /// Stop them (with their process trees) after confirming
        #[arg(long)]
        kill: bool,
        /// Idle threshold, e.g. 2h, 90m, 1d (default from config, else 2h)
        #[arg(long, value_name = "DURATION")]
        older_than: Option<String>,
        #[arg(long)]
        json: bool,
        /// Don't ask for confirmation when used with --kill
        #[arg(short, long)]
        yes: bool,
        /// With --kill: show what would be stopped, then exit
        #[arg(long)]
        dry_run: bool,
    },
    /// Show this version and check GitHub for a newer release
    Update {
        #[arg(long)]
        json: bool,
    },
    /// Time scans, for reproducible benchmark numbers
    Bench {
        /// Number of timed scans
        #[arg(long, default_value_t = 200)]
        runs: usize,
    },
}

fn cmd_update(json: bool) -> Result<()> {
    let latest = update::latest(true);
    if json {
        let info = serde_json::json!({
            "current": update::CURRENT,
            "latest": latest,
            "update_available": latest.as_deref().is_some_and(|l| update::is_newer(l, update::CURRENT)),
        });
        println!("{}", serde_json::to_string_pretty(&info)?);
        return Ok(());
    }
    let style = Style::detect();
    println!("Strayport {}", update::CURRENT);
    match latest {
        None => println!(
            "{}",
            style.dim(&format!(
                "Couldn't reach GitHub to check for updates. Releases: {}",
                update::RELEASES_URL
            ))
        ),
        Some(l) if update::is_newer(&l, update::CURRENT) => {
            let exe = std::env::current_exe()
                .ok()
                .map(|e| std::fs::canonicalize(&e).unwrap_or(e));
            println!("{}", style.yellow(&format!("Version {l} is available.")));
            println!("Update: {}", update::how_to_update(exe.as_deref()));
        }
        Some(_) => println!("{}", style.green("You're on the latest version.")),
    }
    Ok(())
}

fn main() {
    if let Err(e) = run() {
        eprintln!("strayport: {e:#}");
        std::process::exit(1);
    }
}

fn run() -> Result<()> {
    let cli = Cli::parse();
    let config = Config::load().context("loading config")?;
    match cli.command {
        None => tui::run(config),
        Some(Command::List { json, all }) => cmd_list(&config, json, all),
        Some(Command::Who { port, json }) => cmd_who(&config, port, json),
        Some(Command::Kill {
            ports,
            force,
            yes,
            dry_run,
            tree,
        }) => cmd_kill(&config, &ports, force, KillFlags { yes, dry_run, tree }),
        Some(Command::Stale {
            kill,
            older_than,
            json,
            yes,
            dry_run,
        }) => cmd_stale(
            &config,
            kill,
            older_than.as_deref(),
            json,
            KillFlags {
                yes,
                dry_run,
                tree: true,
            },
        ),
        Some(Command::Update { json }) => cmd_update(json),
        Some(Command::Bench { runs }) => cmd_bench(&config, runs),
    }
}

fn cmd_list(config: &Config, json: bool, all: bool) -> Result<()> {
    let scan = demo::filter(Scanner::new(config).scan()?);
    let shown: Vec<_> = scan
        .listeners
        .iter()
        .filter(|l| all || !l.is_system())
        .collect();
    if json {
        let out = Scan {
            listeners: shown.into_iter().cloned().collect(),
            ..scan
        };
        println!("{}", serde_json::to_string_pretty(&out)?);
    } else {
        let hidden = scan.listeners.len() - shown.len();
        output::print_list(&shown, hidden, scan.duration_us, &Style::detect());
    }
    Ok(())
}

fn cmd_who(config: &Config, port: u16, json: bool) -> Result<()> {
    let scan = demo::filter(Scanner::new(config).scan()?);
    let Some(l) = scan.listeners.iter().find(|l| l.port == port) else {
        if json {
            println!("null");
        }
        bail!("nothing is listening on port {port}");
    };
    if json {
        println!("{}", serde_json::to_string_pretty(l)?);
    } else {
        output::print_who(l, &Style::detect());
    }
    Ok(())
}

fn prompt(question: &str) -> Result<String> {
    print!("{question}");
    std::io::stdout().flush()?;
    let mut line = String::new();
    std::io::stdin().lock().read_line(&mut line)?;
    Ok(line.trim().to_string())
}

#[derive(Clone, Copy)]
struct KillFlags {
    yes: bool,
    dry_run: bool,
    tree: bool,
}

fn cmd_kill(config: &Config, ports: &[u16], force: bool, flags: KillFlags) -> Result<()> {
    let scanner = Scanner::new(config);
    let scan = scanner.scan()?;
    let plan = kill::plan(&scan, ports, force, scanner.source().is_elevated());
    run_plan(config, &scanner, plan, flags)
}

fn cmd_stale(
    config: &Config,
    do_kill: bool,
    older_than: Option<&str>,
    json: bool,
    flags: KillFlags,
) -> Result<()> {
    let older = match older_than {
        Some(text) => parse_duration(text)
            .with_context(|| format!("--older-than {text:?} is not a duration like 2h or 90m"))?,
        None => config.stale.older_than_secs(),
    };
    let scanner = Scanner::new(config);
    let scan = demo::filter(scanner.scan()?);
    // The idle check needs more than one look; sample for about 2 seconds.
    let mut tracker = StaleTracker::new();
    for i in 0..STALE_SAMPLES {
        if i > 0 {
            std::thread::sleep(STALE_SAMPLE_GAP);
        }
        tracker.sample(scanner.source(), &scan);
    }
    let report = tracker.evaluate(scanner.source(), &scan, older, Os::current(), now_secs());

    if json {
        println!("{}", serde_json::to_string_pretty(&report)?);
        if !do_kill {
            return Ok(());
        }
    } else {
        let check = STALE_SAMPLE_GAP.as_secs_f64() * (STALE_SAMPLES - 1) as f64;
        output::print_stale(&report, older, check.round() as u64, &Style::detect());
    }
    if !do_kill || report.servers.is_empty() {
        return Ok(());
    }
    println!();
    let plan = kill::plan(
        &scan,
        &report.ports(),
        false,
        scanner.source().is_elevated(),
    );
    run_plan(config, &scanner, plan, flags)
}

const STALE_SAMPLES: usize = 5;
const STALE_SAMPLE_GAP: Duration = Duration::from_millis(500);

/// Show the plan, confirm, terminate, then re-scan to check the ports are free.
fn run_plan(config: &Config, scanner: &Scanner, plan: KillPlan, flags: KillFlags) -> Result<()> {
    let style = Style::detect();
    let elevated = scanner.source().is_elevated();
    for r in &plan.refused {
        eprintln!("{} {r}", style.yellow("skip"));
    }
    if plan.targets.is_empty() {
        bail!("nothing to stop");
    }
    let tree = kill::expand_tree(&plan, scanner.source(), elevated);
    let extra_launchers: Vec<_> = tree
        .targets
        .iter()
        .filter(|t| t.role == Role::Launcher)
        .collect();
    let plan = if flags.tree { tree.clone() } else { plan };

    let verb = if cfg!(target_os = "windows") {
        "terminate"
    } else {
        "stop"
    };
    println!("{}", style.bold(&format!("Will {verb}:")));
    for t in &plan.targets {
        let what = format!("{} (pid {})", t.name, t.pid);
        match t.role {
            Role::Listener => {
                let ports = t
                    .ports
                    .iter()
                    .map(|p| format!(":{p}"))
                    .collect::<Vec<_>>()
                    .join(" ");
                let project = t
                    .project
                    .as_ref()
                    .map(|p| format!(" · {p}"))
                    .unwrap_or_default();
                let warn = if t.needs_typed_confirmation {
                    style.yellow(" (protected)")
                } else {
                    String::new()
                };
                println!("  {ports}  {what}{project}{warn}");
            }
            Role::Child => println!("  {}", style.dim(&format!("{what} · child process"))),
            Role::Launcher => println!("  {}", style.dim(&format!("{what} · started it"))),
        }
    }
    if !flags.tree && !extra_launchers.is_empty() {
        let names = extra_launchers
            .iter()
            .map(|t| format!("{} (pid {})", t.name, t.pid))
            .collect::<Vec<_>>()
            .join(", ");
        println!(
            "{}",
            style.dim(&format!(
                "note: started by {names}, which may restart it. Add --tree to stop those too."
            ))
        );
    }
    if flags.dry_run {
        println!("{}", style.dim("dry run: nothing was stopped"));
        return Ok(());
    }

    let interactive = std::io::stdin().is_terminal();
    let typed = plan.ports_needing_typed_confirmation();
    if !typed.is_empty() {
        if !interactive {
            bail!("protected processes need the port typed at an interactive prompt");
        }
        for port in typed {
            let answer = prompt(&format!(
                "Port {port} is protected in your config. Type {port} to confirm: "
            ))?;
            if answer != port.to_string() {
                bail!("confirmation did not match; nothing was stopped");
            }
        }
    } else if !flags.yes {
        if !interactive {
            bail!("refusing to stop processes without confirmation; pass --yes");
        }
        let answer = prompt("Proceed? [y/N] ")?;
        if !matches!(answer.as_str(), "y" | "Y" | "yes") {
            println!("Cancelled.");
            return Ok(());
        }
    }

    let grace = Duration::from_millis(config.kill.grace_period_ms);
    let results = kill::execute(scanner.source(), &plan, grace);
    let mut ok = true;
    for r in &results {
        let msg = match r.outcome {
            KillOutcome::Terminated => style.green("stopped"),
            KillOutcome::Forced => style.green("killed"),
            KillOutcome::AlreadyGone => style.dim("already gone"),
            KillOutcome::PermissionDenied => {
                ok = false;
                style.red("permission denied")
            }
            KillOutcome::StillRunning => {
                ok = false;
                style.red("still running")
            }
        };
        println!("  {} (pid {}): {msg}", r.name, r.pid);
    }

    // Re-scan and confirm the ports are free.
    let wanted: Vec<u16> = plan
        .targets
        .iter()
        .flat_map(|t| t.ports.iter().copied())
        .collect();
    let after = scanner.scan()?;
    let busy = kill::still_listening(&after, &wanted);
    for p in &wanted {
        if busy.contains(p) {
            ok = false;
            let who = after
                .listeners
                .iter()
                .find(|l| l.port == *p)
                .and_then(|l| l.primary())
                .map(|pr| format!("{} (pid {})", pr.name, pr.pid))
                .unwrap_or_default();
            println!("{} port {p} is still in use by {who}", style.red("✗"));
        } else {
            println!("{} port {p} is free", style.green("✓"));
        }
    }
    if !ok {
        std::process::exit(1);
    }
    Ok(())
}

fn cmd_bench(config: &Config, runs: usize) -> Result<()> {
    let runs = runs.max(1);
    let scanner = Scanner::new(config);

    let cold = Instant::now();
    let first = scanner.scan()?;
    let cold = cold.elapsed();

    let time = |f: &dyn Fn() -> Result<()>| -> Result<Vec<f64>> {
        let mut v = Vec::with_capacity(runs);
        for _ in 0..runs {
            let t = Instant::now();
            f()?;
            v.push(t.elapsed().as_secs_f64() * 1000.0);
        }
        v.sort_by(|a, b| a.total_cmp(b));
        Ok(v)
    };
    let sockets = time(&|| {
        scanner.source().listening_sockets()?;
        Ok(())
    })?;
    let full = time(&|| {
        scanner.scan()?;
        Ok(())
    })?;

    let stat = |v: &[f64]| {
        let mean = v.iter().sum::<f64>() / v.len() as f64;
        let pct = |q: f64| v[((v.len() - 1) as f64 * q).round() as usize];
        format!(
            "min {:>6.2} ms   median {:>6.2} ms   p95 {:>6.2} ms   mean {:>6.2} ms",
            v[0],
            pct(0.5),
            pct(0.95),
            mean
        )
    };
    println!(
        "strayport {} · {} {} · {} listeners · {} runs",
        env!("CARGO_PKG_VERSION"),
        std::env::consts::OS,
        std::env::consts::ARCH,
        first.listeners.len(),
        runs
    );
    println!(
        "first scan (cold caches): {:.2} ms",
        cold.as_secs_f64() * 1000.0
    );
    println!("socket enumeration:  {}", stat(&sockets));
    println!("full scan:           {}", stat(&full));
    Ok(())
}
