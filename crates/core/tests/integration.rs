//! Real-OS integration tests. Run in CI on macOS and Windows.

use std::io::{BufRead, BufReader};
use std::net::TcpListener;
use std::process::{Command, Stdio};
use std::time::Duration;
use strayport_core::kill::{self, KillOutcome};
use strayport_core::{Config, Scanner};

const HELPER_ENV: &str = "STRAYPORT_TEST_HELPER";

fn assert_found(listener: &TcpListener) {
    let port = listener.local_addr().unwrap().port();
    let scan = Scanner::new(&Config::default()).scan().unwrap();
    let found = scan
        .listeners
        .iter()
        .find(|l| l.port == port)
        .unwrap_or_else(|| panic!("port {port} not found in scan"));
    assert!(
        found.processes.iter().any(|p| p.pid == std::process::id()),
        "port {port} found but not attributed to our pid: {:?}",
        found.processes
    );
    let me = found
        .processes
        .iter()
        .find(|p| p.pid == std::process::id())
        .unwrap();
    assert!(me.owned_by_current_user);
    assert!(me.accessible);
    assert!(found
        .addresses
        .contains(&listener.local_addr().unwrap().ip()));
}

#[test]
fn finds_own_ipv4_listener() {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    assert_found(&l);
}

#[test]
fn finds_own_ipv6_listener() {
    let Ok(l) = TcpListener::bind("[::1]:0") else {
        eprintln!("IPv6 loopback unavailable; skipping");
        return;
    };
    assert_found(&l);
}

/// Not a real test: when spawned with HELPER_ENV set, this becomes a child
/// process that listens on a port until it's killed.
#[test]
fn helper_listener() {
    if std::env::var_os(HELPER_ENV).is_none() {
        return;
    }
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    println!("PORT={}", l.local_addr().unwrap().port());
    std::io::Write::flush(&mut std::io::stdout()).unwrap();
    loop {
        std::thread::sleep(Duration::from_secs(60));
    }
}

#[test]
fn kills_a_listening_child_and_frees_the_port() {
    let mut child = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "helper_listener",
            "--nocapture",
            "--test-threads=1",
        ])
        .env(HELPER_ENV, "1")
        .env("TERM_PROGRAM", "iTerm.app")
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let child_pid = child.id();
    let stdout = child.stdout.take().unwrap();
    // Read the port on a thread so a broken helper fails the test instead of
    // hanging CI.
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let port = BufReader::new(stdout)
            .lines()
            .map_while(Result::ok)
            .find_map(|line| {
                // The harness may print `test helper_listener ... ` on the same line.
                let (_, rest) = line.split_once("PORT=")?;
                rest.trim().parse::<u16>().ok()
            });
        let _ = tx.send(port);
    });
    let port = match rx.recv_timeout(Duration::from_secs(30)) {
        Ok(Some(port)) => port,
        _ => {
            let _ = child.kill();
            panic!("helper did not report a port");
        }
    };
    // Reap the child as soon as it exits so it doesn't linger as a zombie.
    let reaper = std::thread::spawn(move || child.wait());

    let scanner = Scanner::new(&Config::default());
    let scan = scanner.scan().unwrap();
    let l = scan
        .listeners
        .iter()
        .find(|l| l.port == port)
        .expect("child's port not found");
    assert_eq!(l.primary().unwrap().pid, child_pid);
    // The launch environment is read from the other process, so the app that
    // started it can be named even after that app has gone.
    assert_eq!(
        l.primary()
            .unwrap()
            .launch_env
            .get("TERM_PROGRAM")
            .map(String::as_str),
        Some("iTerm.app"),
        "{:?}",
        l.primary().unwrap().launch_env
    );
    assert!(l.origin.is_some(), "no origin for the helper");

    let plan = kill::plan(&scan, &[port], false, false);
    assert_eq!(plan.targets.len(), 1, "refused: {:?}", plan.refused);
    let results = kill::execute(scanner.source(), &plan, Duration::from_secs(2));
    assert!(
        matches!(
            results[0].outcome,
            KillOutcome::Terminated | KillOutcome::Forced
        ),
        "{results:?}"
    );

    let after = scanner.scan().unwrap();
    assert!(kill::still_listening(&after, &[port]).is_empty());
    reaper.join().unwrap().unwrap();
}

#[test]
fn counts_inbound_connections_only() {
    use strayport_core::sys::{NativeSource, ProcessSource};
    let source = NativeSource::new();
    let me = std::process::id();
    let server = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = server.local_addr().unwrap().port();
    assert_eq!(source.inbound_connections(me, &[port]), Some(0));

    // A client connects: one inbound connection on `port`. (The client side
    // of the same connection is outbound and must not be counted.)
    let client = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
    let (accepted, _) = server.accept().unwrap();
    let mut seen = None;
    for _ in 0..20 {
        seen = source.inbound_connections(me, &[port]);
        if seen == Some(1) {
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    assert_eq!(seen, Some(1));
    drop(client);
    drop(accepted);
}

#[test]
fn process_table_includes_us_and_our_parent() {
    use strayport_core::sys::{NativeSource, ProcessSource};
    let table = NativeSource::new().process_table();
    let me = table
        .iter()
        .find(|p| p.pid == std::process::id())
        .expect("own process missing from table");
    assert!(me.owned_by_current_user);
    let parent = me.parent_pid.expect("no parent pid");
    assert!(
        table.iter().any(|p| p.pid == parent),
        "parent {parent} missing"
    );
}
