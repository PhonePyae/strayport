<p align="center">
  <picture>
    <source media="(prefers-color-scheme: light)" srcset=".github/assets/logo-light.png">
    <img src=".github/assets/logo.png" width="112" alt="">
  </picture>
</p>

<h1 align="center">Strayport</h1>

<p align="center">
  Find the dev servers you forgot about.
</p>

<p align="center">
  <a href="https://github.com/PhonePyae/strayport/actions/workflows/ci.yml"><img src="https://github.com/PhonePyae/strayport/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="#install"><img src="https://img.shields.io/badge/platform-macOS%20%7C%20Windows-1b2140" alt="macOS and Windows"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-ffa83a" alt="MIT license"></a>
</p>

<p align="center">
  <img src=".github/assets/tui.png" width="880" alt="Strayport's interactive view listing local dev servers by project">
</p>

Strayport shows every port that's listening on your machine, which project it belongs to, and lets you shut it down with one key. Instead of `node 48213` you see `school-system (Next.js) · ~/Projects/school-system · up 2h`.

It's a single 1.2 MB binary for macOS and Windows. It reads sockets straight from the OS, so a full scan takes a couple of milliseconds.

## Install

| Platform | Download |
| --- | --- |
| macOS (Apple Silicon and Intel) | [strayport-macos-universal.tar.gz](https://github.com/PhonePyae/strayport/releases/latest/download/strayport-macos-universal.tar.gz) |
| Windows x64 | [strayport-windows-x64.zip](https://github.com/PhonePyae/strayport/releases/latest/download/strayport-windows-x64.zip) |
| Windows ARM64 | [strayport-windows-arm64.zip](https://github.com/PhonePyae/strayport/releases/latest/download/strayport-windows-arm64.zip) |

All versions and checksums are on the [releases page](https://github.com/PhonePyae/strayport/releases).

**macOS:** install from the terminal in one step:

```sh
sudo mkdir -p /usr/local/bin
curl -fsSL https://github.com/PhonePyae/strayport/releases/latest/download/strayport-macos-universal.tar.gz | sudo tar -xz -C /usr/local/bin strayport
```

If you downloaded the file in a browser instead and macOS says it can't verify the developer, run `xattr -d com.apple.quarantine strayport` once. Builds aren't signed yet.

**Windows:** unzip, then move `strayport.exe` to a folder on your `PATH`. If SmartScreen warns about an unrecognized app, choose **More info → Run anyway**. Builds aren't signed yet.

**With Cargo** (Rust 1.88 or newer):

```sh
cargo install --git https://github.com/PhonePyae/strayport strayport-cli
```

Homebrew (`brew install PhonePyae/tap/strayport`), Scoop and winget packages are planned.

## Usage

<img src=".github/assets/cli.png" width="820" alt="strayport list and strayport kill in a terminal">

| Command | |
| --- | --- |
| `strayport` | Open the interactive view |
| `strayport list` | Listening ports and their projects. Add `--all` for system services, `--json` for scripts |
| `strayport who 3000` | Everything about one port: command, folder, memory, uptime |
| `strayport kill 3000 5173` | Stop what's on those ports, then check they're free |
| `strayport kill 3000 --dry-run` | Show what would be stopped |
| `strayport bench` | Time scans on your machine |

## Interactive view

<img src=".github/assets/demo.gif" width="820" alt="Filtering to API servers and stopping one in the interactive view">

| Key | |
| --- | --- |
| `↑` `↓` or `j` `k` | Move |
| `x` | Stop the selected server |
| `/` | Filter by port, project, process or path |
| `a` | Show or hide system services |
| `r` | Refresh now (it also refreshes every 2 seconds) |
| `q` | Quit |

## Desktop app

A menu bar app for macOS and a system tray app for Windows are in progress. They're built on the same core as the CLI, so they show the same ports with the same rules.

## Safe by default

- **System services stay put.** launchd, ControlCenter, svchost, System and friends are hidden from the list and can only be stopped with `--force` plus typing the port number.
- **Other people's processes are off limits** unless you run Strayport with `sudo` or as administrator.
- **Graceful first.** On macOS, Strayport sends `SIGTERM`, waits 2 seconds, then `SIGKILL`. Windows has no graceful stop for another console app, so it shows exactly what will end before calling `TerminateProcess`.
- **Port 5000 taken on a Mac?** That's usually AirPlay Receiver. Strayport points it out and tells you where to turn it off.

## Configuration

Optional. On macOS it lives at `~/.config/strayport/config.toml`, on Windows at `%APPDATA%\strayport\config.toml`.

```toml
[protect]
processes  = ["caddy"]        # treat like a system service
stale_only = ["meilisearch"]  # can be stopped, never flagged as forgotten
remove     = ["redis-server"] # drop a built-in rule
ports      = [8443]           # protect a port, whatever owns it

[kill]
grace_period_ms = 2000        # macOS: time between SIGTERM and SIGKILL
```

## Performance

Measured with [hyperfine](https://github.com/sharkdp/hyperfine) on a MacBook Pro (M1 Pro, macOS 26.6.2) with 31 listening ports. Strayport also looks up each process, its memory, uptime and project, which `lsof` doesn't.

| Command | Mean | Range |
| --- | --- | --- |
| `strayport list` | **5.9 ms** | 5.2 – 7.4 ms |
| `lsof -iTCP -sTCP:LISTEN -n -P` | 38.3 ms | 35.3 – 47.5 ms |

```sh
hyperfine -N --warmup 10 --runs 200 'strayport list' 'lsof -iTCP -sTCP:LISTEN -n -P'
```

Windows numbers against `netstat -ano` will be added once they're measured.

## Platform support

| | macOS (Apple Silicon, Intel) | Windows 10/11 (x64, ARM64) |
| --- | --- | --- |
| CLI and interactive view | Yes | Yes |
| Menu bar / tray app | In progress | In progress |

## Building from source

```sh
git clone https://github.com/PhonePyae/strayport
cd strayport
cargo build --release      # binary at target/release/strayport
cargo test --workspace
```

## License

[MIT](LICENSE)
