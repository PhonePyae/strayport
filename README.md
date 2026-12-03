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

### macOS

With [Homebrew](https://brew.sh):

```sh
brew install PhonePyae/tap/strayport
```

Or without Homebrew:

```sh
sudo mkdir -p /usr/local/bin
curl -fsSL https://github.com/PhonePyae/strayport/releases/latest/download/strayport-macos-universal.tar.gz | sudo tar -xz -C /usr/local/bin strayport
```

Both work on Apple Silicon and Intel Macs. Update with `brew upgrade strayport`, or run the same command again.

<details>
<summary>Prefer to download the file?</summary>

Get [strayport-macos-universal.tar.gz](https://github.com/PhonePyae/strayport/releases/latest/download/strayport-macos-universal.tar.gz), unzip it, and move `strayport` to a folder on your `PATH`, such as `/usr/local/bin`.

Builds aren't signed with an Apple Developer ID yet, so macOS blocks files downloaded in a browser. Either open **System Settings → Privacy & Security**, find the message about strayport and click **Open Anyway**, or run this once in the folder that contains it:

```sh
xattr -d com.apple.quarantine strayport
```

The two commands above don't hit this.
</details>

### Windows

Download the zip for your PC, unzip it, and move `strayport.exe` to a folder on your `PATH`.

| PC | Download |
| --- | --- |
| Most Windows PCs (x64) | [strayport-windows-x64.zip](https://github.com/PhonePyae/strayport/releases/latest/download/strayport-windows-x64.zip) |
| Windows on ARM | [strayport-windows-arm64.zip](https://github.com/PhonePyae/strayport/releases/latest/download/strayport-windows-arm64.zip) |

If SmartScreen warns about an unrecognized app, choose **More info → Run anyway**. Builds aren't signed yet.

### From source

```sh
cargo install --git https://github.com/PhonePyae/strayport strayport-cli
```

Needs Rust 1.88 or newer. Every release, with checksums, is on the [releases page](https://github.com/PhonePyae/strayport/releases).

## Usage

<img src=".github/assets/cli.png" width="820" alt="strayport list and strayport kill in a terminal">

| Command | |
| --- | --- |
| `strayport` | Open the interactive view |
| `strayport list` | Listening ports and their projects. Add `--all` for system services, `--json` for scripts |
| `strayport who 3000` | Everything about one port: command, folder, memory, uptime |
| `strayport kill 3000 5173` | Stop what's on those ports, then check they're free |
| `strayport kill 3000 --tree` | Also stop child processes and whatever started it, like `npm run dev` |
| `strayport kill 3000 --dry-run` | Show what would be stopped |
| `strayport stale` | Find dev servers you forgot about |
| `strayport stale --kill` | Stop them, launcher and all |
| `strayport update` | Show your version and check for a newer one |
| `strayport bench` | Time scans on your machine |

## Interactive view

<img src=".github/assets/demo.gif" width="820" alt="Filtering to API servers and stopping one in the interactive view">

| Key | |
| --- | --- |
| `↑` `↓` or `j` `k` | Move |
| `x` | Stop the selected server (`t` in the dialog adds its process tree) |
| `s` | Show only forgotten servers |
| `C` | Clean up all forgotten servers |
| `/` | Filter by port, project, process or path |
| `a` | Show or hide system services |
| `r` | Refresh now (it also refreshes every 2 seconds) |
| `q` | Quit |

## Forgotten servers

`strayport stale` lists dev servers that are probably no longer needed, with the memory they hold:

- **Orphaned:** the terminal or tool that started it is gone. Closing a terminal often leaves `npm run dev` and its server running on their own.
- **Idle:** it has been up longer than 2 hours and no client was connected while Strayport checked.

Only dev servers you own are ever listed: Node, Bun, Deno, Python, Ruby, PHP, Go, .NET, or anything with a detected framework. Databases, Docker and system services never are. The interactive view keeps checking while it's open, so its idle results firm up over time.

Stopping a forgotten server also stops the launcher that started it, so `npm run dev` can't bring it back.

Strayport also tells you where each server came from: `from iTerm2`, `from Claude Code in Zed`, or `from Terminal (window closed)` once the window that started it is gone. It reads this from the server's own environment, so it still works after the terminal has closed.

## Desktop app

<img src=".github/assets/desktop.png" width="640" alt="The Strayport menu bar app in dark and light mode">

A menu bar app for macOS and a system tray app for Windows, built on the same core as the CLI, so it shows the same ports with the same rules. Click the icon to see what's listening, stop a server with two clicks, and clean up forgotten servers in one go. It follows your system's light or dark mode and stays out of the Dock and taskbar.

It can tell you when a server looks forgotten (and, if you like, whenever a dev server starts), and it can open at login so it's always in the menu bar. Both are switches in its settings.

When a new version is out, the app offers it at the top of the window: click **Update**, then **Restart to update**. Updates are signed and checked before they're installed. Your version is shown at the bottom of the window and in settings.

| | Download |
| --- | --- |
| macOS (Apple Silicon and Intel) | [Strayport-macos-universal.dmg](https://github.com/PhonePyae/strayport/releases/latest/download/Strayport-macos-universal.dmg) |
| Windows 10/11 (x64) | [Strayport-windows-x64-setup.exe](https://github.com/PhonePyae/strayport/releases/latest/download/Strayport-windows-x64-setup.exe) or [.msi](https://github.com/PhonePyae/strayport/releases/latest/download/Strayport-windows-x64.msi) |

The app isn't signed with an Apple or Microsoft certificate yet. On macOS, the first time you open it, right-click Strayport in Applications and choose **Open** (or use **System Settings → Privacy & Security → Open Anyway**). On Windows, choose **More info → Run anyway** if SmartScreen appears.

## Safe by default

- **System services are locked.** Anything that is part of macOS or Windows (launchd, ControlCenter, rapportd, svchost, System, and anything run from `/System`, `/usr/libexec`, `/usr/sbin` or the Windows folder) shows a lock and can't be stopped from Strayport, not even with `--force`. Tools you run yourself from `/usr/bin`, like `ssh` tunnels, stay stoppable.
- **Other people's processes are off limits** unless you run Strayport with `sudo` or as administrator.
- **Graceful first.** On macOS, Strayport sends `SIGTERM`, waits 2 seconds, then `SIGKILL`. Windows has no graceful stop for another console app, so it shows exactly what will end before calling `TerminateProcess`.
- **Port 5000 taken on a Mac?** That's usually AirPlay Receiver. Strayport points it out and tells you where to turn it off.

## Configuration

Optional. On macOS it lives at `~/.config/strayport/config.toml`, on Windows at `%APPDATA%\strayport\config.toml`.

```toml
[protect]
processes  = ["caddy"]        # stop only with --force plus typing the port
stale_only = ["meilisearch"]  # can be stopped, never flagged as forgotten
remove     = ["redis-server"] # drop a built-in rule
ports      = [8443]           # protect a port, whatever owns it

[kill]
grace_period_ms = 2000        # macOS: time between SIGTERM and SIGKILL

[stale]
older_than = "2h"             # how long a server must be idle to count as forgotten

[update]
check = true                  # look for new releases on GitHub

[notify]                      # desktop app notifications
forgotten   = true            # a server looks forgotten
new_servers = false           # a dev server starts listening
```

The update check asks GitHub for the latest release and sends nothing else. The interactive view checks at most once a day and the desktop app every few hours. `strayport list` and the other commands never go online.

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
| Menu bar / tray app | Yes | Yes (x64) |

## Building from source

```sh
git clone https://github.com/PhonePyae/strayport
cd strayport
cargo build --release      # binary at target/release/strayport
cargo test --workspace
```

## License

[MIT](LICENSE)
