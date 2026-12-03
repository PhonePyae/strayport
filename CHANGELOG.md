# Changelog

All notable changes to this project are documented here. Versions follow [semver](https://semver.org).

## [0.4.0] — 2026-12-03

### Added
- Desktop notifications: when a server looks forgotten (on by default; several at once become one summary, and idle servers are only reported once the idle check has enough samples), and optionally when a dev server starts. Settings in the app, or `[notify]` in `config.toml`.
- Open at login (desktop): a switch in settings. The app starts hidden in the menu bar / tray.
- Settings panel grouped into "Notify me when" and "General"; every switch saves immediately.

### Fixed
- Desktop: an empty bar showed under the search box when no update was available.
- `config.toml` is now forward compatible. Settings from a newer version (like `[notify]` written by the 0.4 app) are ignored instead of stopping an older CLI with "unknown field", and saving from the app keeps settings it doesn't know. Upgrading from 0.3.0 or earlier: if an older `strayport` reports an unknown field, upgrade it (`brew upgrade strayport`) or delete that section.

## [0.3.0] — 2026-12-03

### Added
- `strayport stale [--kill] [--older-than 2h] [--json]`: finds forgotten dev servers, either orphaned (the terminal or launcher that started them is gone) or idle (up past the threshold with no client connections). `--kill` stops them with their launchers.
- Process-tree kill: `strayport kill --tree` also stops child processes and the launcher that started the server (`npm run dev`, `pnpm`, `yarn`, `nodemon`, `next dev`, …), children first. Without `--tree`, Strayport points out a launcher that could restart the server.
- TUI: forgotten servers are tagged in the list and summarised in the header; `s` shows only them, `C` cleans them all up, and `t` in the kill dialog toggles the process tree.
- `[stale] older_than` in `config.toml`.
- Desktop app (Tauri v2): menu bar on macOS, system tray on Windows. Popover with search, per-port stop (click twice; protected ports need the port typed), forgotten-server cleanup, and a settings panel for the idle threshold that writes the shared `config.toml`. Scans every 2 s while open and every 15 s while hidden. Shipped as a universal `.dmg` and Windows `.msi` / setup `.exe`.
- "Started from": every server shows the terminal, editor or agent that started it (`iTerm2`, `VS Code`, `Claude Code in Zed`, `Windows Terminal (window closed)`), in `who`, `stale`, the TUI details pane and the desktop app. Found through the parent chain, or through the server's inherited environment (`TERM_PROGRAM`, `__CFBundleIdentifier`, `WT_SESSION`, `CLAUDECODE`) once the window is gone.
- Version and updates: `strayport update` shows your version and checks GitHub for a newer release, with the right update command for your install (`brew upgrade strayport`, …). The TUI header shows the version and a notice when an update is out (checked at most once a day). The desktop app shows its version, offers new releases in the window and installs them with **Update** → **Restart to update** (Tauri updater, signed with the project's update key). Turn checks off with `[update] check = false` or the checkbox in the app's settings.
- Homebrew tap: `brew install PhonePyae/tap/strayport` (also installs a `stray` alias). The release workflow updates it on every release.

### Changed
- macOS and Windows services are now locked: Strayport never stops them, not even with `--force`, and the desktop app shows a lock instead of a stop button. Besides the named services, anything run from `/System`, `/usr/libexec`, `/usr/sbin`, `/sbin`, `/Library/Apple` or the Windows folder counts. `[protect] processes` from config still work with `--force` plus the typed port. In JSON, these listeners have protection level `"os"` instead of `"system"`.
- Release workflow builds once per published release and no longer creates releases itself; write the notes on GitHub and the files are attached automatically.

## [0.1.0] — 2026-12-02

### Added
- `strayport-core`: native listening-socket scan on macOS (`libproc`) and Windows (`GetExtendedTcpTable` + `sysinfo`), grouped by port across IPv4/IPv6 and multiple PIDs.
- Project detection for Next.js, Vite, Nuxt, Remix, Astro, SvelteKit, Express, NestJS, Node, Rust, Go, Django, Python, Rails, Ruby, Laravel, PHP and .NET, with a per-session cache. A framework is only shown when the process can actually be that framework's server.
- Built-in protected processes for macOS and Windows, plus databases and container backends (protected from stale detection only), adjustable in `config.toml`.
- `kill` planning and execution: SIGTERM → SIGKILL on macOS, `TerminateProcess` on Windows; refuses other users' processes unless elevated; typed-port confirmation for protected processes; re-scan to confirm the port is free.
- CLI: `list [--json] [--all]`, `who <port>`, `kill <ports…> [--force] [--yes] [--dry-run]`, `bench`.
- Interactive TUI with background scanning every 2 s, filtering, a details pane and kill confirmation.
- macOS socket scan runs across up to 4 threads, and project detection reads each folder once, caches every folder it visits and skips system/app locations. A one-off `strayport list` scans in about 3–6 ms even on an idle Mac.
- `list` output uses the same colours as the TUI and word-wraps notices.
- Release workflow: a `v*` tag publishes a GitHub Release with a macOS universal binary, Windows x64 and ARM64 zips, and SHA-256 checksums.
- README: download links for every platform, light/dark logo, notes for unsigned builds.
- Criterion benchmarks, integration tests (real listeners, kill a spawned child), and a CI workflow for macOS and Windows.
