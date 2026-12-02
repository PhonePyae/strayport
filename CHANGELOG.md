# Changelog

All notable changes to this project are documented here. Versions follow [semver](https://semver.org).

## [Unreleased]

### Added
- Homebrew tap: `brew install PhonePyae/tap/strayport` (also installs a `stray` alias). The release workflow updates it on every release.

### Changed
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
