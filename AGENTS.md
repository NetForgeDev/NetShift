# NetShift — Agent Instructions

Native Windows network profile, DNS, and routing manager written in Rust (`edition = "2024"`).

## Build, Lint & Test Commands
- Run all unit/integration tests: `cargo test`
- Type-check without linking: `cargo check --all-targets`
- Lint strictly (must pass before finishing any phase): `cargo clippy --all-targets -- -D warnings`
- Format check: `cargo fmt --check`
- Build optimized standalone binary: `cargo build --release`

## Architecture & Strict Layer Boundaries
- `src/domain/`: Pure Rust business logic (`NetworkProfile`, validation, CIDR math, active-profile matching, DNS coexistence/fallback). **FORBIDDEN:** Never import `windows`, `iced`, `std::fs`, or OS-specific APIs here.
- `src/storage.rs`: Atomic JSON persistence (`%ProgramData%\NetShift\config.json` shared with Windows Service, or portable `netshift.json` via `.portable` marker).
- `src/dns_engine/`: Local dual-stack DNS proxy (`127.53.53.x:53` / `[::1]:53`), TTL cache, Hosts/Split-DNS router, and DoH/DoT/DoQ/SOCKS5/HTTP forwarders.
- `src/platform/windows/`: Win32 APIs (`iphlpapi`, `NotifyIpInterfaceChange`, `RegNotifyChangeKeyValue`, `DnsFlushResolverCache`, `IcmpSendEcho`, WLAN, `supports_native_doh`, `service.rs`, `tray.rs`).
- `installer/netshift.nsi`: NSIS Windows installer & uninstaller definition.
- `src/diagnostics/`: Async UDP DNS query and Win32 ICMP latency benchmarker for all profile types.
- `src/ui/`: `iced` Elm-architecture views, theme tokens, and reusable DRY widgets.
- `src/updater.rs`: GitHub Releases semver check and atomic `.old` Windows self-update (no `.bat` scripts).
- `src/app.rs`, `src/app_ops.rs`, `src/app_actions.rs`: `iced 0.14` application state, background Tokio/Win32 tasks, and subscriptions.

## Engineering & Safety Rules
- **No shell-outs or locale-fragile parsing:** Never call `powershell.exe` or parse localized `netsh` text output; use native Win32 APIs via `windows`.
- **UAC & Testing Gotcha:** `build.rs` embeds `AsInvoker` in `debug` builds so `cargo test` works in non-elevated VS Code terminals without Windows error 740, and embeds `RequireAdministrator` in `release` builds.
- **GUI Subsystem & Self-Update:** `src/main.rs` sets `windows_subsystem = "windows"` only in release builds so CLI commands keep stdout in debug, and cleans up `.exe.old` files after self-update.
- **Code quality:** Prefer flat early-return guard clauses, explicit error propagation (never silently ignore errors), data-driven enums/tables, and focused modules (~150–400 lines).
- **Keep this file current:** Update `AGENTS.md` whenever modules, build commands, or architectural rules change.