# NetShift — Agent Instructions

Native Windows network profile, encrypted DNS, Split-DNS, and routing manager written in Rust (`edition = "2024"`).

## Build, Lint & Test Commands
- Run all unit/integration tests: `cargo test`
- Type-check without linking: `cargo check --all-targets`
- Lint strictly (must pass before finishing any phase): `cargo clippy --all-targets -- -D warnings`
- Format check: `cargo fmt --check`
- Build optimized standalone binary: `cargo build --release`

## Architecture & Strict Layer Boundaries
- `src/domain/`: Pure Rust business logic (`NetworkProfile`, `DnsEndpoint`, ordered failover chain, `HostRule` wildcard matching, CIDR math, active-profile matching, `GLOBAL_DNS_PRESETS`). **FORBIDDEN:** Never import `windows`, `iced`, `std::fs`, or OS-specific APIs here. Keep defaults strictly global (no region-specific presets).
- `src/storage.rs`: Atomic JSON persistence (`%ProgramData%\NetShift\config.json` shared with Windows Service, or portable `netshift.json` via `.portable` marker) and `migrate_legacy_json` for backward compatibility.
- `src/dns_engine/`: Async 2-thread Tokio DNS server (`127.53.53.x:53` / `[::1]:53`), circuit breaker, TTL cache (caches only `NOERROR`/`NXDOMAIN`, skips `SERVFAIL`), poison-IP detection, fastest-IP optimizer, IPv6 auto-guard (`has_ipv6`), persistent `socks5h://`/TCP proxy pool (`proxy.rs`), DoH/DoT/DoQ (`upstream.rs`), and in-memory `RingLog` + rate-limited `ServiceFileLogger` (`log.rs`).
- `src/platform/windows/`: Win32 APIs (`iphlpapi`, `NotifyIpInterfaceChange`, `RegNotifyChangeKeyValue`, `DnsFlushResolverCache`, `IcmpSendEcho`, WLAN, `supports_native_doh`, `pid_probe.rs` for proxy PID loop guard, `service.rs` using `windows-service` `ServiceManager`, `tray.rs`). Isolate every `unsafe` block inside small, safe wrappers.
- `src/diagnostics/`: Multi-threaded `std::net` DNS/ICMP latency benchmarker (`dns_bench.rs`).
- `src/updater.rs`: GitHub Releases (`NetForgeDev/NetShift`) semver check and edition-aware updater (`NetShift-Setup.exe /S` for installed, atomic `.exe.new`/`.exe.old` for portable).
- `src/ui/` & `src/app*.rs`: `iced 0.14` (`tiny-skia` + `thread-pool`) Elm views, 4 themes, `AtomicU32` lock-free cursor tracking, drag-and-drop DNS list, right-click menu, and `text_editor`-backed live log.
- `installer/netshift.nsi` & `.github/workflows/release.yml`: NSIS installer + Portable ZIP + `SHA256SUMS.txt` CI/CD.

## Critical Engineering & Gotchas (Do Not Regress)
- **No shell-outs or locale-fragile parsing:** Never call `powershell.exe`, `sc.exe`, or parse localized `netsh` text output; use `windows` / `windows-service` crates (`netsh` is only used for non-localized IPv4/IPv6 address and `dns add encryption` commands).
- **UAC & Single Instance:** `build.rs` embeds `AsInvoker` in `debug` (`cargo test` runs without UAC error 740) and `RequireAdministrator` in `release`. `main.rs` uses `CreateMutexW` (`Local\NetShift_SingleInstance_v1`) to keep GUI single-instance.
- **`iced 0.14` invariants:** Call `.exit_on_close_request(false)` **after** `.window(...)` (since `.window(...)` overwrites `Settings`); always keep `Stack::with_children` as root in `view()` so overlays never unmount `text_input` focus; never emit `Message` on `CursorMoved` (use `CURSOR_XY` atomics) to keep scrolling lag-free.
- **Serde safety:** Never put two `#[serde(alias)]` attributes targeting the same renamed field; handle multi-key migration inside `migrate_legacy_json`.
- **Keep this file current:** Update `AGENTS.md` whenever modules, build commands, or architectural rules change.