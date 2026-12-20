# NetShift — Agent Instructions

Native, ultra-lightweight cross-platform (Windows, Linux, macOS, Android) network profile, encrypted DNS, Split-DNS, and routing manager written in Rust (`edition = "2024"`, MSRV `1.88`).

## Build, Lint & Test Commands
- Run all unit/integration tests: `cargo test`
- Type-check without linking: `cargo check --all-targets`
- Lint strictly (must pass before finishing any change): `cargo clippy --all-targets -- -D warnings`
- Format check: `cargo fmt --check`
- Build optimized standalone binary: `cargo build --release`

## Architecture & Strict Layer Boundaries
- Workspace layout:
  - `crates/netshift-core`: Shared pure-Rust core (`domain/`, `dns_engine/`, `diagnostics/`, `storage.rs`, and `tun_dns.rs` IPv4/IPv6+UDP TUN packet codec for Android), re-exported by root `src/lib.rs`.
  - `crates/netshift-android`: `cdylib` JNI bridge + `poll`/`pipe` TUN worker (`tun_loop.rs`) supporting both `VpnService` packet interception and `127.0.0.1:<port>` Local Listener Only mode.
  - `android/`: Mobile-first Kotlin + Jetpack Compose (Material 3) Android app (`NetShiftVpnService`, `LocalDnsForegroundService`, `NetShiftTileService`, `BootReceiver`, Per-App VPN Bypass, SAF Backup/Restore, 5 themes).
- `crates/netshift-core/src/domain/`: Pure Rust business logic (`NetworkProfile`, `UpstreamStrategy`, `IpPriority`, `DnsEndpoint`, composable `resolve_domain_policy` layering Terminal / `ResolveAlias` / Route / `PreferIp`, multi-pattern comma-separated matching, `RuleGroup` with `GroupAction`, CIDR & MAC helpers, `AutoTrigger` including `OnGatewayMac`, `GLOBAL_DNS_PRESETS`). **FORBIDDEN:** Never import `windows`, `slint`, `tokio`, `std::fs`, or OS-specific APIs here. Keep presets strictly global.
- `crates/netshift-core/src/storage.rs`: Atomic JSON persistence (`MoveFileExW` on Windows, `fs::rename` on Unix/Android), `CompactBlocklist` (`Box<[u128]>`, ~5.4 MB per 355k domains), `stats.json` (`PersistedStats`), `migrate_legacy_json`, cross-OS `export_backup_json` / `parse_portable_backup`, shared `fetch_and_store_blocklist`, `build_http_agent`, and `EmergencySnapshot`.
- `crates/netshift-core/src/dns_engine/`: Pure-async Tokio DNS server (`LocalDnsServer::start` on port 53 for Desktop, `start_on_port` e.g. `127.0.0.1:1053` + `resolve_packet_async` for non-root Android) with zero `spawn_blocking` on hot paths:
  - `codec.rs`: Packet builder/parser, `TC` truncation detection, clean `reorder_a_records_in_place` (swaps best IP to index 0 without duplicating records), `Block` responder, IPv4/IPv6 CIDR poison filter.
  - `cache.rs`: Bounded LRU TTL cache with RFC 8767 Serve-Stale & background Prefetch + `Singleflight` request coalescing (keyed with `skip_proxy` to prevent loop-guard deadlocks).
  - `upstream.rs` & `proxy.rs`: Pure-async pooled DoH (HTTP/1.1 Keep-Alive over `tokio-rustls`), pooled DoT, persistent-connection DoQ (IPv4 & IPv6), async SOCKS5/HTTP CONNECT tunnel pool, and UDP with automatic TCP fallback.
  - `server.rs`: Supports `Failover` (circuit breaker), `Parallel` (races top 2 healthy endpoints), `LoadBalance` (round-robin), `Adaptive` (live EWMA latency ranking), `CompactBlocklist` (`Box<[u128]>`) Adblock & Split-DNS routing lists (`Block`/`Bypass`/`ForwardDns`/`ForwardProxy`), zero-latency background `/24` Multi-IP optimizer, optional RFC 7871 ECS injection & `HTTPS/SVCB` fast-skip, `on_network_change()` pool/health reset, and safe `Drop`.
- `src/platform/windows/`: Win32 APIs (`iphlpapi`, `GetIpNetTable` ARP gateway MAC, `IpReleaseAddress`/`IpRenewAddress`, `NotifyIpInterfaceChange`, `RegNotifyChangeKeyValue`, `DnsFlushResolverCache`, `IcmpSendEcho`, WLAN, IPv4+IPv6 `pid_probe.rs`, `ipc.rs` Named Pipe `\\.\pipe\NetShift.Engine.v2` with `HandoffStop` & `ResetStats`, `tray.rs` with `with_menu_on_left_click(false)`, `WM_ENDSESSION` handling, and `wake_and_quit_tray()`, `extras.rs` with `apply_window_icon`, `center_window`, and `is_window_minimized`, `service.rs` `NetShiftDns`). Isolate every `unsafe` block inside small, safe wrappers.
- `src/platform/ipc_proto.rs` & `src/platform/unix_ipc.rs`: Shared `IpcRequest`/`IpcResponse` protocol across Windows Named Pipes and Unix Domain Sockets (`/tmp/netshift-engine.sock`).
- `src/platform/linux/`: Native Linux backend (`ip -j`, `/sys/class/net`, `nmcli`, `resolvectl`, `systemd` unit `netshift-dns.service`, `pkexec`, `zenity`, `.desktop` autostart).
- `src/platform/macos/`: Native macOS backend (`networksetup`, `ifconfig lo0 alias` for `127.53.53.x`, `route`, `arp`, `dscacheutil`/`mDNSResponder`, `launchd` daemon, `osascript` elevation & Finder dialogs).
- `src/engine_host.rs`: Shared headless daemon host used by both `--service` and `--tray-worker` (~4–6 MB RAM). Runs DNS server, 1-worker multi-thread IPC runtime (`spawn_blocking` for state mutations), background `NetworkMonitor` Auto-Switch & adapter migration cleanup, auto-exits `--tray-worker` cleanly whenever switching back to Plain/Native DoH or DHCP, and restores `EmergencySnapshot` on shutdown.
- `src/diagnostics/dns_bench.rs`: Concurrent protocol-aware async benchmarker (tests real DoH/DoT/DoQ/Proxy/UDP/ICMP RTT) and direct DNS lookup helper.
- `src/updater.rs`: GitHub Releases (`NetForgeDev/NetShift`) semver checker + **SHA-256 verification** against `SHA256SUMS.txt` + edition-aware install (`NetShift-Setup.exe /S` for installed, `tar.exe` extraction from `NetShift-Portable.zip` + atomic swap for portable).
- `ui/*.slint` & `src/ui/`: **Slint 1.14** (`fluent` style, `renderer-software` for minimal RAM & binary size) implementing a Fluent Design 2 + Linear UI with 5 themes (including AMOLED `True Dark`), WCAG AA+ whole-pixel typography, minimal geometric N-Shift brand mark, centered startup (`center_window`), Overview, Profiles with Slide-Over Drawer + Drag-and-Drop DNS chain + inline learned suggestions (`suggestions.rs`), Split-DNS & Hosts, dedicated **Adblock & Lists** (`ui/blocklists.slint`) with configurable auto-update schedule, pixel-aligned **DNS Inspector** with 1-click Block/Bypass, Settings (with LAN DNS sharing, App Download Proxy, and live UI scale), and `Ctrl+K` Command Palette. `state.rs` provides `sync_live_telemetry` (dirty-checked so idle GUI uses ~0% CPU).
- `src/main.rs`: Single-instance GUI, `--autostart`, `--tray-worker`, `--service`, and full IPC-aware CLI (`status [--json]`, `switch`/`apply`, `reset`, `lookup`, `flush-dns`).

## Critical Engineering Invariants (Do Not Regress)
- **Zero external runtimes:** Never introduce WebView2, .NET, PowerShell shell-outs, or `sc.exe`.
- **Decoupled GUI / Low RAM:** Never keep the Slint GUI alive in the background when closed; background DNS runs exclusively in `--tray-worker` or `--service`, communicating over Named Pipe IPC.
- **UAC & Single Instance:** `build.rs` embeds `asInvoker` in `debug` (so `cargo test` runs without UAC error 740) and `requireAdministrator` in `release`.
- **Keep `AGENTS.md` current:** Update this file whenever modules, build commands, or invariants change.