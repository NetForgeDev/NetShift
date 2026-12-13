# Changelog

All notable changes to **NetShift** will be documented in this file.

## [2.0.0] - 2026-12-13

### Added
- **Modern Fluent Design 2 + Linear UI (Slint):** Complete UI overhaul with 4 themes (`Fluent Dark`, `Fluent Light`, `Midnight Blue`, `Nord Slate`), crisp vector SVG icons, Overview Dashboard, Slide-Over Profile Editor Drawer, and `Ctrl+K` Command Palette.
- **Decoupled Ultra-Low-RAM Architecture (~4–6 MB Background):** GUI unloads completely on close while either the Lightweight Tray Worker (with Profile Quick-Switch menu) or `NetShiftDns` Windows Service continues running headless.
- **Windows Named Pipe IPC (`\\.\pipe\NetShift.Engine.v2`):** Real-time engine stats, live DNS logs, instant config hot-reload, and DNS lookups work seamlessly across GUI, CLI, Tray Worker, and Windows Service.
- **Pure-Async DNS Engine:** Rewritten from scratch with real connection pooling for DoH (HTTP/1.1 Keep-Alive over TLS), DoT, DoQ (IPv4 & IPv6), and SOCKS5/HTTP Proxy, plus bounded LRU cache, Singleflight request coalescing, and automatic UDP→TCP truncation fallback.
- **Upstream Strategies:** Support for `Ordered Failover`, `Parallel Fastest Race`, and `Round-Robin Load Balance`.
- **Split-DNS & Blocklist Rule Groups:** Added `Block` action (`0.0.0.0` / `::` / `NXDOMAIN`), `~keyword` matching, remote/local Rule Group subscriptions (`/etc/hosts` & `||domain^` Adblock syntax), and 1-click `Block` / `Bypass` from Live DNS Inspector rows.
- **Diagnostics & Toolkit:** Built-in DNS Lookup (`dig`) bar, real protocol-aware concurrent benchmarking (DoH/DoT/DoQ/Proxy/Plain), ARP Gateway MAC inspection, `OnGatewayMac` Auto-Switch trigger, native Win32 DHCP Lease Renew, and expanded CLI (`status --json`, `switch`, `lookup`).
- **Security & Reliability:** SHA-256 verification against `SHA256SUMS.txt` in the self-updater, IPv4+IPv6 PID proxy loop guard, atomic `MoveFileExW` config saves, and `EmergencySnapshot` recovery.

### Fixed
- Fixed double TCP connect and missing timeout in DoT forwarding.
- Fixed nested Tokio runtime and per-query endpoint allocation in DoQ forwarding.
- Fixed Fastest-IP optimizer duplicating A records instead of reordering the fastest IP first.
- Automatic backward-compatible migration for all v1.x `config.json` / `netshift.json` files.