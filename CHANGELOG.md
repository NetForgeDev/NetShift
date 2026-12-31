# Changelog

All notable changes to **NetShift** will be documented in this file.

## [2.9.4] - 2026-12-31

### Added
- **Android Live Network Watcher (`ConnectivityManager.NetworkCallback`):** Automatically flushes stale pooled DoH/DoT/DoQ/SOCKS5 sockets and refreshes live IPv6 reachability when switching between Wi-Fi and mobile data.
- **Dynamic Windows Tray Quick-Switch Menu:** Rebuilds the Tray profile submenu and tooltip live whenever profiles are added, renamed, deleted, or switched in the GUI/CLI.
- **Engine & Updater Unit/E2E Test Suite (`tests/engine_tests.rs`):** Added comprehensive offline tests for `LocalDnsServer` (UDP/TCP, `StaticIps`, `Block`, `CompactBlocklist`, `ResolveAlias`, `ForwardDns`, hot-reload), `codec`, `cache`, `Singleflight`, `tun_dns`, and SHA-256 manifest verification.
- **Automated Push/PR CI (`.github/workflows/ci.yml`):** Runs `cargo fmt`, `clippy --workspace`, Rust tests, and Android Debug APK compilation (`arm64-v8a`) on pushes and pull requests.

### Fixed
- **Static IP + Active Local DNS Preservation:** Applying a `StaticIpAndDns` profile while a local-engine `DnsOnly` profile is active now preserves both the local DNS server and `active_local_profile` instead of shutting down the engine.
- **Unix `config.json` Path & Socket Security:** Aligned `default_config_path()` between root daemon and non-root clients on Linux/macOS, restricted `/tmp/netshift-engine.sock` to owner-only (`0o600`) with symlink protection, enabled `reject_remote_clients(true)` on Windows Named Pipes, and properly escaped `osascript`/plist strings on macOS.
- **Win32 Buffer Alignment & Bounds Safety:** Switched `GetAdaptersAddresses`, `GetInterfaceInfo`, `IcmpSendEcho`, ARP, and TCP/UDP owner-PID buffers to properly aligned `Vec<u64>`/`Vec<u32>` slices with row bounds checks and endian-safe `GetBestInterfaceEx` probing.
- **Zero-CPU IPC Shutdown & Parallel Race Cancellation:** Replaced periodic `500ms`/`750ms` IPC stop polling with `tokio::sync::Notify`, added `JoinSet` cancellation to `Parallel` upstream racing, and guarded cache writes with `config_gen` across hot-reloads.
- **Desktop & Android Editor Consistency:** Fixed duplicate DNS row creation on Desktop direct save, prevented Android `persistStore()` from racing with `saveProfile` / background blocklist syncs, unified Desktop `Update All` onto `storage::update_all_blocklists`, and replaced hardcoded Android version strings with live package metadata.

### Changed
- **Modular SRP Refactoring:** Split Desktop UI callbacks into `src/ui/bridge/{mod, overview, profiles, rules_inspector, settings}.rs`, extracted `ipv6_probe.rs`, `fastest_ip.rs`, and `WinProxyPidGuard` from `server.rs`/`engine_host.rs`, and deduplicated `parse_semver`, enum index helpers, `suggestions.rs`, and `restore_emergency_or_reset_with`.

## [2.9.2] - 2026-12-21

### Fixed
- **Desktop Flush Scroll Viewports:** Moved top and bottom spacing/padding inside `ScrollView` containers across `Overview`, `Profiles`, `Split-DNS & Hosts`, `Adblock & Lists`, and `Settings` (matching Android v2.7.3) so cards scroll cleanly up to headers and flush to the bottom edge of the window without dead clipping gaps (preserving bottom padding in `DNS Inspector` and the Profile Editor footer).
- **Android Profile Sort Scroll Jump:** Attached an explicit `rememberLazyListState()` and scrolled back to item `0` when toggling `Sort` / `Ping ↑` (or after a benchmark completes while sorted by ping) so Compose no longer anchors the old first key and jumps to the bottom of the list.

## [2.9.1] - 2026-12-21

### Fixed (Android)
- **Profile Editor Status Bar Overlap:** Added `Modifier.statusBarsPadding()` to the `ModalBottomSheet` in `ProfileEditorSheet` (needed in Material 3 edge-to-edge mode when `dragHandle = null`) so the title and close button always sit cleanly below the Android status bar.

## [2.9.0] - 2026-12-21

### Added
- **Adaptive WAN IPv6 Reachability Probe (Intranet & Blackout Safe):** Dynamically verifies live IPv6 reachability when modem/router upstream sources change (prefers profile/ISP IPv6 DNS targets first, then global IPv6; guards against false disables during enterprise intranet or international internet blackouts by checking global IPv4 reachability). Automatically falls back from `Prefer IPv6` to IPv4 and displays `(No WAN v6)` / `No WAN v6 (v4 fallback)` on Desktop and Android. Uses adaptive `90s` healthy / `20s` retry intervals for minimal CPU, RAM, and packet overhead.
- **Android DNS Endpoint Editing:** Added an inline `Edit` button on every DNS chain row inside the Android Profile Editor (with active row highlight, `Update DNS Endpoint` / `Cancel` buttons, and safe preservation of the endpoint's enabled state).

### Fixed
- **Android Profile Editor Accidental Dismiss on Scroll:** Locked `ModalBottomSheet` dismissal to the explicit Close/Cancel buttons (`confirmValueChange` + `NestedScrollConnection` consuming residual scroll/fling) so scrolling inside the editor never closes it.
- **Android Sequential Backup List Sync:** Synced enabled blocklists sequentially after restoring a backup so concurrent fetches no longer race on `busy` state.
- **Fail-Closed Updater & Clean Unix Archive Packaging:** Required `SHA256SUMS.txt` and a matching asset entry before applying updates, fixed Linux/macOS `.tar.gz` packaging to omit `./` prefixes so self-update extraction matches cleanly, and made missing-package errors platform-neutral.
- **DoH Chunked HTTP/1.1 Keep-Alive Alignment:** Drained trailing CRLF/trailers after zero-length chunks so pooled DoH connections remain reusable.
- **Composable `IP Priority` Consistency:** Applied `Prefer IPv4`/`Prefer IPv6` on Split-DNS Routing Groups and injected ECS on alias/route companion probes via a shared `companion_qtype` / `check_companion_family_async` helper.
- **Live `Local Bind IP` Rebind:** Rebound the local DNS server immediately when changing `Local Bind IP` in Settings (not only when LAN bind IPs change).
- **Atomic File Writes & Race-Safe Blocklist Updates:** Extracted `atomic_write_bytes` using PID + monotonic sequence temp filenames, avoided overwriting concurrent config edits during long blocklist downloads, and only updated the auto-update timestamp when at least one list succeeded.
- **Reliability & Safety Hardening:** Handled `EINTR` in Android `tun_loop.rs` `poll()`, switched Windows `GetIpNetTable` / `GetExtendedTcpTable` / `GetExtendedUdpTable` buffers to 4-byte aligned `Vec<u32>` via a shared helper, stopped `init_win_timer` once the window icon is applied, and fixed the non-block list toast wording.

### Changed
- **Documentation Alignment:** Synced `AGENTS.md`, `README.md`, `README.fa.md`, `CONTRIBUTING.md`, and `SECURITY.md` with v2.9.0 architecture, 5 themes, and 7 composable Split-DNS rule actions.

## [2.8.1] - 2026-12-20

### Fixed (Desktop)
- **Zero-Scroll `Split-DNS` Action Picker:** Replaced the 7-item `ComboBox` dropdown in `Split-DNS & Hosts` with a single-row set of direct `NsChip` buttons so all 7 actions—including `IP Priority`—are immediately visible and selectable in one click.
- **Update Indicator Auto-Scroll to Bottom:** Triggered `SettingsView` scroll-to-updates after mount/layout via a reusable `55ms` timer so clicking the sidebar `↑ vX.Y.Z` pill always scrolls smoothly right to the `Updates` section even when switching from another tab.

## [2.8.0] - 2026-12-20

### Added
- **Composable Split-DNS Rule Pipeline (`resolve_domain_policy`):** Multiple overlapping rules for the same domain now stack cleanly across independent layers (`Alias` + `Route` [`Bypass` / `Custom DNS` / `Proxy`] + `IP Priority`). A strictly more specific `Alias` or `Route` also overrides a broader `Block` / `Static IP`.
- **Composed Policy Match Preview:** `Test Match` on both Desktop and Android now displays the full stacked policy (e.g. `Alias(clean.com) + DNS(https://dns.google/dns-query) + Prefer IPv4`).
- **Roomier Android Bulk Editor:** Enlarged the multi-line Split-DNS Bulk Editor (`340dp–520dp`, up to 40 lines) for comfortable mobile editing.
- **Desktop `IP Priority` Visibility:** Widened the Rule Action selector in Desktop `Split-DNS & Hosts` and added a concise stacking tip.

### Fixed (Android)
- **Eliminated Top & Bottom Scroll Clipping Gaps:** Lists in `Profiles`, `Rules`, `DNS Inspector`, and `Settings` now scroll flush up to the headers and bottom navigation bar (matching `Home`).

## [2.7.3] - 2026-12-20

### Fixed (Android)
- **Eliminated Top & Bottom Scroll Clipping Gaps:** Moved vertical padding and spacing from outer `Column` wrappers into `LazyColumn.contentPadding` across `Profiles`, `Rules`, `DNS Inspector`, and `Settings` so scrollable lists render flush right up to the header and bottom navigation bar (matching `Home`).

## [2.7.2] - 2026-12-19

### Added (Android)
- **Smart Learned Suggestions & Quick-Add Presets:** Profile Editor now shows live horizontally scrollable suggestion chips (learned history + protocol defaults) below both DNS Target and Alt/Bootstrap inputs, plus Quick-Add preset chips.
- **Compact `Adblock & Lists` Header Card:** Shrunk the top management card by ~60% by folding presets into a clean `+ Presets` dropdown alongside `Auto` schedule and `Update All`.

### Fixed
- **Multi-Domain Comma-Separated Split-DNS / Alias Patterns (All Platforms):** Fixed `match_domain_specificity` treating comma-separated patterns (e.g. `**.discordapp.com, **.discord.gg`) as a single domain string, and normalized saved lists for clean Bulk Editor round-trips.
- **Layout- & CapsLock-Independent Desktop Shortcuts:** Fixed `Ctrl+A / C / V / X / K` failing with CapsLock ON or any non-English keyboard layout using native Windows hardware virtual-key codes (`GetKeyState`) with zero language lookup tables.

## [2.7.1] - 2026-12-19

### Added (Android)
- **Scheduled Adblock & Lists Auto-Update:** Added configurable auto-update schedule (`Off`, `6h`, `12h`, `Daily`, `3d`, `Weekly`) matching Desktop via shared `blocklist_auto_update_hours` setting.
- **One-Tap `Update All` Button:** Refresh all subscribed Adblock & Split-DNS lists simultaneously on Android (respecting your optional Download Proxy).

### Refactored
- Extracted `update_all_blocklists` and `run_due_blocklist_updates` into `netshift-core::storage` so Desktop and Android share the exact same update/scheduling logic.

## [2.7.0] - 2026-12-19

### Added
- **Smart IPv4 / IPv6 Priority (`Auto`, `Prefer IPv4`, `Prefer IPv6`):** Set a global IP family priority in Settings and override it per-domain in Split-DNS & Hosts (`prefer://v4|v6|auto domain` in Bulk Editor). Safely falls back to the other family whenever the domain is single-stack or the connection lacks IPv6.
- **IPv6 Multi-IP Fastest Optimizer:** Extended zero-latency background TCP:443 probing to `AAAA` records (distinct `/64` prefixes) alongside IPv4 (`/24`).

### Fixed & Improved (Android)
- **Cohesive Material 3 Dialog & Modal Styling:** Overrode `surfaceContainer*` and `secondaryContainer` tokens across all 5 themes, added uniform `NsSelectChip` 3×2 action grids, inset `NsTextInput(containerColor = p.bgRoot)` fields, and standardized `Cancel` / `Save` buttons inside all popups and bottom sheets.

## [2.6.4] - 2026-12-18

### Added & Improved
- **Smooth Horizontally-Scrollable Inputs Across Android (`NsTextInput`):** Upgraded every single-line and multi-line text field on Android to `TextFieldState` + `ScrollState` so long DoH/Proxy/Blocklist URLs and rules pan smoothly under touch drag and cursor movement, with quick Clear `×` buttons.
- **Zero-Allocation DNS Engine Config (`Arc<EngineConfig>`):** Switched `SharedEngine::cfg` to `RwLock<Arc<EngineConfig>>`, eliminating per-query cloning of endpoint, host-rule, and filter-IP vectors on every DNS request.
- **DRY Cleanup:** Consolidated `compute_skip_proxy` & `prepare_upstream_query` in `server.rs`, `update_setting_and_reload` in `bridge.rs`, and `NsToggleRow` + `NsTextInput` across Android screens.

## [2.6.3] - 2026-12-18

### Fixed (Android)
- **Smooth Touch Drag-and-Drop DNS Reordering:** Keyed each draggable DNS row by stable `item.id` (`key(item.id)`) and temporarily locked parent sheet scrolling while dragging, preventing Compose from cancelling mid-drag gestures and leaving rows stuck overlapping.
- **Single-Line `Flush Cache` Chip:** Wrapped Home's Local DNS & Flush Cache chips in a `FlowRow` with `softWrap = false` so `Flush Cache` never splits onto two lines.

## [2.6.2] - 2026-12-18

### Added
- **Cross-OS Portable Backups (`backup_platform`):** Exported `.json` backups now transfer cleanly across Windows, Linux, macOS, and Android—automatically remapping incompatible OS-specific adapter targets to `Auto` and auto-syncing enabled Adblock/Split-DNS lists upon restore.
- **Desktop Quick Power Toggle:** Added a sleek, minimal one-click Power button directly inside the sidebar's Engine Status card to toggle your active profile/engine from any tab.
- **Android Bulk Split-DNS Editor:** Edit all Split-DNS & Hosts rules in bulk on Android using the exact same syntax as Desktop (`IP`, `block`, `bypass`, `dns://`, `proxy://`, `alias://`).
- **Android Updates & About Section:** Check GitHub Releases (respecting your optional Download Proxy) and download matching ABI APKs directly, plus a quick link to the GitHub repository.

### Fixed & Refactored
- **Instant Android VPN Disconnect:** Closing `NetShiftVpnService` now deterministically closes Rust's duplicated TUN FD (`Arc<Mutex<Option<File>>>`) and Android's `ParcelFileDescriptor` immediately so the system `VPN` icon disappears without delay when tapping Stop.
- **Android Compose Build Fix & DRY Cleanup:** Fixed Kotlin K2 generic type inference on `DraggableEndpoint`, extracted `fetch_and_store_blocklist` & `parse_portable_backup` into `netshift-core`, extracted shared `PollingMonitor` for Linux/macOS, and shared `NsCard` / `NsPillBadge` / `NsConfirmDialog` Compose components.

## [2.6.1] - 2026-12-18

### Added (Android)
- **Touch Drag-and-Drop DNS Reordering:** Drag the `≡` handle directly in the Profile Editor Bottom Sheet to reorder DNS endpoints smoothly.
- **Sort Profiles by Ping:** Added a `Sort` / `Ping ↑` toggle chip next to `Ping` on the Profiles screen.
- **Colored `ROUTE` Badges & Compact Inspector Rows:** Added Desktop-matched colored route pills (`ADBLOCK`, `CACHE`, `PREFETCH`, `DoH`, `PROXY`, `BYPASS`), configurable live log capacity (`Keep: 100..2000`), and confirmation dialogs before 1-tap `Block` / `Bypass` rule creation.

### Fixed (Android)
- **Removed Extra Top Gap in Profiles & Rules:** Eliminated nested `Scaffold` double top-insets and added breathing room on the TopAppBar status badge (`IDLE` / `VPN ON`).
- **Fixed Vertical Number Wrapping in Adblock & Lists:** Gave blocklist names and domain count pills full-width top placement (`softWrap = false`) and tightened card heights across the entire app.

## [2.6.0] - 2026-12-18

### Added
- **Native Android App (Jetpack Compose + Shared Rust Core):**
  - **Shared `netshift-core` & `netshift-android` JNI Bridge:** Full Pure-Async DNS engine (`DoH`, `DoT`, `DoQ`, `Proxy`, `Adaptive EWMA`, `Serve-Stale + Prefetch`, `CompactBlocklist`, `Split-DNS`, `ResolveAlias`, `ECS`) compiled natively into `arm64-v8a`, `armeabi-v7a`, `x86_64`, and `universal` APKs.
  - **Dual Mode Toggle (`VpnService` ON vs Local Listener Only):** Run NetShift as a lightweight DNS-only `VpnService` (with **Per-App VPN Bypass** and Android **Quick Settings Tile**), or turn `VpnService` **OFF** to run on `127.0.0.1:1053` alongside external VPN apps (`v2rayNG`, `NekoBox`, `WireGuard`).
  - **Mobile-First Material 3 UI:** 4 ergonomic bottom tabs (`Home`, `Profiles`, `Rules`, `Tools`), BottomSheet DNS Chain editor, 1-tap `Block` / `Bypass` from live queries, boot autostart, and native Android SAF JSON Backup/Restore.
- **CPU-Labeled Android Release Artifacts:** Automated CI builds for `NetShift-Android-arm64-v8a.apk`, `NetShift-Android-armeabi-v7a.apk`, `NetShift-Android-x86_64.apk`, and `NetShift-Android-universal.apk`.

## [2.5.3] - 2026-12-17

### Fixed
- **Zero White Flash on Alt+Tab & Window Restore:** Corrected Slint's `Color::mix` weight parameter (`0.992` instead of `0.02`, which had mixed 98% white) and replaced `std::mem::forget(timer)` with a reusable `Rc<Timer>` for clean, invisible full-surface redraws.
- **More Resilient ECS `/24` Detection:** Added multi-path fallback across alternate Cloudflare IPs, AWS `checkip`, `api.ipify.org`, OpenDNS `myip.opendns.com`, and direct public adapter IPv4, with a clear message during National Internet blackouts.

## [2.5.2] - 2026-12-17

### Fixed
- **Minimize-to-Restore Black Paint Glitch:** Replaced the negligible `1%` brightness delta on dark backgrounds with a true `+2%` `#ffffff` mix (`mix(#ffffff, 0.02)`), combined with `InvalidateRect` and foreground/restore focus tracking so Slint's software renderer always repaints 100% of the window.
- **100% Reliable Window Titlebar Icon:** Matched the process's own visible `NetShift` HWND via PID + title, applied the `.ico` to both the Win32 Window Class (`SetClassLongPtrW`) and instance (`WM_SETICON`), and retried smoothly up to 10s plus on restore.
- **True ISP Detection for EDNS Subnet (ECS):** Fixed `Detect` querying Google DNS's own recursive egress (`172.253.x.x`) — now uses direct HTTPS IP trace (`1.1.1.1/cdn-cgi/trace` / `api.ipify.org`) to accurately detect your real local ISP `/24` prefix.
- **Alias Loop Protection & DRY Refactors:** Added `skip_proxy` loop guarding to `ResolveAlias` rules and extracted shared `send_ipc_ok` helper.

### Changed
- **Consistent Release Asset Naming & Collapsible Release Notes:** Renamed Windows packages to `NetShift-Windows-Setup.exe` and `NetShift-Windows-Portable.zip`, and upgraded release automation to embed structured `CHANGELOG.md` notes with collapsible `<details>` Downloads and SHA-256 Checksums sections.

## [2.5.1] - 2026-12-16

### Added
- **Alias / CDN Domain Resolution (`HostAction::ResolveAlias` & `GroupAction::ResolveAlias`):** Map any domain (or entire domain list) to look up and return the clean IPs of one or more secondary CDN/mirror domains (`alias://target1,target2 domain` in Bulk Editor) without recursive rule loops.
- **One-Click ECS Subnet Auto-Detect:** Added a `Detect` button and clear explanation under Settings → EDNS Subnet to auto-fill your current ISP `/24` prefix.

### Fixed
- **Cache Freshness & Flush Completeness:** Fixed `Serve-Stale` extending `stale_until` endlessly on repeated failed reads (capped strictly at 2 minutes after expiry), shortened `fastest_cache` TTL to 5 minutes, and updated `Flush DNS Cache` to purge both OS and NetShift in-memory DNS/pool caches simultaneously.
- **Inspector Line Check Layout:** Moved `Line Check` cleanly inline with the `Lookup` bar (zero idle gap) and rendered diagnostic metrics in a responsive 2×2 grid that never overflows narrow windows.
- **Clean Release Notes:** Automatically stripped `SSH/PGP SIGNATURE` blocks from signed annotated git tags in GitHub Releases.

## [2.5.0] - 2026-12-16

### Added
- **Cross-Platform Linux & macOS Support:**
  - **Linux (`x86_64`):** Native backend using `ip -j`, `nmcli`, `resolvectl`, `systemd` (`netshift-dns.service`), `pkexec`, XDG autostart, and Unix Domain Socket IPC (`/tmp/netshift-engine.sock`).
  - **macOS (`Apple Silicon` & `Intel`):** Native backend using `networksetup`, `ifconfig lo0 alias` (automatic `127.53.53.x` loopback binding), `dscacheutil`/`mDNSResponder`, `launchd` LaunchDaemon, `osascript` Finder dialogs, and Unix Domain Socket IPC.
- **Multi-OS Automated Release Pipeline:** Pushing any `v*` tag now builds, tests, lints, packages, and checksums Windows (`Setup.exe` & `Portable.zip`), Linux (`x86_64.tar.gz`), and macOS (`arm64.tar.gz` & `x86_64.tar.gz`) automatically.
- **Cross-Platform Self-Updater:** Extended SHA-256 verified updates to handle `.tar.gz` archives on Linux and macOS cleanly.

## [2.4.0] - 2026-12-15

### Added
- **Serve-Stale + Background Prefetch Cache (RFC 8767):** Serves hot DNS records in ~0.1ms and refreshes expiring entries silently in the background, dramatically boosting cache hit rates and browsing snappiness.
- **Zero-Latency Background Multi-IP Optimizer:** Returns the first DNS answer immediately (0ms wait) while racing distinct `/24` subnets asynchronously in the background and reordering the cached A records for subsequent lookups.
- **Adaptive (Live EWMA) Upstream Strategy:** Dynamically ranks healthy DNS upstreams by live exponential moving average latency.
- **EDNS0 Client Subnet (ECS) & Fast-Skip `HTTPS/SVCB` (`QTYPE 65`):** Optional RFC 7871 ECS injection for closer regional CDN IPs over DoH/Proxy, plus optional zero-delay skip of redundant `HTTPS/SVCB` queries.
- **Multi-Action Domain Lists (`Block` / `Bypass` / `Custom DNS` / `Proxy`):** Subscribe to massive domain lists for Split-DNS routing—not just adblocking—using the same ultra-compact 128-bit `CompactBlocklist` engine.
- **Line Quality, Path MTU & DNS Resolver Diagnostics:** Built-in Inspector diagnostic testing Router vs. Internet latency/jitter/loss, safe Path MTU (`DF` binary search), and visible external DNS resolver IP.

### Fixed
- **100% Reliable Window Titlebar Icon:** Replaced single-shot title search with PID-matched `EnumWindows` + automatic startup retry so the titlebar icon always loads even on busy cold boots.

## [2.3.0] - 2026-12-14

### Added
- **Master Enable/Pause Switches for Split-DNS & Adblock:** One-click toggles (ON by default) to pause/resume all Split-DNS rules or all Adblock blocklists instantaneously—pausing Adblock also frees in-memory blocklist RAM immediately and shows an `OFF` badge in the sidebar.
- **Edit Adblock Blocklists:** Edit any subscribed blocklist's display name or URL/file path directly (automatically re-fetching if the URL changed).
- **Backup & Restore (`.json`):** Native Windows Save/Open dialogs in Settings to export and restore all profiles, Split-DNS rules, blocklist subscriptions, and settings (with legacy v1.x migration and confirmation dialog).
- **Subtle Update Indicator:** Non-intrusive `↑ vX.Y.Z` pill in the sidebar header & `NEW` badge on Settings whenever a new GitHub release is available—clicking jumps straight to the Updates section.

## [2.2.1] - 2026-12-14

### Fixed
- **Zero-Flash Centered Startup:** Positioned the window at the DPI-aware screen center before showing (`Window::set_position`), eliminating the brief top-left startup flash.
- **Centered Engine Metrics Cards:** Centered labels, values, and subtitles inside the Overview `Engine Metrics` KPI cards.

## [2.2.0] - 2026-12-14

### Added
- **Native Right-Click Context Menus on All Inputs:** Cut, Copy, Paste, Select All, and Clear right-click menu + smooth horizontal auto-scroll inside every text input.
- **Configurable Live Log Buffer Capacity:** Choose how many DNS queries are retained in memory (`100`, `250`, `500`, `1000`, or `2000`) directly from DNS Inspector.
- **Reset Engine Statistics:** One-click `Reset Stats` button on Overview with confirmation dialog (resets live engine + `stats.json` counters while preserving Quick Switch usage history).
- **Local System Time in Logs & Blocklists:** Live DNS Inspector and Blocklist update timestamps now use exact Windows local time (`GetLocalTime`) instead of UTC.

### Fixed
- **Minimize-to-Restore Transparency Glitch:** Added automatic full-surface redraw trigger when restoring from minimized on Slint's software renderer.
- **Profile Editor Bleed-Through:** Switched Profile Editor to a full-workspace opaque view (zero background artifacts, more room for DNS Chain & Suggestions).
- **Bottom Empty Space Across All Pages:** Wrapped conditional tab views inside a single host container, reclaiming ~60px of vertical height on every page.
- **Long Text / URL Layout Overflow:** Constrained `NsInput` with `preferred-width: 0px` and horizontal cursor scrolling so long URLs never push buttons off-screen.
- **Tray Left-Click Menu Conflict:** Disabled menu popup on left-click (`.with_menu_on_left_click(false)`) so left-click opens NetShift cleanly and right-click opens the tray menu.
- **Overview Polish:** Fixed premature subtitle truncation, tightened the active connection Hero Card, and shortened `"Automatic (Windows Default)"` so it never truncates.

## [2.1.1] - 2026-12-13

### Fixed
- **Automatic Local Profile Resume:** Exiting from System Tray, stopping/restarting the Windows Service, or rebooting Windows (`WM_ENDSESSION`) now cleanly restores adapter DNS while preserving your active local profile so it resumes automatically on next launch or boot.
- **Overview Header Layout:** Restored adapter selector, Refresh, and Renew DHCP controls inline across from `Network Overview` without wasting vertical space or causing overlap at narrow widths / large scales.
- **Code Refactoring (DRY):** Consolidated blocklist download/URL normalization (`normalize_blocklist_url` & `fetch_and_store_blocklist`) and DNS kind mapping into single shared helpers.

## [2.1.0] - 2026-12-13

### Added
- **True Dark (AMOLED `#000000`) Theme** alongside upgraded WCAG AA+ high-contrast whole-pixel typography across all 5 themes for crisp readability.
- **Scheduled Auto-Update for Adblock Blocklists:** Configurable update interval (`Off`, `6h`, `12h`, `Daily`, `3d`, `Weekly`) running automatically in background & startup using your optional App Download Proxy.
- **Minimal Geometric Brand Identity:** New clean N-Shift monogram icon replacing generic lightning symbols across the UI, Windows `.ico`, and docs.
- **Confirmation Dialogs** for all destructive actions (Delete Blocklist, Delete Host Rule, Stop & Remove Windows Service).
- **Centered Window Startup & Crash/Power-Loss Auto-Recovery:** Window always opens centered on screen, panic hooks restore adapter DNS immediately, and startup auto-recovers or cleans dangling `127.53.53.x` DNS after abrupt power loss.

### Fixed
- Fixed installed edition not relaunching automatically after silent in-app self-update (`/S`).
- Fixed navigation indicator bar and pill badge clipping at large UI scales (`120%`–`130%`).

## [2.0.1] - 2026-12-13

### Added
- **LAN DNS Sharing (Port 53):** Optional setting allowing phones, TVs, and other devices on your local network to use your PC's LAN IP as an encrypted DNS & Adblock server (automatically configures a LocalSubnet-scoped Windows Firewall rule).
- **Persistent Engine Stats & Smart Quick Switch:** Query/cache/host/blocked counters now persist cleanly in `stats.json`, and Overview Quick Switch sorts automatically by Active → Pinned → Most Used.
- **App Download Proxy & Live UI Scale:** Configure an optional `socks5://` / `http://` proxy for GitHub updates & blocklist fetches, plus live `90%–130%` UI scaling.
- **5× Lower Blocklist Memory (`CompactBlocklist`):** Replaced `HashSet<String>` with a sorted 128-bit hash slice (~5.4 MB for 355k domains, zero per-domain heap allocations).

### Fixed
- Fixed `Reset Adapter to DHCP` leaving Tray Worker open when the adapter was already using DHCP.
- Updated `HaGeZi Multi Light` blocklist preset URL to official `raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/light.txt` (fixing HTTP 403).
- Fixed horizontal scrollbar overflow in the Profile Editor Drawer caused by wide suggestion chip rows.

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