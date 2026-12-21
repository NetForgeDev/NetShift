<div align="center">

# NetShift

**English** | [فارسی](README.fa.md)

**A fast, ultra-lightweight, native network profile, encrypted DNS, Split-DNS, and routing manager for Windows, Linux, macOS, and Android.**  
Powered by a shared **Pure-Async Rust Core** with **Slint (Fluent Design 2)** on Desktop and **Jetpack Compose (Material 3)** on Android.

[![Release](https://img.shields.io/github/v/release/NetForgeDev/NetShift?style=flat-square&color=3b82f6)](https://github.com/NetForgeDev/NetShift/releases)
[![Downloads](https://img.shields.io/github/downloads/NetForgeDev/NetShift/total?style=flat-square&color=10b981)](https://github.com/NetForgeDev/NetShift/releases)
[![License: GPL-3.0](https://img.shields.io/badge/License-GPLv3-blue?style=flat-square)](LICENSE)
[![Platforms](https://img.shields.io/badge/Platform-Windows%20%7C%20Linux%20%7C%20macOS%20%7C%20Android-0078d4?style=flat-square)](#-installation)
[![Rust](https://img.shields.io/badge/Rust-Edition%202024-orange?style=flat-square)](Cargo.toml)

<br />

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/screenshot.png" />
  <source media="(prefers-color-scheme: light)" srcset="assets/screenshot.png" />
  <img alt="NetShift Interface" src="assets/screenshot.png" width="880" />
</picture>

</div>

---

## 🎯 Why NetShift?

Most desktop networking utilities either bundle heavy runtimes (Electron / WebView2 / .NET) or shell out to slow, locale-fragile PowerShell scripts. **NetShift** is engineered as a single statically-linked native executable with a decoupled headless engine:

| Metric | NetShift | Typical Electron / WebView2 Tool |
| :--- | :---: | :---: |
| **External Prerequisites** | **None** (Zero .NET / WebView2 / Python) | WebView2 / Chromium Runtime |
| **Background RAM (Tray / Service)** | **~4–6 MB** *(GUI unloads completely on close)* | 120–300+ MB |
| **Idle CPU Usage** | **~0.0%** *(Event-driven Win32 & async I/O)* | 1–3% |
| **Adapter Telemetry & DNS Apply** | **Instant** *(Native `iphlpapi` & Registry)* | Slow shell-outs (`netsh`/`powershell`) |
| **DNS Protocols** | **Plain, DoH, DoT, DoQ, SOCKS5/HTTP Proxy** | Often Plain / DoH only |

---

## ✨ Key Capabilities

### 🌐 Native Win32 Core & Smart Profiles
- **Full Adapter Telemetry:** Inspect IPv4/IPv6, subnet masks, default gateways, static/DHCP DNS, link speeds, interface metrics, adapter MAC, and **ARP Gateway MAC** instantly.
- **Default Internet Route Control:** Prioritize Ethernet, Wi-Fi, or USB tethering (`Metric = 1`) with one click, plus native Win32 **DHCP Lease Renew** and **DNS Cache Flush**.
- **Smart Auto-Switch:** Automatically activate profiles based on **Wi-Fi SSID**, **Adapter Link-Up**, or **Gateway MAC Address** (works seamlessly over wired Ethernet too!).
- **Safety Rollback & Emergency Recovery:** Static IP changes include an automatic countdown rollback banner, plus an `emergency_snapshot.json` safeguard that restores your original adapter configuration cleanly after unexpected power loss or shutdown.

### 🔐 Pure-Async Encrypted DNS Engine
- **Multi-Protocol Failover Chain:** Combine unlimited **Plain IP (v4/v6)**, **DoH (HTTPS)**, **DoT (TLS 1.3)**, **DoQ (QUIC)**, and **SOCKS5 / HTTP Proxy** upstreams per profile.
- **Flexible Routing Strategies:** Choose between **Ordered Failover** (with automatic circuit breaker), **Parallel Fastest Race** (queries top 2 healthy upstreams simultaneously), or **Round-Robin Load Balance**.
- **True Async Connection Pooling:** Persistent keep-alive pools for DoH, DoT, DoQ (IPv4 & IPv6), and SOCKS5/HTTP proxies with zero thread-per-query overhead.
- **Speed & Reliability Optimizations:**
  - Bounded **LRU TTL Cache** + **Singleflight Request Coalescing** (deduplicates concurrent browser bursts).
  - Automatic **UDP → TCP fallback** on truncated (`TC`) DNS responses.
  - Configurable **Poison / Filter IP protection** (IPv4 & IPv6 exact IPs or CIDRs).
  - Optional **Fastest-IP Reordering** (probes multi-IP `A` records and moves the fastest IP first without dropping fallback IPs).
  - **IPv4/IPv6 PID Loop Guard** preventing proxy routing loops, plus automatic IPv6 skip when no IPv6 gateway exists.

### 🛡️ Split-DNS, Hosts & Blocklist Rule Groups
- **Expressive Domain Matching:** Exact domains, `*.subdomains`, `**.apex-and-subdomains`, and `~keyword` matching with deterministic specificity ordering.
- **7 Composable Rule Actions:** `Static IP(s)`, `Block` (`0.0.0.0` / `::` / `NXDOMAIN`), `Custom DNS Server` (IP or DoH), `SOCKS5 / HTTP Proxy`, `Bypass` (direct system DNS), `ResolveAlias` (`alias://`), and `IP Priority` (`prefer://v4|v6|auto`).
- **Dedicated Adblock & Blocklists Tab (`O(1)` Engine):** Subscribe to built-in global presets (OISD, StevenBlack, AdGuard, HaGeZi) or any custom URL/file supporting `/etc/hosts`, Adblock (`||domain^` + `@@||` exceptions), wildcards, `dnsmasq`, and `RPZ` — runs 100% in memory without ever modifying Windows' `hosts` file.
- **Multi-line Bulk Editor & Live Match Tester.**

### 🔍 DNS Inspector, Diagnostics & Power-User UX
- **Fluent Design 2 + Linear UI:** Built with **Slint** featuring 5 curated themes (`Fluent Dark`, `True Dark` AMOLED, `Fluent Light`, `Midnight Blue`, `Nord Slate`), vector SVG icons, slide-over profile editor drawer, and **`Ctrl+K` Command Palette**.
- **Live DNS Inspector:** Opt-in zero-overhead traffic table with instant filtering and **1-click `Block` / `Bypass`** rule creation right from any live query row.
- **Built-in DNS Lookup (`dig`) & Protocol Benchmarker:** Measure real end-to-end RTT latency across **DoH, DoT, DoQ, Proxy, and Plain UDP** concurrently.
- **Decoupled Low-RAM Architecture:** Closing the window unloads the GUI completely while either the **Lightweight Tray Worker** (with profile quick-switch menu) or the **Windows Service (`NetShiftDns`)** keeps running seamlessly—connected to GUI & CLI via **Windows Named Pipe IPC**.

---

## 🏗️ Architecture

```mermaid
flowchart LR
    Apps["Windows Apps & OS Resolver"] -->|"UDP / TCP :53 (127.53.53.1 / ::1)"| Engine["Pure-Async DNS Engine"]
    subgraph Host["Headless Engine Host (~4–6 MB RAM · Tray Worker or Windows Service)"]
        Engine --> Rules["Hosts, Split-DNS & Blocklists"]
        Rules -->|Miss| Cache["LRU Cache + Singleflight"]
        Cache -->|Miss| Guard["PID Loop Guard & Strategy"]
        Guard --> Pool["Pooled Upstreams (DoH / DoT / DoQ / Proxy / UDP)"]
        Pool --> Filter["Poison IP Filter & Fastest-IP Reorder"]
        IPC["Named Pipe IPC Server"] <--> Engine
        Mon["Win32 NetworkMonitor & Auto-Switch"] --> Engine
    end
    GUI["Slint Fluent GUI (On-Demand)"] <-->|"\\.\pipe\NetShift.Engine.v2"| IPC
    CLI["NetShift CLI"] <-->|"\\.\pipe\NetShift.Engine.v2"| IPC
```

---

## 📦 Installation

### Option 1: Windows Installer (Recommended)
Download **`NetShift-Windows-Setup.exe`** from the [Latest Release](https://github.com/NetForgeDev/NetShift/releases/latest) and run it.

### Option 2: Windows Portable Edition
Download **`NetShift-Windows-Portable.zip`**, extract it anywhere, and run `NetShift.exe`.  
*(Presence of `.portable` or `netshift.json` alongside `NetShift.exe` keeps all settings strictly portable.)*

### Option 3: Android (APK)
- **Android 8.0+:** Download **`NetShift-Android-arm64-v8a.apk`** (for modern phones), `NetShift-Android-armeabi-v7a.apk` (32-bit), `NetShift-Android-x86_64.apk`, or `NetShift-Android-universal.apk`.
- Supports **two modes**: **DNS-only `VpnService`** (with Per-App VPN Bypass & Quick Settings Tile) or **Local Listener Only (`127.0.0.1:1053`)** with `VpnService` turned OFF so you can use NetShift's DNS/Adblock engine alongside any external TUN VPN app (`v2rayNG`, `NekoBox`, `WireGuard`).

### Option 4: Linux & macOS
- **Linux (`x86_64`):** Download `NetShift-Linux-x86_64.tar.gz`, extract, and run `./NetShift` (uses `NetworkManager` / `systemd-resolved` / `systemd`).
- **macOS (`arm64` / `x86_64`):** Download `NetShift-macOS-arm64.tar.gz` or `NetShift-macOS-x86_64.tar.gz`, extract, and run `./NetShift` (uses `networksetup` / `launchd` and automatically binds the `lo0` loopback alias).

### Option 5: Build from Source
Requires **Rust 1.88+** on Windows 10/11, Linux (`libfontconfig1-dev libxkbcommon-dev`), or macOS:

```powershell
git clone https://github.com/NetForgeDev/NetShift.git
cd NetShift
cargo test
cargo clippy --all-targets -- -D warnings
cargo build --release
```

The standalone binary will be created at `target\release\NetShift.exe`.

---

## ⌨️ CLI Reference

NetShift ships with a fast CLI that communicates seamlessly with the running engine over IPC:

```powershell
# Show adapters, default route, and live engine telemetry
NetShift.exe status
NetShift.exe status --json

# Switch to a saved profile
NetShift.exe switch "Cloudflare"

# Run a DNS lookup through the live engine (shows route, status, and RTT)
NetShift.exe lookup cloudflare.com A
NetShift.exe lookup cloudflare.com HTTPS

# Reset an adapter back to automatic DHCP
NetShift.exe reset "Wi-Fi"

# Flush the Windows DNS resolver cache
NetShift.exe flush-dns
```

---

## 🔒 Security & Privacy

- **100% Local & Open Source:** Zero analytics, telemetry, or external background calls (except explicit GitHub update checks, which can be disabled in Settings).
- **SHA-256 Verified Self-Updater:** Downloads are verified against the release's `SHA256SUMS.txt` before execution or binary swap.
- See [SECURITY.md](SECURITY.md) for reporting vulnerabilities.

## 📄 License

Distributed under the **GNU General Public License v3.0 (`GPL-3.0-only`)**. See [LICENSE](LICENSE) for full details.