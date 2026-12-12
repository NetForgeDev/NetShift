<div align="center">

# ⚡ NetShift

**English** | [فارسی](README.fa.md)

A fast, lightweight, native Windows network profile, encrypted DNS, Split-DNS, and routing manager written in Rust (`iced` + Win32 API).

[![License: GPL-3.0](https://img.shields.io/badge/License-GPLv3-blue.svg)](LICENSE)
[![Platform: Windows 10/11](https://img.shields.io/badge/Platform-Windows%2010%202004%2B%20%7C%2011-0078D6.svg)](#system-requirements)
[![Built with Rust](https://img.shields.io/badge/Rust-2024-orange.svg)](https://www.rust-lang.org/)

![NetShift Screenshot](assets/screenshot.png)

</div>

## ✨ Features

- **Native Win32 Core:** Reads and applies adapter telemetry, DHCP/Static IP, metric priority, and DNS directly via `iphlpapi` and Windows Registry—locale-independent and instant.
- **Ordered Multi-DNS Failover Chain:** Add unlimited **Plain**, **DoH**, **DoT (TLS 1.3)**, **DoQ (QUIC)**, and **SOCKS5 / HTTP Proxy** DNS entries per profile with drag-and-drop ordering, per-entry toggle/edit, and automatic circuit-breaker failover.
- **OS-Aware Execution:** Automatically uses **Native Windows DoH** when supported by the OS (zero background daemon), or routes through the conflict-free **Local DNS Engine (`127.53.53.1:53`)** on Windows 10 and advanced protocols.
- **Internal Hosts & Split-DNS Rules:** Map exact domains, `*.subdomains`, or `**.domain` to single/multiple IPs, custom DNS servers, specific proxies, or direct `Bypass`—with a multi-line **Bulk Editor**, `/etc/hosts` import, and match tester.
- **Resilient Proxy & IP Filtering:** Persistent SOCKS5/TCP connection pooling, PID-aware proxy loop protection, configurable **Poison / Filter IP** detection (exact IP or CIDR), optional **Fastest-IP** selector, and automatic IPv6 skip when no IPv6 route exists.
- **Headless Service or Smart Tray:** Run the local DNS engine as a lightweight **Windows Service** (`NetShiftDns`) or smart **System Tray** with seamless hot-handoff, single-instance lock, and automatic DNS cleanup on exit/shutdown.
- **Power-User UX:** Concurrent DNS/ICMP benchmarking, ping sorting, right-click Copy/Paste, learning autocomplete, opt-in zero-lag live DNS log viewer, 4 themes, live UI scaling, and edition-aware self-updates (`NetShift-Setup.exe` & `NetShift-Portable.zip`).

## 💻 System Requirements & Build

- **Windows 10 (Version 2004 / Build 19041 or newer, 64-bit)** or **Windows 11**.
- **Zero external runtime required** (statically linked CRT; no Python, .NET, WebView2, or VC++ Redistributable needed).

```powershell
cargo test
cargo clippy --all-targets -- -D warnings
cargo build --release
```

## 📄 License

Distributed under the **GNU General Public License v3.0**. See [LICENSE](LICENSE) for full terms.