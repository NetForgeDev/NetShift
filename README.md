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

- **Native Win32 Core:** Reads adapter telemetry, DHCP/Static state, link speed, and static DNS directly via `iphlpapi` and Windows Registry—locale-independent and instant.
- **Encrypted & Proxy DNS:** Full support for **Plain**, **DoH**, **DoT (TLS 1.3)**, **DoQ (QUIC)**, and **SOCKS5 / HTTP Proxy DNS** (including DoH tunneled over SOCKS5/HTTP).
- **OS-Aware Execution:** Uses **Native Windows 11 DoH** automatically when supported (zero background process), or routes seamlessly through the conflict-free **Local DNS Engine (`127.53.53.1:53` + `[::1]:53`)** on Windows 10 and unsupported builds.
- **Internal Hosts & Split-DNS Rules:** Map exact domains, `*.subdomains`, or `**.domain` to single/multiple IPs, custom DNS servers, or specific SOCKS5/HTTP proxies—with a multi-line **Bulk Editor**, `/etc/hosts` import, and live match testing.
- **Headless Service or Smart Tray:** Run the local DNS engine as a lightweight **Windows Service** (`NetShiftDns`) or smart **System Tray** (only stays in tray while the in-app engine is active).
- **Per-Profile Auto-Switch:** Trigger profiles automatically on **any adapter connect** (Ethernet, USB, VPN, Wi-Fi) or **Wi-Fi SSID**.
- **Power-User UX:** Concurrent UDP DNS & ICMP latency benchmarking, ping sorting, right-click Cut/Copy/Paste menu, learning autocomplete suggestions, 15s Static IP rollback safety net, and 4 customizable themes with live UI scaling.
- **Portable & Installer Editions:** Available as `NetShift-Setup.exe` (NSIS installer) and `NetShift-Portable.zip`, with edition-aware self-updates from [GitHub Releases](https://github.com/NetForgeDev/NetShift/releases).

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