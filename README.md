<div align="center">

# ⚡ NetShift

**English** | [فارسی](README.fa.md)

A fast, zero-dependency, native Windows network profile, DNS, and routing manager written in Rust (`iced` + Win32 API).

[![License: GPL-3.0](https://img.shields.io/badge/License-GPLv3-blue.svg)](LICENSE)
[![Platform: Windows 10/11](https://img.shields.io/badge/Platform-Windows%2010%202004%2B%20%7C%2011-0078D6.svg)](#system-requirements)
[![Built with Rust](https://img.shields.io/badge/Rust-2024-orange.svg)](https://www.rust-lang.org/)

![NetShift Screenshot](assets/screenshot.png)

</div>

## ✨ Features

- **Native Win32 Core (Zero Shell-out Overhead):** Reads adapter telemetry, DHCP/Static state, link speed, and static DNS directly via `iphlpapi` and Windows Registry—locale-independent and instant.
- **Smart Physical Adapter Detection:** Automatically distinguishes physical NICs from virtual/VPN TUN adapters (`WireGuard`, `sing-box`, `Wintun`, `vEthernet`, `Hyper-V`).
- **DNS Priority & Fallback:** Preserves active `DNS Only` profiles when applying `Static IP` profiles and gracefully reverts to fallback DNS on reset.
- **Integrated Profile Benchmark & Sorting:** Measure live UDP DNS or ICMP gateway latency across all profiles in one click and toggle sorting by fastest ping.
- **Safety Net & Undo:** Optional 15-second rollback countdown on Static IP changes, one-click snapshot Undo, and confirmation dialogs for critical actions.
- **Wi-Fi SSID Auto-Switch:** Automatically apply profiles when connecting to configured wireless networks (via native WLAN API).
- **Customizable UI:** 4 built-in themes (`Obsidian Dark`, `Midnight Blue`, `Nord Slate`, `Daylight`), live UI scaling (`95%`–`128%`), and floating toast notifications.
- **Self-Updater & CLI:** Checks [GitHub Releases](https://github.com/NetForgeDev/NetShift/releases) for in-place updates and supports CLI automation (`netshift apply <name>`, `netshift reset <adapter>`, `netshift status`, `netshift flush-dns`).

## 💻 System Requirements

- **Windows 10 (Version 2004 / Build 19041 or newer, 64-bit)** or **Windows 11**.
- **No external runtime required** (standalone statically linked binary; no Python, .NET, WebView2, or VC++ Redistributable needed).

## 🚀 Build from Source

```powershell
cargo test
cargo clippy --all-targets -- -D warnings
cargo build --release
```

## 📄 License

Distributed under the **GNU General Public License v3.0**. See [LICENSE](LICENSE) for full terms.