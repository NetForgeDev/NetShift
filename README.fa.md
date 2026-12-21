<div dir="rtl">

<div align="center">

# NetShift

[English](README.md) | **فارسی**

**مدیریت سریع، فوق‌العاده سبک و بومی پروفایل‌های شبکه، DNS رمزنگاری‌شده، Split-DNS و اولویت اینترنت در ویندوز، لینوکس، مک و اندروید.**  
دارای **هسته مشترک Rust** با رابط کاربری بومی **Slint (Fluent Design 2)** در دسکتاپ و **Jetpack Compose (Material 3)** در اندروید.

[![Release](https://img.shields.io/github/v/release/NetForgeDev/NetShift?style=flat-square&color=3b82f6)](https://github.com/NetForgeDev/NetShift/releases)
[![Downloads](https://img.shields.io/github/downloads/NetForgeDev/NetShift/total?style=flat-square&color=10b981)](https://github.com/NetForgeDev/NetShift/releases)
[![License: GPL-3.0](https://img.shields.io/badge/License-GPLv3-blue?style=flat-square)](LICENSE)
[![Platforms](https://img.shields.io/badge/Platform-Windows%20%7C%20Linux%20%7C%20macOS%20%7C%20Android-0078d4?style=flat-square)](#-نصب-و-اجرا)

<br />

![تصویر محیط NetShift](assets/screenshot.png)

</div>

---

## 🎯 چرا NetShift؟

بیشتر ابزارهای دسکتاپ شبکه یا وابسته به موتورهای سنگین (مثل Electron، WebView2 یا .NET) هستند یا از اسکریپت‌های کند و وابسته به زبان ویندوز (PowerShell) استفاده می‌کنند. **NetShift** به صورت یک فایل اجرایی مستقل و بومی با معماری تفکیک‌شده طراحی شده است:

| معیار | NetShift | ابزارهای مبتنی بر Electron / WebView2 |
| :--- | :---: | :---: |
| **پیش‌نیاز خارجی روی ویندوز** | **هیچ‌چیز** (بدون .NET / WebView2 / Python) | نیازمند WebView2 یا Chromium |
| **مصرف رم در پس‌زمینه (Tray / Service)** | **~۴ تا ۶ مگابایت** *(خروج کامل GUI هنگام بستن پنجره)* | ۱۲۰ تا ۳۰۰+ مگابایت |
| **مصرف CPU در حالت بیکار** | **~۰.۰٪** *(رویدادمحور و تمام-Async)* | ۱ تا ۳٪ |
| **خواندن و اعمال تنظیمات شبکه** | **آنی** *(Win32 `iphlpapi` و Registry)* | کند و وابسته به شل |
| **پروتکل‌های DNS** | **Plain, DoH, DoT, DoQ, SOCKS5/HTTP Proxy** | اغلب محدود به Plain یا DoH |

---

## ✨ امکانات کلیدی

- **هسته بومی Win32 و داشبورد کامل شبکه:** نمایش لحظه‌ای IPv4/IPv6، Gateway، DNS، سرعت لینک، MAC کارت شبکه، **MAC آدرس Gateway (از ARP)**، تعیین کارت پیش‌فرض اینترنت (`Metric = 1`) و تجدید DHCP (`Renew DHCP`).
- **موتور DNS تمام-Async با Connection Pooling واقعی:**
  - زنجیره نامحدود **Plain IP**، **DoH**، **DoT (TLS 1.3)**، **DoQ (QUIC روی IPv4/IPv6)** و **SOCKS5 / HTTP Proxy**.
  - ۳ استراتژی مسیریابی: **Ordered Failover** (با Circuit Breaker خودکار)، **Parallel Fastest Race** (مسابقه همزمان ۲ سرور برتر) و **Round-Robin**.
  - کش هوشمند **LRU TTL** + **Singleflight** (تجمیع کوئری‌های همزمان تکراری)، Fallback خودکار UDP→TCP، محافظت در برابر **Poison / Filter IP** (IPv4 و IPv6) و جابه‌جایی هوشمند سریع‌ترین IP به جایگاه اول.
- **قوانین Hosts، Split-DNS و لیست‌های مسدودسازی (Blocklists):**
  - پشتیبانی از ۷ اکشن ترکیب‌پذیر: `Static IP`، `Block` (`0.0.0.0`/`::`/`NXDOMAIN`)، `Custom DNS`، `Proxy`، `Bypass`، `ResolveAlias` و `IP Priority` با تطبیق دقیق (`*.`، `**.` و `~keyword`).
  - **بخش اختصاصی Adblock & Blocklists (موتور `O(1)` در حافظه):** افزودن لیست‌های آماده جهانی (OISD، StevenBlack، AdGuard، HaGeZi) یا لینک/فایل دلخواه با پشتیبانی از فرمت‌های `/etc/hosts`، Adblock (`||domain^` و استثنای `@@||`)، Wildcard، `dnsmasq` و `RPZ` — بدون هیچ‌گونه دستکاری فایل `hosts` ویندوز.
- **تغییر خودکار هوشمند (Auto-Switch):** سوییچ خودکار پروفایل بر اساس **Wi-Fi SSID**، **اتصال آداپتور** یا **Gateway MAC Address** (کارآمد حتی روی کابل LAN).
- **معماری فوق‌سبک پس‌زمینه با Named Pipe IPC:** با بستن پنجره، کل حافظه رابط کاربری آزاد می‌شود و فقط **Tray Worker (~۴ مگابایت رم با منوی سوییچ سریع)** یا **Windows Service (`NetShiftDns`)** در پس‌زمینه فعال می‌ماند و هنگام باز کردن مجدد برنامه، آمار زنده و **DNS Inspector** (همراه با افزودن قانون `Block` / `Bypass` با ۱ کلیک و ابزار داخلی `Lookup`) بلافاصله در دسترس است.
- **رابط کاربری مدرن و ابزارهای حرفه‌ای:** طراحی Fluent Design 2 با ۵ تم (`Fluent Dark`، `True Dark` AMOLED، `Fluent Light`، `Midnight`، `Nord`)، **Command Palette (`Ctrl+K`)**، بنچمارک واقعی پروتکل‌ها (DoH/DoT/DoQ/Proxy)، بازیابی ایمن `Emergency Snapshot`، و آپدیتر خودکار با **تایید هش SHA-256**.

---

## 📦 نصب و اجرا

- **ویندوز (نصبی / پرتابل):** فایل `NetShift-Windows-Setup.exe` یا `NetShift-Windows-Portable.zip` را از [بخش Releases](https://github.com/NetForgeDev/NetShift/releases/latest) دریافت کنید (ویندوز ۱۰ بیلد 19041+ / ویندوز ۱۱، بدون پیش‌نیاز).
- **لینوکس (`x86_64`):** فایل `NetShift-Linux-x86_64.tar.gz` را استخراج و اجرا کنید (سازگار با `NetworkManager`، `systemd-resolved` و `systemd`).
- **مک (`Apple Silicon / Intel`):** فایل `NetShift-macOS-arm64.tar.gz` یا `NetShift-macOS-x86_64.tar.gz` را استخراج و اجرا کنید.
- **اندروید (۸.۰ به بالا):** فایل **`NetShift-Android-arm64-v8a.apk`** (گوشی‌های جدید) یا `NetShift-Android-universal.apk` را نصب کنید؛ با پشتیبانی از **هر دو حالت `VpnService`** (همراه با Per-App Bypass و Tile نوار اعلان) و **حالت `Local Listener 127.0.0.1:1053`** (بدون نیاز به VPN برای استفاده کنار `v2rayNG` / `NekoBox`).

<div dir="ltr">

```powershell
# Build from source (Rust 1.88+)
cargo test
cargo clippy --all-targets -- -D warnings
cargo build --release
```

</div>

## 📄 لایسنس

این پروژه تحت لایسنس **GNU General Public License v3.0 (`GPL-3.0-only`)** منتشر شده است.

</div>