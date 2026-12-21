# Contributing to NetShift

Thank you for your interest in contributing to **NetShift**!

## Development Prerequisites
- Windows 10 (Build 19041+) / 11 (x64), Linux (x86_64), macOS, or Android NDK (for `netshift-android`)
- Rust toolchain `1.88+` (`rustup`)

## Local Checks (Required Before Opening a PR)

```powershell
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
```

## Architecture Guidelines
- Keep `crates/netshift-core/src/domain/` 100% pure Rust (no OS, UI, or filesystem dependencies).
- Keep all `unsafe` Win32 calls isolated inside small, well-scoped helpers in `src/platform/windows/`.
- Do not introduce heavy runtime dependencies (WebView2, PowerShell shell-outs, etc.).
- Keep background RAM and binary size minimal.