# Security Policy

## Supported Versions

| Version | Supported |
| :--- | :---: |
| `2.9.x` | ✅ Active |
| `<= 2.8.x` | ❌ Superseded by `2.9.x` |

## Integrity & Privacy Guarantees

- NetShift contains **zero telemetry or analytics**.
- Official release binaries publish a **`SHA256SUMS.txt`** manifest. NetShift's built-in updater verifies SHA-256 checksums before applying updates.
- Configuration files are written atomically and stay strictly local (`%ProgramData%\NetShift\config.json` or portable `netshift.json`).

## Reporting a Vulnerability

If you discover a security issue (such as a DNS parsing crash, privilege escalation vector, IPC bypass, or updater flaw), please **do not** open a public issue with exploit details.

Instead, report it privately via **GitHub Security Advisories**:
- `https://github.com/NetForgeDev/NetShift/security/advisories/new`

Please include steps to reproduce, affected version, and OS / build / Android version. We aim to acknowledge reports within 48 hours.