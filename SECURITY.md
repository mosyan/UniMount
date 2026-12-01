# Security Policy

## Supported Versions

| Version | Supported |
| :--- | :--- |
| `1.0.x` | ✅ Active support |
| `< 1.0.0` | ❌ Unsupported |

## Security Architecture

Because **UniMount** operates a privileged Root LaunchDaemon (`unimountd`) for mounting filesystems and handling disk/encryption operations:

- **Zero Shell Interpolation:** Disk probes, FUSE mounts, and encrypted unlock commands (`dislocker`, `veracrypt`, `hvf-linux-bridge.sh`) execute via explicit argument arrays or `stdin_data`/environment variables rather than shell string interpolation.
- **0600 Temporary Payloads:** CLI fallback payloads use exclusive `0o600` temporary files deleted inside `ensure` blocks.
- **Forensic 0-Bit Write-Blocker:** Enforces `rdonly` + `noatime` and rejects explicit RW mount requests when Write-Blocker or Forensic Profile is active.
- **Atomic Configuration Writes:** Daemon configuration and active mount registries are protected by mutex locks and atomic rename writes.

## Reporting a Vulnerability

If you discover a security vulnerability in **UniMount**, please **do not open a public issue**. Instead, report it privately via:

- **GitHub Security Advisories:** `https://github.com/mosyans/UniMount/security/advisories/new`
- **Maintainer Contact:** Mochamad Syaiful Anwar (`2023.syaiful.anwar@student.unsia.ac.id`) / Contributor `@mosyan` (`cipooel_4321@yahoo.com`)

Please include steps to reproduce, macOS version/architecture (`arm64` or `x86_64`), and relevant logs (`unimount debug-bundle`).
