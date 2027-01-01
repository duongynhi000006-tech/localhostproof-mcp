# LocalHostProof-MCP v1.0.0 - Threat Model & Sovereignty Specification

## 1. Threat Actors & Failure Modes Addressed

LocalHostProof-MCP assumes an adversarial default environment where developer dependencies, container defaults, and third-party SaaS SDKs steadily erode user sovereignty unless mechanically checked on every build:

1. **Passive Surveillance & IP Leakage (`SOV-01`, `SOV-03`, `LHP-01`, `LHP-02`, `LHP-10`)**:
   - Analytics beacons (`google-analytics.com`, `segment.io`, `mixpanel.com`, `sentry.io`, `hotjar.com`, `datadoghq.com`, `posthog.com`) and third-party web-font/JS CDNs (`fonts.googleapis.com`, `cdn.jsdelivr.net`, `unpkg.com`, `cdnjs.cloudflare.com`) expose self-hosted users' IP addresses and activity timelines to external corporations.
2. **Cloud Lock-In & Forced Updates (`SOV-02`, `SOV-04`, `SOV-05`, `SOV-06`)**:
   - Mandatory third-party IdP logins (`accounts.google.com`, `auth0.com`, `clerk.dev`, `firebaseauth.googleapis.com`), proprietary non-exportable storage formats, remote kill-switches, and silent unsigned updates revoke user ownership.
   - `SOV-06` verifies `0x00` leaf-prefixed / `0x01` internal-node-prefixed SHA-256 Merkle roots and inclusion proofs over build artifact manifests (preventing second-preimage tree-forging attacks).
3. **Weak Local Vault Key Derivation & Nonce Misuse (`VLT-01..06`, `LHP-06`, `LHP-07`, `LHP-08`, `LHP-16`)**:
   - Enforces OWASP 2023+ minimums: `PBKDF2-HMAC-SHA256 >= 600,000` iterations or `Argon2id >= 65,536 KiB` (`64 MiB`) memory and `>= 3` iterations.
   - Verifies unique `>= 16`-byte salts, `>= 12`-byte AES-GCM / `>= 24`-byte XChaCha20-Poly1305 unique per-record nonces, AEAD-only cipher modes, RFC 5869 HKDF-SHA256 domain separation & exact KAT derivation, encrypted sync filenames/local-only search index, and `>= 128`-bit recovery keys with owner-only POSIX `0600`/`0400` permissions (`(mode & 0o077) == 0`).
4. **Accidental WAN Exposure & Container Breakout (`HST-01..06`, `LHP-03`, `LHP-04`, `LHP-05`, `LHP-11`, `LHP-12`, `LHP-13`, `LHP-14`, `LHP-15`)**:
   - Blocks UID `0` (`USER root`), `privileged: true`, `network_mode: host`, `/var/run/docker.sock`, missing `read_only: true` / `cap_drop: [ALL]` / `no-new-privileges`.
   - Implements exact CIDR classification (`classifyBindAddress`) across IPv4 loopback (`127.0.0.0/8`), IPv6 loopback (`::1`), IPv4-mapped IPv6 (`::ffff:*`), RFC 1918 (`10.0.0.0/8`, `172.16.0.0/12` strictly rejecting `172.15.x` and `172.32.x`, `192.168.0.0/16`), RFC 6598 WireGuard/Tailscale mesh (`100.64.0.0/10` strictly rejecting `100.63.x` and `100.128.x`), RFC 4193 IPv6 ULA (`fc00::/7`, exact first hextet `0xfc00..0xfdff`, rejecting `fbff::`, `fe00::`, and `fca::`), and RFC 4291 Link-Local (`fe80::/10`, `0xfe80..0xfebf`), flagging any internal DB/cache/admin port (`5432, 3306, 6379, 27017, 9200, 9300, 11211, 2379, 2375, 8081, 9090`) bound to `0.0.0.0`, `::`, `*`, or public IPs.
   - Verifies RFC 7636 PKCE `S256` (`Base64URL(SHA-256(code_verifier)) == code_challenge`), TLS `>= 1.2`, HSTS, certificate verification, and strict CSP without `unsafe-inline`/`unsafe-eval`.

## 2. Verifier Self-Hardening & Fail-Closed Guarantees

1. **Pre-Import Companion SHA-256 Pinning (`bin/localhostproof_cli.mjs`)**:
   - Before dynamically importing any module under `lib/`, the CLI validates `lstat` (rejecting symlinks and non-files), checks POSIX non-world-writable bits (`(mode & 0o002) == 0`), opens each companion with `O_RDONLY | O_NOFOLLOW`, and verifies exact SHA-256 against hardcoded `COMPANION_SHA256_PINS`. Simultaneous tampering of a companion file AND `SHA256SUMS.txt` still fails closed (`rc=2`).
2. **Upfront `--out-json` Path Firewall**:
   - Validated before `--version` or any analysis runs: requires `.json` suffix, blocks `.csv`, blocks sensitive filenames (`.env`, `secret`, `passwd`, `shadow`, `id_rsa`, `credential`), blocks system directories (`/etc`, `/usr`, `/root`, `C:\Windows`, etc.), blocks Windows drive-root writes, blocks writing inside the immutable stage directory, and blocks symlink path components.
3. **Zero-Runtime-Dependency Dual-Runtime Parity**:
   - `lib/lhp_kdf_primitives.mjs` + `lib/lhp_engine.mjs` (pure Web-Standard JS ESM, zero Node-specific globals) and `python/lhp_kdf_primitives.py` + `python/lhp_engine.py` (pure Python 3.10+ stdlib, zero `ast.Assert`, zero bare `except`) produce bit-exact canonical JSON across all `12/12` verification sections.
4. **Comment-Stripped Polyglot Static Scanning**:
   - `stripCommentsPreserveLines` strips `//`, `/* */`, `#`, and Python `"""..."""`/`'''...'''` docstrings while preserving string literals (so `https://` URLs inside strings are scanned accurately) and line numbers for OASIS SARIF `2.1.0` `startLine` reporting.
