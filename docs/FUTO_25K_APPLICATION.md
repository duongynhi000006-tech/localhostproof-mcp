# FUTO Grants Application - LocalHostProof-MCP v1.0.0

- **Program**: FUTO Grants (`https://futo.tech/grants`, intake `grantapps@futo.org`)
- **Funding Track Option A (Recommended Fast-Track)**: **$5,000 USD** - 2-Month Microgrant Phase-1 Pilot (fits FUTO's published `$1,000-$5,000` Microgrant tier for early-stage projects)
- **Funding Track Option B (Full Roadmap)**: **$25,000 USD** over 6 months (`M1 $9,000` Months 1-2 | `M2 $8,000` Months 3-4 | `M3 $8,000` Months 5-6)
- **Applicant**: Nguyen Quang Huy (independent systems & security engineer, remote from Vietnam; solo developer)
- **Contact**: `duongynhi000005@gmail.com`
- **Repository (MIT, 0 deps)**: `https://github.com/duongynhi000006-tech/localhostproof-mcp`
- **Optional Stateless Inspection Demo**: `https://localhostproof-mcp.pages.dev`
- **1-Page Proposal PDF**: `https://localhostproof-mcp.pages.dev/LocalHostProof_MCP_FUTO_25k_Proposal.pdf`
- **Prior Grant Funding / Equity**: `$0` prior funding | `0%` equity | `100%` open-source MIT

## 1. Why LocalHostProof-MCP Fits FUTO's Mission

FUTO funds practical open-source software that puts control of personal computing back into users' hands and resists Big-Tech centralization and surveillance. Today, developers who build local-first or self-hosted software still lack a single, lightweight, offline CI verification tool that prevents accidental privacy and isolation regressions before release:

1. **Silent Telemetry & CDN Creep**: An npm/PyPI update or UI PR quietly adds `fonts.googleapis.com`, `cdn.jsdelivr.net`, Google Analytics, Segment, or Sentry, leaking every self-hoster's IP and usage patterns to third-party ad/analytics servers.
2. **Broken Local Vault Defaults**: Apps market "local encrypted storage" while shipping weak PBKDF2 (`10,000` iterations instead of OWASP `600,000`), unauthenticated AES-ECB/CBC, static salts/nonces, or `0644` world-readable recovery keys.
3. **Accidental WAN Database Exposure**: Docker Compose templates bind PostgreSQL (`5432`), Redis (`6379`), or admin dashboards to `0.0.0.0` (or misconfigured non-RFC 1918 ranges like `172.32.x.x` / `fbff::1`) instead of loopback or private LAN/WireGuard subnets, or run containers as `root` with `privileged: true` and `/var/run/docker.sock`.

**LocalHostProof-MCP** is built **offline-CLI-first**: zero runtime dependencies, zero outbound network calls, zero telemetry, running cleanly on a developer laptop, home server, or airgapped CI runner. The optional stateless Cloudflare Pages endpoint exists solely so reviewers or editors can test the 5 JSON-RPC 2.0 MCP tools without installing anything locally.

## 2. What Already Works Today (v1.0.0)

Before asking for a single dollar, v1.0.0 is already built, tested, and verified bit-exact across two independent zero-dependency runtimes (Pure Web-Standard JS ESM and Pure Python 3.10+ stdlib):

- **34 Deterministic Rules (`6 + 6 + 6 + 16`)**:
  - `SOV-01..06` (Local Sovereignty): Zero telemetry/ad beacons, no mandatory proprietary cloud IdP lock-in, zero external CDN/font references, open-format offline export, no remote kill-switch or unsigned auto-updates, and `0x00/0x01` domain-separated SHA-256 Merkle build provenance.
  - `VLT-01..06` (Local Encrypted Vault KDF/HKDF/AEAD): OWASP PBKDF2-HMAC-SHA256 (`>=600,000`) & Argon2id (`>=64 MiB`, `t>=3`), `>=16 B` random salts & `>=12 B`/`24 B` unique AEAD nonces, AEAD-only ciphers, exact RFC 5869 HKDF-SHA256 derivation checks, E2EE sync metadata privacy, and `>=128`-bit recovery keys with owner-only `0600`/`0400` permissions.
  - `HST-01..06` (Self-Hosted Isolation & Auth): Non-root non-privileged containers, exact RFC 1918 (`10/8`, `172.16/12` rejecting `172.15.x`/`172.32.x`, `192.168/16`), RFC 6598 (`100.64/10`), RFC 4193 IPv6 ULA (`fc00::/7` rejecting `fbff::`/`fe00::`/`fca::`), RFC 4291 Link-Local (`fe80::/10`), loopback (`127/8`, `::1`), blocking `0.0.0.0`/`::` WAN binds on internal ports; TLS `>=1.2` + HSTS + strict CSP; RFC 7636 PKCE `S256` verification; `read_only` rootfs + `cap_drop: ALL`; `mem_limit`/`pids_limit` + verified offline backups.
  - `LHP-01..16` (Polyglot Static Config & Source Scanner): Comment-stripped (`//`, `/* */`, `#`, Python docstrings; `0` false positives on comments) scanner for Docker Compose, Dockerfile, JS/TS, Python, and YAML with OASIS SARIF `2.1.0` export.
- **Verification Discipline**: Official NIST FIPS 180-4 SHA-256, RFC 5869 HKDF-SHA256, PBKDF2-HMAC-SHA256, and RFC 7636 Appendix B PKCE `S256` known-answer test vectors, `24`-case CIDR boundary matrix, `12/12` canonical `Python == JS` bit-exact parity, fail-closed pre-import SHA-256 companion pinning (`O_NOFOLLOW` + POSIX non-world-writable checks), and honest `synthetic_calibration_fixture: true` labeling on all bundled scenario fixtures.

## 3. Roadmap & Budget Breakdown

### Option A - $5,000 USD Microgrant Phase-1 Pilot (2 Months, One-Time)
Designed for rapid FUTO Microgrant review with immediate, verifiable open-source impact:
- **Months 1-2 ($5,000)**:
  - Add dedicated structured parsers for Docker Compose v2/v3, Helm charts, Caddyfile, and Nginx configs to drive false positives below `1%`.
  - Run `LocalHostProof-MCP` against **25 widely used self-hosted open-source projects** (e.g., Immich, Vaultwarden, Paperless-ngx, Syncthing, Jellyfin, Stirling-PDF, FreshRSS, Navidrome, and FUTO-ecosystem self-hostable stacks), publishing a reproducible offline audit report and opening clean upstream hardening PRs.
  - Ship a drop-in GitHub Actions & Forgejo/Gitea Actions SARIF `2.1.0` workflow template.

### Option B - $25,000 USD Full 6-Month Roadmap (3 Milestones)
- **M1 - Months 1-2 ($9,000)**: Complete the full Pilot scope above, plus an **offline runtime egress verifier** (Linux namespace + PCAP/DNS capture analyzer) that runs a container or CLI offline during CI tests and fails if any unexpected third-party DNS lookup or external HTTPS beacon occurs.
- **M2 - Months 3-4 ($8,000)**: Expand audit coverage to **50 self-hosted repositories**, publish hardened local-first reference templates (Docker Compose + Caddy + SQLite/Argon2id/XChaCha20 vault + offline encrypted backup verifier), and add git `pre-commit` hooks blocking telemetry/CDN/0.0.0.0 regressions at commit time.
- **M3 - Months 5-6 ($8,000)**: Release reproducible single-binary offline CLI builds (Linux, macOS, Windows), zero-telemetry npm/PyPI packages, self-hoster verification badge specification, and maintainer documentation. Ongoing maintenance requires `$0/month` server infrastructure.

## 4. Sustainability & Remote Execution

- **Remote Solo Execution**: Built and maintained remotely from Vietnam with zero travel or office overhead (`100%` of grant funds support engineering time and reproducible open-source deliverables).
- **Zero Ongoing Cloud Bill**: Offline CLI + static documentation + optional free-tier stateless demo mean `$0/month` operational burn after the grant ends.
- **Open Forever**: All code, rules, parsers, and benchmark datasets remain MIT-licensed with zero telemetry and zero vendor lock-in.
