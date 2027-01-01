# LocalHostProof-MCP v1.0.0

**Offline-first local sovereignty, zero-telemetry egress, local encrypted vault KDF/HKDF/AEAD, and self-hosted isolation verifier (`34` deterministic rules, OASIS SARIF `2.1.0`, `MIT`, zero runtime dependencies).**

Built primarily to run **100% locally and offline** in developer laptops, home-server stacks, and airgapped CI pipelines (Node.js 18+ or Python 3.10+ stdlib). An optional stateless Cloudflare Pages web demo (`https://localhostproof-mcp.pages.dev`) exposes zero-state read-only inspection over JSON-RPC 2.0 MCP with zero client JavaScript, zero cookies, and zero external requests.

## Why This Tool Exists

Self-hosted and local-first projects routinely suffer silent sovereignty regressions during routine maintenance:
- A frontend upgrade quietly injects Google Fonts, jsDelivr, or Sentry analytics.
- A Docker Compose change binds PostgreSQL (`5432`) or Redis (`6379`) to `0.0.0.0` instead of `127.0.0.1` or RFC 1918/4193 private networks.
- A local encrypted vault ships PBKDF2 below the OWASP `600,000`-iteration floor, reuses an IV/nonce, or saves keyfiles with `0644` permissions.

`LocalHostProof-MCP` turns those checks into a deterministic, zero-dependency, fail-closed CI gate and local MCP toolset.

## 34 Deterministic Rules (`6 + 6 + 6 + 16`)

| Engine / CLI Flag | Rule Range | Weight | Coverage |
|---|---|---:|---|
| `--verify-sovereignty` | `SOV-01..06` | `100` | Zero third-party analytics/ad beacons, no mandatory cloud IdP lock-in, zero external CDN/font leaks, open offline data export, signed reproducible updates, `0x00/0x01` Merkle build provenance |
| `--verify-vault` | `VLT-01..06` | `100` | OWASP PBKDF2-HMAC-SHA256 (`>=600k`) / Argon2id (`>=64 MiB`, `t>=3`), `>=16 B` salt & `>=12 B`/`24 B` AEAD nonces, AEAD-only ciphers, RFC 5869 HKDF-SHA256 KATs, E2EE sync metadata privacy, `>=128`-bit recovery key with `0600`/`0400` permissions |
| `--verify-isolation` | `HST-01..06` | `100` | Non-root non-privileged containers, strict RFC 1918 / RFC 4193 ULA / loopback DB bind verification (exact `172.16/12` & `fc00::/7` boundaries, blocking `0.0.0.0` WAN exposure), TLS `>=1.2` + HSTS + strict CSP, RFC 7636 PKCE `S256` verification, `read_only` rootfs + `cap_drop: ALL`, `mem_limit`/`pids_limit` & verified offline backups |
| `--audit-code [--sarif]` | `LHP-01..16` | `100` | Comment-stripped (`//`, `/* */`, `#`, `"""..."""`) polyglot static scanner (Docker Compose, Dockerfile, JS/TS, Python, YAML) emitting JSON or OASIS SARIF `2.1.0` |

## Quick Offline CLI Usage (Zero Cloud, Zero Deps)

```bash
# 1. Verify stage SHA-256 integrity & pre-import companion pins
node bin/localhostproof_cli.mjs --verify-stage

# 2. Run built-in official RFC 5869 / PBKDF2 / RFC 7636 / CIDR self-test
node bin/localhostproof_cli.mjs --self-test

# 3. Audit a self-hosted config or stack file and emit OASIS SARIF 2.1.0
node bin/localhostproof_cli.mjs --audit-code fixtures/hardened_selfhost_stack.js --sarif

# 4. Classify tricky RFC 1918 / RFC 4193 / Loopback bind addresses
node bin/localhostproof_cli.mjs --classify-bind 172.15.255.254
node bin/localhostproof_cli.mjs --classify-bind fd12:3456:789a::1

# 5. Verify dual-runtime bit-exact Python 3.10+ == JS ESM parity
python3 python/verify_cross_engine_parity.py
```

## Optional Stateless MCP Server Endpoints

- `GET /health` - JSON liveness & capability check (`telemetry: false`, `stateless: true`).
- `GET /.well-known/mcp/server-card.json` - Machine-readable MCP discovery card (`5/5` tools).
- `POST /mcp` - Stateless JSON-RPC 2.0 MCP endpoint (`64 KiB` body cap -> HTTP `413`):
  1. `verify_local_sovereignty`
  2. `verify_vault_kdf_aead`
  3. `verify_selfhost_isolation`
  4. `audit_selfhost_config_source`
  5. `list_localhostproof_rules`

## Honest Calibration Provenance

All scenario fixtures under `fixtures/` are explicitly marked `synthetic_calibration_fixture: true` and are paired with official NIST FIPS 180-4 SHA-256, RFC 5869 HKDF-SHA256, PBKDF2-HMAC-SHA256, and RFC 7636 Appendix B PKCE `S256` known-answer test vectors. They calibrate deterministic rule behavior rather than claiming live third-party telemetry captures.

## FUTO Grants Proposal

- **1-Page Proposal PDF**: `public/LocalHostProof_MCP_FUTO_25k_Proposal.pdf` (reproducible via `node tools/build_proposal_pdf.mjs --check`)
- **Full Application**: `docs/FUTO_25K_APPLICATION.md`
- **Funding Options**: **$5,000 USD 2-Month Microgrant Pilot** (aligned directly with FUTO's `$1,000-$5,000` Microgrant entry tier) OR **$25,000 USD 6-Month Full Roadmap** (`M1 $9,000`, `M2 $8,000`, `M3 $8,000`).
- **Author**: Nguyen Quang Huy (`duongynhi000005@gmail.com`) | License: `MIT`.
