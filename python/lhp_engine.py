"""LocalHostProof-MCP v1.0.0 - Pure Python 3.10+ stdlib Verifier Engine.

Bit-exact mirror of lib/lhp_engine.mjs covering all 34 deterministic rules
(SOV-01..06, VLT-01..06, HST-01..06, LHP-01..16) and OASIS SARIF 2.1.0 output.
Zero third-party dependencies, zero ast.Assert, zero bare except.
"""

from __future__ import annotations

import math
import re
from typing import Any

from lhp_kdf_primitives import (
    classify_bind_address,
    compute_pkce_s256_challenge,
    hkdf_sha256_hex,
    merkle_root_from_canonical_items,
    verify_merkle_inclusion_proof,
)

LOCALHOSTPROOF_VERSION = "1.0.0"

SOVEREIGNTY_CONSTANTS: dict[str, Any] = {
    "owasp_pbkdf2_sha256_min_iterations": 600000,
    "owasp_argon2id_min_memory_kib": 65536,
    "owasp_argon2id_min_iterations": 3,
    "min_kdf_salt_bytes": 16,
    "min_gcm_nonce_bytes": 12,
    "min_xchacha_nonce_bytes": 24,
    "min_recovery_entropy_bits": 128,
    "sensitive_internal_ports": [5432, 3306, 6379, 27017, 9200, 9300, 11211, 2379, 2375, 8081, 9090],
    "allowed_aead_ciphers": ["aes-256-gcm", "chacha20-poly1305", "xchacha20-poly1305", "aes-256-gcm-siv"],
    "allowed_tls_versions": ["1.2", "1.3"],
    "open_export_formats": ["json", "sqlite", "csv", "markdown", "mbox", "ical", "vcard", "tar.gz", "zip", "opml"],
    "blocked_telemetry_domains": [
        "google-analytics.com",
        "googletagmanager.com",
        "doubleclick.net",
        "segment.io",
        "segment.com",
        "mixpanel.com",
        "amplitude.com",
        "sentry.io",
        "facebook.net",
        "connect.facebook.net",
        "hotjar.com",
        "posthog.com",
        "clarity.ms",
        "fullstory.com",
        "appsflyer.com",
        "datadoghq.com",
    ],
    "blocked_external_cdn_domains": [
        "fonts.googleapis.com",
        "fonts.gstatic.com",
        "cdn.jsdelivr.net",
        "unpkg.com",
        "cdnjs.cloudflare.com",
        "ajax.googleapis.com",
        "code.jquery.com",
        "stackpath.bootstrapcdn.com",
        "maxcdn.bootstrapcdn.com",
        "use.fontawesome.com",
    ],
    "proprietary_cloud_idps": [
        "accounts.google.com",
        "appleid.apple.com",
        "login.microsoftonline.com",
        "auth0.com",
        "clerk.dev",
        "clerk.accounts.dev",
        "firebaseauth.googleapis.com",
        "cognito-idp.amazonaws.com",
        "okta.com",
    ],
}

RULES_CATALOG: list[dict[str, Any]] = [
    {"id": "SOV-01", "category": "sovereignty", "severity": "CRITICAL", "weight": 25, "title": "Zero Third-Party Telemetry or Ad-Beacon Egress", "description": "Rejects outbound analytics, ad-tracker, or crash-collector endpoints (Google Analytics, Segment, Mixpanel, Sentry, Facebook, Amplitude, Hotjar, Datadog)."},
    {"id": "SOV-02", "category": "sovereignty", "severity": "CRITICAL", "weight": 20, "title": "No Mandatory Proprietary Cloud Identity Lock-In", "description": "Requires local offline operation without mandatory Google/Apple/Microsoft/Auth0/Clerk/Firebase/Cognito login gates."},
    {"id": "SOV-03", "category": "sovereignty", "severity": "HIGH", "weight": 15, "title": "Zero External CDN or Web-Font Surveillance Leaks", "description": "Requires all UI scripts, stylesheets, and fonts to be self-hosted locally without third-party CDN leaks (Google Fonts, jsDelivr, unpkg, cdnjs)."},
    {"id": "SOV-04", "category": "sovereignty", "severity": "HIGH", "weight": 15, "title": "Open Standard Offline Data-Export Portability", "description": "Verifies user data can be exported offline in an open, unencumbered format (JSON, SQLite, CSV, Markdown, mbox, iCal, vCard) with zero cloud round-trips."},
    {"id": "SOV-05", "category": "sovereignty", "severity": "HIGH", "weight": 15, "title": "No Remote Kill-Switch or Unsigned Auto-Updates", "description": "Rejects remote license kill-switches, silent auto-updates without user opt-in, or unsigned binary update channels."},
    {"id": "SOV-06", "category": "sovereignty", "severity": "MEDIUM", "weight": 10, "title": "Source-Available Build Reproducibility & Merkle Custody Proof", "description": "Verifies deterministic 0x00/0x01 domain-separated SHA-256 Merkle root and optional inclusion proof over build artifacts."},
    {"id": "VLT-01", "category": "vault_kdf", "severity": "CRITICAL", "weight": 25, "title": "OWASP KDF Cost Floor (PBKDF2 >= 600k or Argon2id >= 64 MiB)", "description": "Enforces PBKDF2-HMAC-SHA256 >= 600,000 iterations or Argon2id >= 65,536 KiB memory and >= 3 iterations (rejects scrypt/PBKDF2 below floor or unsalted hashes)."},
    {"id": "VLT-02", "category": "vault_kdf", "severity": "CRITICAL", "weight": 20, "title": "Per-Vault Random Salt (>= 16 B) & AEAD Nonce Discipline", "description": "Enforces unique per-vault >= 16-byte CSPRNG salt and >= 12-byte GCM / >= 24-byte XChaCha20 unique per-record nonces with zero reuse."},
    {"id": "VLT-03", "category": "vault_kdf", "severity": "HIGH", "weight": 15, "title": "Authenticated Encryption Cipher Mode (AEAD Only)", "description": "Requires AES-256-GCM, ChaCha20-Poly1305, XChaCha20-Poly1305, or AES-256-GCM-SIV; rejects ECB, unauthenticated CBC, CTR, or RC4."},
    {"id": "VLT-04", "category": "vault_kdf", "severity": "HIGH", "weight": 15, "title": "RFC 5869 HKDF-SHA256 Domain Separation & Exact Derivation", "description": "Requires non-empty HKDF context info label and verifies exact RFC 5869 PRK/OKM derivation when test material is supplied."},
    {"id": "VLT-05", "category": "vault_kdf", "severity": "HIGH", "weight": 15, "title": "End-to-End Encrypted Sync Metadata Privacy", "description": "Verifies sync relays cannot read plaintext filenames, folder trees, or search indexes, and never receive master wrapping keys."},
    {"id": "VLT-06", "category": "vault_kdf", "severity": "MEDIUM", "weight": 10, "title": "Offline Recovery Key Entropy (>= 128-bit) & File Permissions", "description": "Requires >= 128-bit recovery secret entropy and owner-only POSIX file mode (0600/0400, zero group/world bits) on local keyfiles."},
    {"id": "HST-01", "category": "selfhost_isolation", "severity": "CRITICAL", "weight": 25, "title": "Non-Root, Non-Privileged Container Execution", "description": "Rejects UID 0 root runtime, privileged: true, network_mode: host, or mounted /var/run/docker.sock control sockets."},
    {"id": "HST-02", "category": "selfhost_isolation", "severity": "CRITICAL", "weight": 20, "title": "RFC 1918 / RFC 4193 / Loopback Bind for Internal DB & Admin Ports", "description": "Classifies every service bind address; rejects public wildcard (0.0.0.0/::) or public IP bindings on database/cache/admin ports (5432, 3306, 6379, 27017, 9200, etc.)."},
    {"id": "HST-03", "category": "selfhost_isolation", "severity": "HIGH", "weight": 15, "title": "Strict Reverse-Proxy TLS >= 1.2, HSTS & Content-Security-Policy", "description": "Enforces TLS 1.2/1.3, HSTS enabled, certificate verification active, and non-wildcard Content-Security-Policy on web gateways."},
    {"id": "HST-04", "category": "selfhost_isolation", "severity": "HIGH", "weight": 15, "title": "RFC 7636 PKCE S256 OAuth2/OIDC Challenge Integrity", "description": "Rejects implicit flow or plain PKCE method; deterministically verifies S256 Base64URL(SHA-256(code_verifier)) == code_challenge when supplied."},
    {"id": "HST-05", "category": "selfhost_isolation", "severity": "HIGH", "weight": 15, "title": "Read-Only Root Filesystem & Dropped Linux Capabilities", "description": "Requires read_only: true rootfs, cap_drop: [ALL], and no-new-privileges:true container security options."},
    {"id": "HST-06", "category": "selfhost_isolation", "severity": "MEDIUM", "weight": 10, "title": "Resource Bounds (mem_limit / pids_limit) & Verified Encrypted Backups", "description": "Verifies bounded container memory/PID limits against local DoS and offline checksum-verified encrypted backup retention."},
    {"id": "LHP-01", "category": "static_code", "severity": "CRITICAL", "weight": 8, "title": "Third-Party Analytics or Tracking SDK Detected", "description": "Flags embedded Google Analytics, Segment, Mixpanel, Amplitude, Sentry, Facebook Pixel, Hotjar, or Datadog telemetry SDKs."},
    {"id": "LHP-02", "category": "static_code", "severity": "HIGH", "weight": 6, "title": "External CDN or Remote Web-Font Reference", "description": "Flags runtime fetches to fonts.googleapis.com, cdn.jsdelivr.net, unpkg.com, or cdnjs.cloudflare.com."},
    {"id": "LHP-03", "category": "static_code", "severity": "CRITICAL", "weight": 8, "title": "Privileged Container or Docker Socket Mount", "description": "Flags privileged: true, network_mode: host, or /var/run/docker.sock mounts in Docker/Compose manifests."},
    {"id": "LHP-04", "category": "static_code", "severity": "CRITICAL", "weight": 8, "title": "Database or Admin Port Bound to Public Wildcard 0.0.0.0", "description": "Flags 0.0.0.0:<db_port> or [::]:<db_port> exposure for PostgreSQL, MySQL, Redis, MongoDB, Elasticsearch, or etcd."},
    {"id": "LHP-05", "category": "static_code", "severity": "MEDIUM", "weight": 4, "title": "Unpinned Mutable :latest Container Image Tag", "description": "Flags image: repo:latest or FROM repo:latest instead of immutable digest-pinned images."},
    {"id": "LHP-06", "category": "static_code", "severity": "HIGH", "weight": 6, "title": "Broken Hash or Unauthenticated ECB Cipher Mode", "description": "Flags MD5/SHA1 password hashing or AES-ECB / DES / RC4 cipher usage."},
    {"id": "LHP-07", "category": "static_code", "severity": "CRITICAL", "weight": 8, "title": "Hardcoded Static Salt, IV, or AEAD Nonce", "description": "Flags hardcoded/constant salt, IV, or nonce literals in key derivation or encryption calls."},
    {"id": "LHP-08", "category": "static_code", "severity": "HIGH", "weight": 6, "title": "Weak PBKDF2 Iteration Count (< 600,000)", "description": "Flags pbkdf2 / pbkdf2Sync / pbkdf2_hmac calls configured below the 600,000 OWASP iteration floor."},
    {"id": "LHP-09", "category": "static_code", "severity": "HIGH", "weight": 6, "title": "Plaintext HTTP Software Update or Telemetry Endpoint", "description": "Flags non-loopback http:// update, download, or telemetry endpoint URLs susceptible to MITM."},
    {"id": "LHP-10", "category": "static_code", "severity": "MEDIUM", "weight": 4, "title": "Opt-Out or Default-On Telemetry Flag", "description": "Flags telemetry_enabled: true, enableTelemetry = true, or sendCrashReports = true defaults."},
    {"id": "LHP-11", "category": "static_code", "severity": "CRITICAL", "weight": 8, "title": "TLS Certificate Verification Disabled", "description": "Flags rejectUnauthorized: false, verify=False, InsecureSkipVerify: true, or NODE_TLS_REJECT_UNAUTHORIZED=0."},
    {"id": "LHP-12", "category": "static_code", "severity": "CRITICAL", "weight": 8, "title": "Hardcoded Database or Admin Password Literal", "description": "Flags hardcoded POSTGRES_PASSWORD, MYSQL_ROOT_PASSWORD, REDIS_PASSWORD, or ADMIN_PASSWORD literals."},
    {"id": "LHP-13", "category": "static_code", "severity": "HIGH", "weight": 6, "title": "Container Explicitly Configured as USER root", "description": "Flags USER root / USER 0 or user: '0:0' in Dockerfiles or Compose manifests."},
    {"id": "LHP-14", "category": "static_code", "severity": "HIGH", "weight": 6, "title": "Dynamic Shell or Eval Code Execution Sink", "description": "Flags shell=True, template-interpolated exec( commands, or eval( / new Function( sinks."},
    {"id": "LHP-15", "category": "static_code", "severity": "MEDIUM", "weight": 4, "title": "Permissive Wildcard CORS Combined With Credentials", "description": "Flags Access-Control-Allow-Origin: * paired with credentials: true or Allow-Credentials: true."},
    {"id": "LHP-16", "category": "static_code", "severity": "MEDIUM", "weight": 4, "title": "World-Writable File Permission (0777 / 0666)", "description": "Flags chmod 777 / 0777 / 0o777 / 0666 / 0o666 loosening local vault or backup storage."},
]

RULE_BY_ID: dict[str, dict[str, Any]] = {r["id"]: r for r in RULES_CATALOG}


def _to_finite_number(val: Any) -> float:
    if isinstance(val, bool) or val is None:
        return 0.0
    try:
        n = float(val)
        return n if math.isfinite(n) else float("nan")
    except (TypeError, ValueError):
        return float("nan")


def _to_json_num(val: Any) -> int | float:
    if isinstance(val, bool) or val is None:
        return 0
    if isinstance(val, int):
        return val
    try:
        f = float(val)
        if not math.isfinite(f):
            return 0
        return int(f) if f.is_integer() else f
    except (TypeError, ValueError):
        return 0


def _make_finding(rule_id: str, message: str, evidence: dict[str, Any] | None = None) -> dict[str, Any]:
    meta = RULE_BY_ID[rule_id]
    return {
        "rule_id": rule_id,
        "category": meta["category"],
        "severity": meta["severity"],
        "weight": meta["weight"],
        "title": meta["title"],
        "message": message,
        "evidence": evidence if evidence is not None else {},
    }


def _finalize_report(engine_name: str, checks_run: list[str], findings: list[dict[str, Any]], extra: dict[str, Any]) -> dict[str, Any]:
    deducted = sum(f["weight"] for f in findings)
    score = max(0, 100 - deducted)
    verdict = "PASS" if len(findings) == 0 else ("WARN" if score >= 70 else "FAIL")
    rep: dict[str, Any] = {
        "schema_version": "1.0.0",
        "tool": "localhostproof-mcp",
        "tool_version": LOCALHOSTPROOF_VERSION,
        "engine": engine_name,
        "verdict": verdict,
        "score": score,
        "checks_run": checks_run,
        "findings_count": len(findings),
        "findings": findings,
    }
    rep.update(extra)
    return rep


def _extract_host(raw_val: Any) -> str:
    s = str(raw_val or "").strip().lower()
    if not s:
        return ""
    no_proto = re.sub(r"^[a-z][a-z0-9+.-]*://", "", s)
    host_port = re.split(r"[/?#]", no_proto)[0]
    if host_port.startswith("["):
        end = host_port.find("]")
        return host_port[1:end] if end != -1 else host_port
    return host_port.split(":")[0]


def _matches_domain_list(raw_val: Any, domain_list: list[str]) -> str | None:
    host = _extract_host(raw_val)
    if not host:
        return None
    for d in domain_list:
        if host == d or host.endswith("." + d):
            return d
    return None


def verify_local_sovereignty(bundle: Any) -> dict[str, Any]:
    b = bundle if isinstance(bundle, dict) else {}
    findings: list[dict[str, Any]] = []

    endpoints = b.get("outbound_endpoints") if isinstance(b.get("outbound_endpoints"), list) else []
    telemetry_hits = []
    for ep in endpoints:
        hit = _matches_domain_list(ep, SOVEREIGNTY_CONSTANTS["blocked_telemetry_domains"])
        if hit:
            telemetry_hits.append({"endpoint": str(ep), "matched_domain": hit})
    if b.get("telemetry_opt_in_default") is True or len(telemetry_hits) > 0:
        msg = (
            f"Detected {len(telemetry_hits)} third-party telemetry/ad-beacon egress endpoint(s)"
            if telemetry_hits
            else "Telemetry is enabled by default without explicit user opt-in"
        )
        findings.append(_make_finding("SOV-01", msg, {"telemetry_hits": telemetry_hits, "telemetry_opt_in_default": bool(b.get("telemetry_opt_in_default"))}))

    idps = b.get("identity_providers") if isinstance(b.get("identity_providers"), list) else []
    locked_idps = []
    for idp in idps:
        hit = _matches_domain_list(idp, SOVEREIGNTY_CONSTANTS["proprietary_cloud_idps"])
        if hit:
            locked_idps.append({"provider": str(idp), "matched_domain": hit})
    if b.get("requires_cloud_account") is True or b.get("offline_capable") is not True or len(locked_idps) > 0:
        findings.append(
            _make_finding(
                "SOV-02",
                "Application enforces cloud account login, proprietary IdP dependency, or cannot run fully offline",
                {
                    "requires_cloud_account": bool(b.get("requires_cloud_account")),
                    "offline_capable": bool(b.get("offline_capable")),
                    "proprietary_idps": locked_idps,
                },
            )
        )

    assets = b.get("ui_asset_urls") if isinstance(b.get("ui_asset_urls"), list) else []
    cdn_hits = []
    for u in assets:
        hit = _matches_domain_list(u, SOVEREIGNTY_CONSTANTS["blocked_external_cdn_domains"])
        if hit:
            cdn_hits.append({"url": str(u), "matched_domain": hit})
    if len(cdn_hits) > 0:
        findings.append(_make_finding("SOV-03", f"Detected {len(cdn_hits)} external CDN/web-font reference(s) leaking user IPs", {"external_cdn_hits": cdn_hits}))

    raw_exports = b.get("data_export_formats") if isinstance(b.get("data_export_formats"), list) else []
    export_formats = [str(x).strip().lower() for x in raw_exports]
    valid_exports = [fmt for fmt in export_formats if fmt in SOVEREIGNTY_CONSTANTS["open_export_formats"]]
    if len(valid_exports) == 0 or b.get("offline_export_supported") is not True:
        findings.append(
            _make_finding(
                "SOV-04",
                "Missing open-standard offline data-export portability",
                {"data_export_formats": export_formats, "offline_export_supported": bool(b.get("offline_export_supported"))},
            )
        )

    upd = b.get("update_policy") if isinstance(b.get("update_policy"), dict) else {}
    upd_url = str(upd.get("update_url") or "")
    bad_upd = (
        upd.get("remote_kill_switch") is True
        or upd.get("silent_auto_update") is True
        or upd.get("signature_verified") is not True
        or (isinstance(upd.get("update_url"), str) and upd_url.strip().lower().startswith("http://"))
    )
    if bad_upd:
        findings.append(
            _make_finding(
                "SOV-05",
                "Unsafe update policy: remote kill-switch, silent auto-update, unsigned artifacts, or plaintext HTTP URL",
                {
                    "remote_kill_switch": bool(upd.get("remote_kill_switch")),
                    "silent_auto_update": bool(upd.get("silent_auto_update")),
                    "signature_verified": bool(upd.get("signature_verified")),
                    "update_url": upd_url,
                },
            )
        )

    prov = b.get("build_provenance") if isinstance(b.get("build_provenance"), dict) else {}
    artifacts = prov.get("canonical_artifacts") if isinstance(prov.get("canonical_artifacts"), list) else []
    computed_root: str | None = None
    merkle_ok = False
    inclusion_ok = True
    exp_root = prov.get("expected_merkle_root")
    if len(artifacts) > 0 and isinstance(exp_root, str):
        computed_root = merkle_root_from_canonical_items(artifacts)
        merkle_ok = computed_root == exp_root.lower()
        inc = prov.get("inclusion_check")
        if isinstance(inc, dict):
            inclusion_ok = verify_merkle_inclusion_proof(inc.get("leaf"), inc.get("proof"), exp_root.lower())
    if prov.get("source_available") is not True or not merkle_ok or not inclusion_ok:
        findings.append(
            _make_finding(
                "SOV-06",
                "Missing source-available declaration or Merkle build provenance verification failure",
                {
                    "source_available": bool(prov.get("source_available")),
                    "computed_merkle_root": computed_root,
                    "expected_merkle_root": str(exp_root or ""),
                    "merkle_match": merkle_ok,
                    "inclusion_proof_ok": inclusion_ok,
                },
            )
        )

    return _finalize_report(
        "verify_local_sovereignty",
        ["SOV-01", "SOV-02", "SOV-03", "SOV-04", "SOV-05", "SOV-06"],
        findings,
        {
            "app_name": str(b.get("app_name") or "unknown-app"),
            "computed_merkle_root": computed_root,
            "synthetic_calibration_fixture": bool(b.get("synthetic_calibration_fixture")),
        },
    )


def verify_vault_kdf_aead(bundle: Any) -> dict[str, Any]:
    b = bundle if isinstance(bundle, dict) else {}
    findings: list[dict[str, Any]] = []

    kdf = b.get("kdf") if isinstance(b.get("kdf"), dict) else {}
    algo = str(kdf.get("algorithm") or "").strip().lower()
    iters_f = _to_finite_number(kdf.get("iterations"))
    mem_f = _to_finite_number(kdf.get("memory_kib"))
    kdf_ok = False
    if algo == "pbkdf2-hmac-sha256":
        kdf_ok = math.isfinite(iters_f) and iters_f >= SOVEREIGNTY_CONSTANTS["owasp_pbkdf2_sha256_min_iterations"]
    elif algo == "argon2id":
        kdf_ok = (
            math.isfinite(mem_f)
            and mem_f >= SOVEREIGNTY_CONSTANTS["owasp_argon2id_min_memory_kib"]
            and math.isfinite(iters_f)
            and iters_f >= SOVEREIGNTY_CONSTANTS["owasp_argon2id_min_iterations"]
        )
    if not kdf_ok:
        findings.append(
            _make_finding(
                "VLT-01",
                "Vault KDF fails OWASP minimum work factor (PBKDF2-HMAC-SHA256 >= 600,000 or Argon2id >= 64 MiB & >= 3 iter)",
                {"algorithm": algo or "missing", "iterations": _to_json_num(kdf.get("iterations")), "memory_kib": _to_json_num(kdf.get("memory_kib"))},
            )
        )

    cipher = b.get("cipher") if isinstance(b.get("cipher"), dict) else {}
    cipher_name = str(cipher.get("algorithm") or "").strip().lower()
    salt_f = _to_finite_number(kdf.get("salt_bytes"))
    nonce_f = _to_finite_number(cipher.get("nonce_bytes"))
    req_nonce = SOVEREIGNTY_CONSTANTS["min_xchacha_nonce_bytes"] if "xchacha" in cipher_name else SOVEREIGNTY_CONSTANTS["min_gcm_nonce_bytes"]
    salt_nonce_bad = (
        not math.isfinite(salt_f)
        or salt_f < SOVEREIGNTY_CONSTANTS["min_kdf_salt_bytes"]
        or kdf.get("unique_per_vault_salt") is not True
        or not math.isfinite(nonce_f)
        or nonce_f < req_nonce
        or cipher.get("unique_per_record_nonce") is not True
    )
    if salt_nonce_bad:
        findings.append(
            _make_finding(
                "VLT-02",
                "Insufficient KDF salt length, static salt, short AEAD nonce, or non-unique record nonce policy",
                {
                    "salt_bytes": _to_json_num(kdf.get("salt_bytes")),
                    "unique_per_vault_salt": bool(kdf.get("unique_per_vault_salt")),
                    "nonce_bytes": _to_json_num(cipher.get("nonce_bytes")),
                    "required_nonce_bytes": req_nonce,
                    "unique_per_record_nonce": bool(cipher.get("unique_per_record_nonce")),
                },
            )
        )

    aead_ok = cipher_name in SOVEREIGNTY_CONSTANTS["allowed_aead_ciphers"] and cipher.get("authenticated") is True
    if not aead_ok:
        findings.append(
            _make_finding(
                "VLT-03",
                "Cipher mode is unauthenticated or not on the approved AEAD allowlist",
                {"cipher_algorithm": cipher_name or "missing", "authenticated": bool(cipher.get("authenticated"))},
            )
        )

    hkdf = b.get("hkdf") if isinstance(b.get("hkdf"), dict) else {}
    domain_label = str(hkdf.get("domain_info_label") or "").strip()
    hkdf_vec_ok = True
    computed_okm: str | None = None
    kat = hkdf.get("kat_check")
    if isinstance(kat, dict):
        try:
            derived = hkdf_sha256_hex(
                kat.get("ikm_hex"),
                kat.get("salt_hex") or "",
                kat.get("info_hex") or "",
                int(kat.get("length_bytes")),
            )
            computed_okm = derived["okm_hex"]
            hkdf_vec_ok = (
                derived["prk_hex"] == str(kat.get("expected_prk_hex") or "").lower()
                and derived["okm_hex"] == str(kat.get("expected_okm_hex") or "").lower()
            )
        except (TypeError, ValueError):
            hkdf_vec_ok = False
    if not domain_label or hkdf.get("uses_hkdf_sha256") is not True or not hkdf_vec_ok:
        findings.append(
            _make_finding(
                "VLT-04",
                "Missing RFC 5869 HKDF-SHA256 domain separation label or HKDF derivation vector mismatch",
                {
                    "uses_hkdf_sha256": bool(hkdf.get("uses_hkdf_sha256")),
                    "domain_info_label": domain_label,
                    "hkdf_vector_ok": hkdf_vec_ok,
                    "computed_okm_hex": computed_okm,
                },
            )
        )

    sync = b.get("sync") if isinstance(b.get("sync"), dict) else {}
    if sync.get("filenames_encrypted") is not True or sync.get("search_index_local_only") is not True or sync.get("server_receives_master_key") is True:
        findings.append(
            _make_finding(
                "VLT-05",
                "Sync design leaks plaintext filenames/search index or transmits master key material to relay",
                {
                    "filenames_encrypted": bool(sync.get("filenames_encrypted")),
                    "search_index_local_only": bool(sync.get("search_index_local_only")),
                    "server_receives_master_key": bool(sync.get("server_receives_master_key")),
                },
            )
        )

    rec = b.get("recovery") if isinstance(b.get("recovery"), dict) else {}
    ent_f = _to_finite_number(rec.get("entropy_bits"))
    mode_str = str(rec.get("posix_file_mode") or "").strip()
    mode_parsed = int(mode_str, 8) if re.fullmatch(r"[0-7]{3,4}", mode_str) else None
    mode_safe = mode_parsed is not None and (mode_parsed & 0o077) == 0 and (mode_parsed & 0o400) != 0
    if not math.isfinite(ent_f) or ent_f < SOVEREIGNTY_CONSTANTS["min_recovery_entropy_bits"] or not mode_safe:
        findings.append(
            _make_finding(
                "VLT-06",
                "Recovery key entropy below 128 bits or overly permissive local POSIX file mode (expected 0600/0400)",
                {"entropy_bits": _to_json_num(rec.get("entropy_bits")), "posix_file_mode": mode_str or "missing", "mode_safe": mode_safe},
            )
        )

    return _finalize_report(
        "verify_vault_kdf_aead",
        ["VLT-01", "VLT-02", "VLT-03", "VLT-04", "VLT-05", "VLT-06"],
        findings,
        {
            "vault_name": str(b.get("vault_name") or "unknown-vault"),
            "computed_okm_hex": computed_okm,
            "synthetic_calibration_fixture": bool(b.get("synthetic_calibration_fixture")),
        },
    )


def verify_selfhost_isolation(bundle: Any) -> dict[str, Any]:
    b = bundle if isinstance(bundle, dict) else {}
    findings: list[dict[str, Any]] = []

    ctr = b.get("container") if isinstance(b.get("container"), dict) else {}
    uid = ctr.get("run_as_uid")
    uid_ok = isinstance(uid, int) and not isinstance(uid, bool) and uid > 0
    bad_ctr = (
        not uid_ok
        or ctr.get("privileged") is True
        or str(ctr.get("network_mode") or "").lower() == "host"
        or ctr.get("docker_sock_mounted") is True
    )
    if bad_ctr:
        findings.append(
            _make_finding(
                "HST-01",
                "Container executes as root/UID 0, privileged, host network, or mounts /var/run/docker.sock",
                {
                    "run_as_uid": uid if uid is not None else None,
                    "privileged": bool(ctr.get("privileged")),
                    "network_mode": str(ctr.get("network_mode") or ""),
                    "docker_sock_mounted": bool(ctr.get("docker_sock_mounted")),
                },
            )
        )

    bindings = b.get("service_bindings") if isinstance(b.get("service_bindings"), list) else []
    exposed = []
    classified = []
    for item in bindings:
        if not isinstance(item, dict):
            continue
        port = _to_json_num(item.get("port"))
        cls = classify_bind_address(item.get("bind_address"))
        is_internal = item.get("internal_only") is True or port in SOVEREIGNTY_CONSTANTS["sensitive_internal_ports"]
        classified.append(
            {
                "service": str(item.get("service") or "unnamed"),
                "port": port,
                "bind_address": cls["address"],
                "scope": cls["scope"],
                "is_private_or_loopback": cls["is_private_or_loopback"],
                "internal_only": is_internal,
            }
        )
        if is_internal and not cls["is_private_or_loopback"]:
            exposed.append({"service": str(item.get("service") or "unnamed"), "port": port, "bind_address": cls["address"], "scope": cls["scope"]})
    if len(bindings) == 0 or len(exposed) > 0:
        msg = (
            f"Detected {len(exposed)} internal DB/admin port(s) exposed on public or wildcard addresses"
            if exposed
            else "Missing service_bindings inventory for bind-address verification"
        )
        findings.append(_make_finding("HST-02", msg, {"exposed_bindings": exposed}))

    proxy = b.get("reverse_proxy") if isinstance(b.get("reverse_proxy"), dict) else {}
    tls_ver = str(proxy.get("tls_min_version") or "").strip()
    csp = str(proxy.get("csp_header") or "").strip()
    csp_bad = (not csp) or ("unsafe-inline" in csp) or ("unsafe-eval" in csp) or ("default-src" not in csp)
    if (
        tls_ver not in SOVEREIGNTY_CONSTANTS["allowed_tls_versions"]
        or proxy.get("hsts_enabled") is not True
        or proxy.get("cert_verify_enabled") is not True
        or csp_bad
    ):
        findings.append(
            _make_finding(
                "HST-03",
                "Reverse proxy missing TLS >= 1.2, HSTS, cert verification, or hardened Content-Security-Policy",
                {
                    "tls_min_version": tls_ver or "missing",
                    "hsts_enabled": bool(proxy.get("hsts_enabled")),
                    "cert_verify_enabled": bool(proxy.get("cert_verify_enabled")),
                    "csp_safe": not csp_bad,
                },
            )
        )

    auth = b.get("auth") if isinstance(b.get("auth"), dict) else {}
    flow = str(auth.get("oauth_flow") or "").strip().lower()
    pkce_method = str(auth.get("pkce_method") or "").strip()
    computed_challenge: str | None = None
    pkce_ok = True
    pkce_sample = auth.get("pkce_sample")
    if isinstance(pkce_sample, dict):
        try:
            computed_challenge = compute_pkce_s256_challenge(pkce_sample.get("code_verifier"))
            pkce_ok = computed_challenge == str(pkce_sample.get("expected_code_challenge") or "")
        except ValueError:
            pkce_ok = False
    auth_bad = flow == "implicit" or (flow != "local_only" and (pkce_method != "S256" or not pkce_ok))
    if auth_bad:
        findings.append(
            _make_finding(
                "HST-04",
                "Insecure OAuth2/OIDC flow or RFC 7636 PKCE S256 verification failure",
                {
                    "oauth_flow": flow or "missing",
                    "pkce_method": pkce_method or "missing",
                    "computed_pkce_challenge": computed_challenge,
                    "pkce_challenge_ok": pkce_ok,
                },
            )
        )

    raw_caps = ctr.get("cap_drop") if isinstance(ctr.get("cap_drop"), list) else []
    cap_drop = [str(c).upper() for c in raw_caps]
    if ctr.get("read_only_rootfs") is not True or "ALL" not in cap_drop or ctr.get("no_new_privileges") is not True:
        findings.append(
            _make_finding(
                "HST-05",
                "Container lacks read_only rootfs, cap_drop: [ALL], or no-new-privileges hardening",
                {
                    "read_only_rootfs": bool(ctr.get("read_only_rootfs")),
                    "cap_drop": cap_drop,
                    "no_new_privileges": bool(ctr.get("no_new_privileges")),
                },
            )
        )

    res = b.get("resources_and_backup") if isinstance(b.get("resources_and_backup"), dict) else {}
    mem_f = _to_finite_number(res.get("mem_limit_mb"))
    pids_f = _to_finite_number(res.get("pids_limit"))
    if (
        not math.isfinite(mem_f)
        or mem_f <= 0
        or not math.isfinite(pids_f)
        or pids_f <= 0
        or res.get("encrypted_offline_backup") is not True
        or res.get("backup_checksum_verified") is not True
    ):
        findings.append(
            _make_finding(
                "HST-06",
                "Missing container mem_limit/pids_limit caps or unverified offline encrypted backups",
                {
                    "mem_limit_mb": _to_json_num(res.get("mem_limit_mb")),
                    "pids_limit": _to_json_num(res.get("pids_limit")),
                    "encrypted_offline_backup": bool(res.get("encrypted_offline_backup")),
                    "backup_checksum_verified": bool(res.get("backup_checksum_verified")),
                },
            )
        )

    return _finalize_report(
        "verify_selfhost_isolation",
        ["HST-01", "HST-02", "HST-03", "HST-04", "HST-05", "HST-06"],
        findings,
        {
            "stack_name": str(b.get("stack_name") or "unknown-stack"),
            "classified_bindings": classified,
            "computed_pkce_challenge": computed_challenge,
            "synthetic_calibration_fixture": bool(b.get("synthetic_calibration_fixture")),
        },
    )


def strip_comments_preserve_lines(source: str) -> str:
    s = str(source or "")
    out: list[str] = []
    i = 0
    n = len(s)
    while i < n:
        ch = s[i]
        nxt = s[i + 1] if i + 1 < n else ""
        nxt2 = s[i + 2] if i + 2 < n else ""

        if (ch == '"' and nxt == '"' and nxt2 == '"') or (ch == "'" and nxt == "'" and nxt2 == "'"):
            q = ch
            out.append("   ")
            i += 3
            while i < n:
                if s[i] == q and i + 2 < n and s[i + 1] == q and s[i + 2] == q:
                    out.append("   ")
                    i += 3
                    break
                out.append("\n" if s[i] == "\n" else " ")
                i += 1
            continue

        if ch in ('"', "'", "`"):
            quote = ch
            out.append(ch)
            i += 1
            while i < n:
                c = s[i]
                out.append(c)
                if c == "\\" and i + 1 < n:
                    i += 1
                    out.append(s[i])
                    i += 1
                    continue
                i += 1
                if c == quote:
                    break
            continue

        if ch == "/" and nxt == "*":
            out.append("  ")
            i += 2
            while i < n:
                if s[i] == "*" and i + 1 < n and s[i + 1] == "/":
                    out.append("  ")
                    i += 2
                    break
                out.append("\n" if s[i] == "\n" else " ")
                i += 1
            continue

        if ch == "/" and nxt == "/":
            while i < n and s[i] != "\n":
                out.append(" ")
                i += 1
            continue

        if ch == "#":
            while i < n and s[i] != "\n":
                out.append(" ")
                i += 1
            continue

        out.append(ch)
        i += 1

    return "".join(out)


STATIC_PATTERNS: list[dict[str, Any]] = [
    {"id": "LHP-01", "regex": re.compile(r"(?:google-analytics\.com|googletagmanager\.com|segment\.io|mixpanel\.com|amplitude\.com|sentry\.io|facebook\.net|hotjar\.com|datadoghq\.com|posthog\.com|clarity\.ms)", re.IGNORECASE), "msg": "Third-party telemetry or analytics endpoint/SDK referenced in live config or source"},
    {"id": "LHP-02", "regex": re.compile(r"(?:fonts\.googleapis\.com|fonts\.gstatic\.com|cdn\.jsdelivr\.net|unpkg\.com|cdnjs\.cloudflare\.com|ajax\.googleapis\.com)", re.IGNORECASE), "msg": "External CDN or remote web-font dependency referenced instead of local self-hosted assets"},
    {"id": "LHP-03", "regex": re.compile(r"(?:\bprivileged\s*:\s*true\b|\bnetwork_mode\s*:\s*[\"']?host[\"']?|/var/run/docker\.sock)", re.IGNORECASE), "msg": "Container privilege escalation: privileged: true, network_mode: host, or docker.sock mount"},
    {"id": "LHP-04", "regex": re.compile(r"(?:0\.0\.0\.0|\[::\]):(?:5432|3306|6379|27017|9200|9300|11211|2379|2375)\b", re.IGNORECASE), "msg": "Internal database/cache/admin port bound to public wildcard 0.0.0.0 or [::]"},
    {"id": "LHP-05", "regex": re.compile(r"(?:^\s*FROM\s+[a-z0-9._/-]+:latest\b|\bimage\s*:\s*[\"']?[a-z0-9._/-]+:latest[\"']?)", re.IGNORECASE), "msg": "Unpinned mutable :latest container image tag detected; pin an immutable SHA-256 digest"},
    {"id": "LHP-06", "regex": re.compile(r"(?:\baes-(?:128|192|256)-ecb\b|MODE_ECB|createHash\(\s*[\"'](?:md5|sha1)[\"']\s*\)|hashlib\.(?:md5|sha1)\s*\(|\bDES\b|\bRC4\b)", re.IGNORECASE), "msg": "Broken digest (MD5/SHA1) or unauthenticated ECB/DES/RC4 cipher detected"},
    {"id": "LHP-07", "regex": re.compile(r"(?:(?:const|let|var)\s+(?:static_?salt|fixed_?salt|static_?iv|fixed_?iv|static_?nonce|hardcoded_?nonce|salt|iv|nonce)\s*=\s*[\"'][A-Za-z0-9+/=_-]{6,}[\"']|\b(?:STATIC_SALT|FIXED_IV|HARDCODED_NONCE)\s*=\s*b?[\"'][^\"']+[\"'])", re.IGNORECASE), "msg": "Hardcoded static salt, IV, or AEAD nonce literal detected"},
    {"id": "LHP-08", "regex": re.compile(r"(?:\bpbkdf2(?:Sync)?\s*\([^,\n]+,[^,\n]+,\s*([1-9][0-9]{0,9})\b|\bpbkdf2_hmac\s*\([^,\n]+,[^,\n]+,[^,\n]+,\s*([1-9][0-9]{0,9})\b)", re.IGNORECASE), "msg": "PBKDF2 iteration count below the OWASP 600,000 minimum floor", "check_pbkdf2": True},
    {"id": "LHP-09", "regex": re.compile(r"\bhttp://(?!(?:127\.0\.0\.1|localhost|\[::1\]|10\.|192\.168\.|172\.(?:1[6-9]|2[0-9]|3[01])\.))[a-z0-9.-]+", re.IGNORECASE), "msg": "Plaintext HTTP non-local endpoint detected; require HTTPS or local loopback/RFC1918"},
    {"id": "LHP-10", "regex": re.compile(r"(?:\btelemetry_enabled\s*[:=]\s*true\b|\benableTelemetry\s*[:=]\s*true\b|\bsendCrashReports\s*[:=]\s*true\b|\bTELEMETRY_ENABLED\s*=\s*(?:1|true)\b)", re.IGNORECASE), "msg": "Default-on telemetry or crash-reporting flag enabled"},
    {"id": "LHP-11", "regex": re.compile(r"(?:\brejectUnauthorized\s*:\s*false\b|\bverify\s*=\s*False\b|\bInsecureSkipVerify\s*:\s*true\b|\bNODE_TLS_REJECT_UNAUTHORIZED\s*=\s*[\"']?0[\"']?)", re.IGNORECASE), "msg": "TLS certificate verification explicitly disabled"},
    {"id": "LHP-12", "regex": re.compile(r"\b(?:POSTGRES_PASSWORD|MYSQL_ROOT_PASSWORD|REDIS_PASSWORD|MONGO_INITDB_ROOT_PASSWORD|ADMIN_PASSWORD)\s*[:=]\s*[\"']?(?!\$\{)[A-Za-z0-9!@#$%^&*._-]{4,}[\"']?", re.IGNORECASE), "msg": "Hardcoded database or admin password literal in configuration"},
    {"id": "LHP-13", "regex": re.compile(r"(?:^\s*USER\s+(?:root|0)\b|\buser\s*:\s*[\"']0(?::0)?[\"']|\buser\s*:\s*0(?::0)?\s*$)", re.IGNORECASE), "msg": "Container explicitly configured to run as root (UID 0)"},
    {"id": "LHP-14", "regex": re.compile(r"(?:\bshell\s*=\s*True\b|\b(?:child_proc(?:ess)?\.)?exec\s*\(\s*`|\beval\s*\(|\bnew\s+Function\s*\()", re.IGNORECASE), "msg": "Dynamic shell interpolation or eval/Function code-execution sink detected"},
    {"id": "LHP-15", "regex": re.compile(r"(?:Access-Control-Allow-Origin[\"']?\s*[:=]\s*[\"']?\*[\"']?[^\n]{0,120}(?:credentials|Allow-Credentials)[^\n]{0,30}true|(?:origin\s*:\s*[\"']\*[\"'][^\n]{0,80}credentials\s*:\s*true))", re.IGNORECASE), "msg": "Wildcard CORS origin '*' paired with credentials enabled"},
    {"id": "LHP-16", "regex": re.compile(r"(?:\bchmod\s+(?:-R\s+)?(?:0?777|0?666)\b|\b0o?(?:777|666)\b)", re.IGNORECASE), "msg": "World-writable POSIX permission (0777 or 0666) weakens local vault/storage isolation"},
]


def audit_selfhost_config_source(source: str, filename: str = "stack.config.js") -> dict[str, Any]:
    cleaned = strip_comments_preserve_lines(source)
    lines = re.split(r"\r?\n", cleaned)
    findings: list[dict[str, Any]] = []
    seen: set[str] = set()

    for pat in STATIC_PATTERNS:
        for idx, line in enumerate(lines):
            m = pat["regex"].search(line)
            if not m:
                continue
            if pat.get("check_pbkdf2"):
                raw_n = m.group(1) or m.group(2)
                if raw_n is None or int(raw_n) >= SOVEREIGNTY_CONSTANTS["owasp_pbkdf2_sha256_min_iterations"]:
                    continue
            if pat["id"] not in seen:
                seen.add(pat["id"])
                findings.append(
                    _make_finding(
                        pat["id"],
                        pat["msg"],
                        {"file": str(filename), "line": idx + 1, "snippet": line.strip()[:140]},
                    )
                )
            break

    static_ids = [p["id"] for p in STATIC_PATTERNS]
    return _finalize_report(
        "audit_selfhost_config_source",
        static_ids,
        findings,
        {"filename": str(filename), "lines_scanned": len(lines)},
    )


def to_sarif(audit_report: dict[str, Any]) -> dict[str, Any]:
    r = audit_report if isinstance(audit_report, dict) else {"findings": [], "filename": "stack.config.js"}
    sev_map = {"CRITICAL": "error", "HIGH": "error", "MEDIUM": "warning", "LOW": "note"}
    used_ids = {f["rule_id"] for f in r.get("findings", [])}
    rules = [
        {
            "id": rc["id"],
            "name": rc["title"],
            "shortDescription": {"text": rc["title"]},
            "fullDescription": {"text": rc["description"]},
            "defaultConfiguration": {"level": sev_map.get(rc["severity"], "warning")},
        }
        for rc in RULES_CATALOG
        if rc["category"] == "static_code" or rc["id"] in used_ids
    ]
    results = [
        {
            "ruleId": f["rule_id"],
            "level": sev_map.get(f["severity"], "warning"),
            "message": {"text": f["message"]},
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": (f.get("evidence") or {}).get("file") or r.get("filename") or "stack.config.js"},
                        "region": {"startLine": (f.get("evidence") or {}).get("line") or 1},
                    }
                }
            ],
        }
        for f in r.get("findings", [])
    ]
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "LocalHostProof-MCP",
                        "version": LOCALHOSTPROOF_VERSION,
                        "informationUri": "https://github.com/duongynhi000006-tech/localhostproof-mcp",
                        "rules": rules,
                    }
                },
                "results": results,
            }
        ],
    }


def get_rules_catalog() -> dict[str, Any]:
    counts = {"total": len(RULES_CATALOG), "sovereignty": 0, "vault_kdf": 0, "selfhost_isolation": 0, "static_code": 0}
    for r in RULES_CATALOG:
        counts[r["category"]] += 1
    return {
        "schema_version": "1.0.0",
        "tool": "localhostproof-mcp",
        "version": LOCALHOSTPROOF_VERSION,
        "license": "MIT",
        "rules_summary": counts,
        "constants": SOVEREIGNTY_CONSTANTS,
        "calibration_note": "Bundled fixtures are explicitly marked synthetic_calibration_fixture: true alongside official RFC 5869, RFC 6070, and RFC 7636 known-answer test vectors.",
        "rules": RULES_CATALOG,
    }
