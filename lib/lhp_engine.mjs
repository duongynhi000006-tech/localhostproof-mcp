// LocalHostProof-MCP v1.0.0 - Deterministic Local-First Sovereignty, Vault KDF/AEAD,
// Self-Hosted Isolation & Polyglot Config Security Verifier (34 Rules, OASIS SARIF 2.1.0).
// Pure Web-Standard JS ESM - zero third-party dependencies, strict Cloudflare Pages edge purity.

import {
  classifyBindAddress,
  computePkceS256Challenge,
  hkdfSha256Hex,
  merkleRootFromCanonicalItems,
  verifyMerkleInclusionProof
} from "./lhp_kdf_primitives.mjs";

export const LOCALHOSTPROOF_VERSION = "1.0.0";

export const SOVEREIGNTY_CONSTANTS = Object.freeze({
  owasp_pbkdf2_sha256_min_iterations: 600000,
  owasp_argon2id_min_memory_kib: 65536,
  owasp_argon2id_min_iterations: 3,
  min_kdf_salt_bytes: 16,
  min_gcm_nonce_bytes: 12,
  min_xchacha_nonce_bytes: 24,
  min_recovery_entropy_bits: 128,
  sensitive_internal_ports: [5432, 3306, 6379, 27017, 9200, 9300, 11211, 2379, 2375, 8081, 9090],
  allowed_aead_ciphers: ["aes-256-gcm", "chacha20-poly1305", "xchacha20-poly1305", "aes-256-gcm-siv"],
  allowed_tls_versions: ["1.2", "1.3"],
  open_export_formats: ["json", "sqlite", "csv", "markdown", "mbox", "ical", "vcard", "tar.gz", "zip", "opml"],
  blocked_telemetry_domains: [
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
    "datadoghq.com"
  ],
  blocked_external_cdn_domains: [
    "fonts.googleapis.com",
    "fonts.gstatic.com",
    "cdn.jsdelivr.net",
    "unpkg.com",
    "cdnjs.cloudflare.com",
    "ajax.googleapis.com",
    "code.jquery.com",
    "stackpath.bootstrapcdn.com",
    "maxcdn.bootstrapcdn.com",
    "use.fontawesome.com"
  ],
  proprietary_cloud_idps: [
    "accounts.google.com",
    "appleid.apple.com",
    "login.microsoftonline.com",
    "auth0.com",
    "clerk.dev",
    "clerk.accounts.dev",
    "firebaseauth.googleapis.com",
    "cognito-idp.amazonaws.com",
    "okta.com"
  ]
});

export const RULES_CATALOG = Object.freeze([
  // Local Sovereignty (SOV-01..06, total weight = 100)
  { id: "SOV-01", category: "sovereignty", severity: "CRITICAL", weight: 25, title: "Zero Third-Party Telemetry or Ad-Beacon Egress", description: "Rejects outbound analytics, ad-tracker, or crash-collector endpoints (Google Analytics, Segment, Mixpanel, Sentry, Facebook, Amplitude, Hotjar, Datadog)." },
  { id: "SOV-02", category: "sovereignty", severity: "CRITICAL", weight: 20, title: "No Mandatory Proprietary Cloud Identity Lock-In", description: "Requires local offline operation without mandatory Google/Apple/Microsoft/Auth0/Clerk/Firebase/Cognito login gates." },
  { id: "SOV-03", category: "sovereignty", severity: "HIGH", weight: 15, title: "Zero External CDN or Web-Font Surveillance Leaks", description: "Requires all UI scripts, stylesheets, and fonts to be self-hosted locally without third-party CDN leaks (Google Fonts, jsDelivr, unpkg, cdnjs)." },
  { id: "SOV-04", category: "sovereignty", severity: "HIGH", weight: 15, title: "Open Standard Offline Data-Export Portability", description: "Verifies user data can be exported offline in an open, unencumbered format (JSON, SQLite, CSV, Markdown, mbox, iCal, vCard) with zero cloud round-trips." },
  { id: "SOV-05", category: "sovereignty", severity: "HIGH", weight: 15, title: "No Remote Kill-Switch or Unsigned Auto-Updates", description: "Rejects remote license kill-switches, silent auto-updates without user opt-in, or unsigned binary update channels." },
  { id: "SOV-06", category: "sovereignty", severity: "MEDIUM", weight: 10, title: "Source-Available Build Reproducibility & Merkle Custody Proof", description: "Verifies deterministic 0x00/0x01 domain-separated SHA-256 Merkle root and optional inclusion proof over build artifacts." },

  // Local Encrypted Vault KDF/HKDF/AEAD (VLT-01..06, total weight = 100)
  { id: "VLT-01", category: "vault_kdf", severity: "CRITICAL", weight: 25, title: "OWASP KDF Cost Floor (PBKDF2 >= 600k or Argon2id >= 64 MiB)", description: "Enforces PBKDF2-HMAC-SHA256 >= 600,000 iterations or Argon2id >= 65,536 KiB memory and >= 3 iterations (rejects scrypt/PBKDF2 below floor or unsalted hashes)." },
  { id: "VLT-02", category: "vault_kdf", severity: "CRITICAL", weight: 20, title: "Per-Vault Random Salt (>= 16 B) & AEAD Nonce Discipline", description: "Enforces unique per-vault >= 16-byte CSPRNG salt and >= 12-byte GCM / >= 24-byte XChaCha20 unique per-record nonces with zero reuse." },
  { id: "VLT-03", category: "vault_kdf", severity: "HIGH", weight: 15, title: "Authenticated Encryption Cipher Mode (AEAD Only)", description: "Requires AES-256-GCM, ChaCha20-Poly1305, XChaCha20-Poly1305, or AES-256-GCM-SIV; rejects ECB, unauthenticated CBC, CTR, or RC4." },
  { id: "VLT-04", category: "vault_kdf", severity: "HIGH", weight: 15, title: "RFC 5869 HKDF-SHA256 Domain Separation & Exact Derivation", description: "Requires non-empty HKDF context info label and verifies exact RFC 5869 PRK/OKM derivation when test material is supplied." },
  { id: "VLT-05", category: "vault_kdf", severity: "HIGH", weight: 15, title: "End-to-End Encrypted Sync Metadata Privacy", description: "Verifies sync relays cannot read plaintext filenames, folder trees, or search indexes, and never receive master wrapping keys." },
  { id: "VLT-06", category: "vault_kdf", severity: "MEDIUM", weight: 10, title: "Offline Recovery Key Entropy (>= 128-bit) & File Permissions", description: "Requires >= 128-bit recovery secret entropy and owner-only POSIX file mode (0600/0400, zero group/world bits) on local keyfiles." },

  // Self-Hosted Isolation & Auth (HST-01..06, total weight = 100)
  { id: "HST-01", category: "selfhost_isolation", severity: "CRITICAL", weight: 25, title: "Non-Root, Non-Privileged Container Execution", description: "Rejects UID 0 root runtime, privileged: true, network_mode: host, or mounted /var/run/docker.sock control sockets." },
  { id: "HST-02", category: "selfhost_isolation", severity: "CRITICAL", weight: 20, title: "RFC 1918 / RFC 4193 / Loopback Bind for Internal DB & Admin Ports", description: "Classifies every service bind address; rejects public wildcard (0.0.0.0/::) or public IP bindings on database/cache/admin ports (5432, 3306, 6379, 27017, 9200, etc.)." },
  { id: "HST-03", category: "selfhost_isolation", severity: "HIGH", weight: 15, title: "Strict Reverse-Proxy TLS >= 1.2, HSTS & Content-Security-Policy", description: "Enforces TLS 1.2/1.3, HSTS enabled, certificate verification active, and non-wildcard Content-Security-Policy on web gateways." },
  { id: "HST-04", category: "selfhost_isolation", severity: "HIGH", weight: 15, title: "RFC 7636 PKCE S256 OAuth2/OIDC Challenge Integrity", description: "Rejects implicit flow or plain PKCE method; deterministically verifies S256 Base64URL(SHA-256(code_verifier)) == code_challenge when supplied." },
  { id: "HST-05", category: "selfhost_isolation", severity: "HIGH", weight: 15, title: "Read-Only Root Filesystem & Dropped Linux Capabilities", description: "Requires read_only: true rootfs, cap_drop: [ALL], and no-new-privileges:true container security options." },
  { id: "HST-06", category: "selfhost_isolation", severity: "MEDIUM", weight: 10, title: "Resource Bounds (mem_limit / pids_limit) & Verified Encrypted Backups", description: "Verifies bounded container memory/PID limits against local DoS and offline checksum-verified encrypted backup retention." },

  // Polyglot Static Config & Source Scanner (LHP-01..16, 6*8 + 6*6 + 4*4 = 100)
  { id: "LHP-01", category: "static_code", severity: "CRITICAL", weight: 8, title: "Third-Party Analytics or Tracking SDK Detected", description: "Flags embedded Google Analytics, Segment, Mixpanel, Amplitude, Sentry, Facebook Pixel, Hotjar, or Datadog telemetry SDKs." },
  { id: "LHP-02", category: "static_code", severity: "HIGH", weight: 6, title: "External CDN or Remote Web-Font Reference", description: "Flags runtime fetches to fonts.googleapis.com, cdn.jsdelivr.net, unpkg.com, or cdnjs.cloudflare.com." },
  { id: "LHP-03", category: "static_code", severity: "CRITICAL", weight: 8, title: "Privileged Container or Docker Socket Mount", description: "Flags privileged: true, network_mode: host, or /var/run/docker.sock mounts in Docker/Compose manifests." },
  { id: "LHP-04", category: "static_code", severity: "CRITICAL", weight: 8, title: "Database or Admin Port Bound to Public Wildcard 0.0.0.0", description: "Flags 0.0.0.0:<db_port> or [::]:<db_port> exposure for PostgreSQL, MySQL, Redis, MongoDB, Elasticsearch, or etcd." },
  { id: "LHP-05", category: "static_code", severity: "MEDIUM", weight: 4, title: "Unpinned Mutable :latest Container Image Tag", description: "Flags image: repo:latest or FROM repo:latest instead of immutable digest-pinned images." },
  { id: "LHP-06", category: "static_code", severity: "HIGH", weight: 6, title: "Broken Hash or Unauthenticated ECB Cipher Mode", description: "Flags MD5/SHA1 password hashing or AES-ECB / DES / RC4 cipher usage." },
  { id: "LHP-07", category: "static_code", severity: "CRITICAL", weight: 8, title: "Hardcoded Static Salt, IV, or AEAD Nonce", description: "Flags hardcoded/constant salt, IV, or nonce literals in key derivation or encryption calls." },
  { id: "LHP-08", category: "static_code", severity: "HIGH", weight: 6, title: "Weak PBKDF2 Iteration Count (< 600,000)", description: "Flags pbkdf2 / pbkdf2Sync / pbkdf2_hmac calls configured below the 600,000 OWASP iteration floor." },
  { id: "LHP-09", category: "static_code", severity: "HIGH", weight: 6, title: "Plaintext HTTP Software Update or Telemetry Endpoint", description: "Flags non-loopback http:// update, download, or telemetry endpoint URLs susceptible to MITM." },
  { id: "LHP-10", category: "static_code", severity: "MEDIUM", weight: 4, title: "Opt-Out or Default-On Telemetry Flag", description: "Flags telemetry_enabled: true, enableTelemetry = true, or sendCrashReports = true defaults." },
  { id: "LHP-11", category: "static_code", severity: "CRITICAL", weight: 8, title: "TLS Certificate Verification Disabled", description: "Flags rejectUnauthorized: false, verify=False, InsecureSkipVerify: true, or NODE_TLS_REJECT_UNAUTHORIZED=0." },
  { id: "LHP-12", category: "static_code", severity: "CRITICAL", weight: 8, title: "Hardcoded Database or Admin Password Literal", description: "Flags hardcoded POSTGRES_PASSWORD, MYSQL_ROOT_PASSWORD, REDIS_PASSWORD, or ADMIN_PASSWORD literals." },
  { id: "LHP-13", category: "static_code", severity: "HIGH", weight: 6, title: "Container Explicitly Configured as USER root", description: "Flags USER root / USER 0 or user: '0:0' in Dockerfiles or Compose manifests." },
  { id: "LHP-14", category: "static_code", severity: "HIGH", weight: 6, title: "Dynamic Shell or Eval Code Execution Sink", description: "Flags shell=True, template-interpolated exec( commands, or eval( / new Function( sinks." },
  { id: "LHP-15", category: "static_code", severity: "MEDIUM", weight: 4, title: "Permissive Wildcard CORS Combined With Credentials", description: "Flags Access-Control-Allow-Origin: * paired with credentials: true or Allow-Credentials: true." },
  { id: "LHP-16", category: "static_code", severity: "MEDIUM", weight: 4, title: "World-Writable File Permission (0777 / 0666)", description: "Flags chmod 777 / 0777 / 0o777 / 0666 / 0o666 loosening local vault or backup storage." }
]);

const RULE_BY_ID = Object.freeze(Object.fromEntries(RULES_CATALOG.map((r) => [r.id, r])));

function makeFinding(ruleId, message, evidence = {}) {
  const meta = RULE_BY_ID[ruleId];
  return {
    rule_id: ruleId,
    category: meta.category,
    severity: meta.severity,
    weight: meta.weight,
    title: meta.title,
    message,
    evidence
  };
}

function finalizeReport(engineName, checksRun, findings, extra = {}) {
  let deducted = 0;
  for (const f of findings) deducted += f.weight;
  const score = Math.max(0, 100 - deducted);
  const verdict = findings.length === 0 ? "PASS" : score >= 70 ? "WARN" : "FAIL";
  return {
    schema_version: "1.0.0",
    tool: "localhostproof-mcp",
    tool_version: LOCALHOSTPROOF_VERSION,
    engine: engineName,
    verdict,
    score,
    checks_run: checksRun,
    findings_count: findings.length,
    findings,
    ...extra
  };
}

function extractHost(rawUrlOrHost) {
  const s = String(rawUrlOrHost || "").trim().toLowerCase();
  if (!s) return "";
  const noProto = s.replace(/^[a-z][a-z0-9+.-]*:\/\//, "");
  const hostPort = noProto.split(/[/?#]/)[0];
  if (hostPort.startsWith("[")) {
    const end = hostPort.indexOf("]");
    return end !== -1 ? hostPort.slice(1, end) : hostPort;
  }
  return hostPort.split(":")[0];
}

function matchesDomainList(rawValue, domainList) {
  const host = extractHost(rawValue);
  if (!host) return null;
  for (const d of domainList) {
    if (host === d || host.endsWith("." + d)) return d;
  }
  return null;
}

// ---------------------------------------------------------------------------
// 1. Local Sovereignty Verifier (SOV-01..06)
// ---------------------------------------------------------------------------
export function verifyLocalSovereignty(bundle) {
  const b = bundle && typeof bundle === "object" ? bundle : {};
  const findings = [];

  // SOV-01: Third-party telemetry or ad-beacon egress
  const endpoints = Array.isArray(b.outbound_endpoints) ? b.outbound_endpoints : [];
  const telemetryHits = [];
  for (const ep of endpoints) {
    const hit = matchesDomainList(ep, SOVEREIGNTY_CONSTANTS.blocked_telemetry_domains);
    if (hit) telemetryHits.push({ endpoint: String(ep), matched_domain: hit });
  }
  if (b.telemetry_opt_in_default === true || telemetryHits.length > 0) {
    findings.push(
      makeFinding(
        "SOV-01",
        telemetryHits.length > 0
          ? `Detected ${telemetryHits.length} third-party telemetry/ad-beacon egress endpoint(s)`
          : "Telemetry is enabled by default without explicit user opt-in",
        { telemetry_hits: telemetryHits, telemetry_opt_in_default: Boolean(b.telemetry_opt_in_default) }
      )
    );
  }

  // SOV-02: Mandatory proprietary cloud identity lock-in
  const idps = Array.isArray(b.identity_providers) ? b.identity_providers : [];
  const lockedIdps = [];
  for (const idp of idps) {
    const hit = matchesDomainList(idp, SOVEREIGNTY_CONSTANTS.proprietary_cloud_idps);
    if (hit) lockedIdps.push({ provider: String(idp), matched_domain: hit });
  }
  if (b.requires_cloud_account === true || b.offline_capable !== true || lockedIdps.length > 0) {
    findings.push(
      makeFinding(
        "SOV-02",
        "Application enforces cloud account login, proprietary IdP dependency, or cannot run fully offline",
        {
          requires_cloud_account: Boolean(b.requires_cloud_account),
          offline_capable: Boolean(b.offline_capable),
          proprietary_idps: lockedIdps
        }
      )
    );
  }

  // SOV-03: External CDN or web-font surveillance leaks
  const assets = Array.isArray(b.ui_asset_urls) ? b.ui_asset_urls : [];
  const cdnHits = [];
  for (const u of assets) {
    const hit = matchesDomainList(u, SOVEREIGNTY_CONSTANTS.blocked_external_cdn_domains);
    if (hit) cdnHits.push({ url: String(u), matched_domain: hit });
  }
  if (cdnHits.length > 0) {
    findings.push(
      makeFinding("SOV-03", `Detected ${cdnHits.length} external CDN/web-font reference(s) leaking user IPs`, {
        external_cdn_hits: cdnHits
      })
    );
  }

  // SOV-04: Open data-export portability
  const exportFormats = Array.isArray(b.data_export_formats)
    ? b.data_export_formats.map((x) => String(x).trim().toLowerCase())
    : [];
  const validExports = exportFormats.filter((fmt) => SOVEREIGNTY_CONSTANTS.open_export_formats.includes(fmt));
  if (validExports.length === 0 || b.offline_export_supported !== true) {
    findings.push(
      makeFinding("SOV-04", "Missing open-standard offline data-export portability", {
        data_export_formats: exportFormats,
        offline_export_supported: Boolean(b.offline_export_supported)
      })
    );
  }

  // SOV-05: Remote kill-switch or unsigned auto-updates
  const upd = b.update_policy && typeof b.update_policy === "object" ? b.update_policy : {};
  const badUpdate =
    upd.remote_kill_switch === true ||
    upd.silent_auto_update === true ||
    upd.signature_verified !== true ||
    (typeof upd.update_url === "string" && upd.update_url.trim().toLowerCase().startsWith("http://"));
  if (badUpdate) {
    findings.push(
      makeFinding("SOV-05", "Unsafe update policy: remote kill-switch, silent auto-update, unsigned artifacts, or plaintext HTTP URL", {
        remote_kill_switch: Boolean(upd.remote_kill_switch),
        silent_auto_update: Boolean(upd.silent_auto_update),
        signature_verified: Boolean(upd.signature_verified),
        update_url: String(upd.update_url || "")
      })
    );
  }

  // SOV-06: Source-available reproducibility & 0x00/0x01 Merkle custody proof
  const prov = b.build_provenance && typeof b.build_provenance === "object" ? b.build_provenance : {};
  const artifacts = Array.isArray(prov.canonical_artifacts) ? prov.canonical_artifacts : [];
  let computedRoot = null;
  let merkleOk = false;
  let inclusionOk = true;
  if (artifacts.length > 0 && typeof prov.expected_merkle_root === "string") {
    computedRoot = merkleRootFromCanonicalItems(artifacts);
    merkleOk = computedRoot === prov.expected_merkle_root.toLowerCase();
    if (prov.inclusion_check && typeof prov.inclusion_check === "object") {
      inclusionOk = verifyMerkleInclusionProof(
        prov.inclusion_check.leaf,
        prov.inclusion_check.proof,
        prov.expected_merkle_root.toLowerCase()
      );
    }
  }
  if (prov.source_available !== true || !merkleOk || !inclusionOk) {
    findings.push(
      makeFinding("SOV-06", "Missing source-available declaration or Merkle build provenance verification failure", {
        source_available: Boolean(prov.source_available),
        computed_merkle_root: computedRoot,
        expected_merkle_root: String(prov.expected_merkle_root || ""),
        merkle_match: merkleOk,
        inclusion_proof_ok: inclusionOk
      })
    );
  }

  return finalizeReport("verify_local_sovereignty", ["SOV-01", "SOV-02", "SOV-03", "SOV-04", "SOV-05", "SOV-06"], findings, {
    app_name: String(b.app_name || "unknown-app"),
    computed_merkle_root: computedRoot,
    synthetic_calibration_fixture: Boolean(b.synthetic_calibration_fixture)
  });
}

// ---------------------------------------------------------------------------
// 2. Local Encrypted Vault KDF/HKDF/AEAD Verifier (VLT-01..06)
// ---------------------------------------------------------------------------
export function verifyVaultKdfAead(bundle) {
  const b = bundle && typeof bundle === "object" ? bundle : {};
  const findings = [];

  // VLT-01: OWASP KDF Cost Floor
  const kdf = b.kdf && typeof b.kdf === "object" ? b.kdf : {};
  const algo = String(kdf.algorithm || "").trim().toLowerCase();
  const iters = Number(kdf.iterations || 0);
  const memKib = Number(kdf.memory_kib || 0);
  let kdfOk = false;
  if (algo === "pbkdf2-hmac-sha256") {
    kdfOk = Number.isFinite(iters) && iters >= SOVEREIGNTY_CONSTANTS.owasp_pbkdf2_sha256_min_iterations;
  } else if (algo === "argon2id") {
    kdfOk =
      Number.isFinite(memKib) &&
      memKib >= SOVEREIGNTY_CONSTANTS.owasp_argon2id_min_memory_kib &&
      Number.isFinite(iters) &&
      iters >= SOVEREIGNTY_CONSTANTS.owasp_argon2id_min_iterations;
  }
  if (!kdfOk) {
    findings.push(
      makeFinding("VLT-01", "Vault KDF fails OWASP minimum work factor (PBKDF2-HMAC-SHA256 >= 600,000 or Argon2id >= 64 MiB & >= 3 iter)", {
        algorithm: algo || "missing",
        iterations: iters,
        memory_kib: memKib
      })
    );
  }

  // VLT-02: Salt & AEAD Nonce Discipline
  const cipher = b.cipher && typeof b.cipher === "object" ? b.cipher : {};
  const cipherName = String(cipher.algorithm || "").trim().toLowerCase();
  const saltBytes = Number(kdf.salt_bytes || 0);
  const nonceBytes = Number(cipher.nonce_bytes || 0);
  const reqNonce = cipherName.includes("xchacha")
    ? SOVEREIGNTY_CONSTANTS.min_xchacha_nonce_bytes
    : SOVEREIGNTY_CONSTANTS.min_gcm_nonce_bytes;
  const saltNonceBad =
    !Number.isFinite(saltBytes) ||
    saltBytes < SOVEREIGNTY_CONSTANTS.min_kdf_salt_bytes ||
    kdf.unique_per_vault_salt !== true ||
    !Number.isFinite(nonceBytes) ||
    nonceBytes < reqNonce ||
    cipher.unique_per_record_nonce !== true;
  if (saltNonceBad) {
    findings.push(
      makeFinding("VLT-02", "Insufficient KDF salt length, static salt, short AEAD nonce, or non-unique record nonce policy", {
        salt_bytes: saltBytes,
        unique_per_vault_salt: Boolean(kdf.unique_per_vault_salt),
        nonce_bytes: nonceBytes,
        required_nonce_bytes: reqNonce,
        unique_per_record_nonce: Boolean(cipher.unique_per_record_nonce)
      })
    );
  }

  // VLT-03: Authenticated Encryption Cipher Mode (AEAD only)
  const aeadOk = SOVEREIGNTY_CONSTANTS.allowed_aead_ciphers.includes(cipherName) && cipher.authenticated === true;
  if (!aeadOk) {
    findings.push(
      makeFinding("VLT-03", "Cipher mode is unauthenticated or not on the approved AEAD allowlist", {
        cipher_algorithm: cipherName || "missing",
        authenticated: Boolean(cipher.authenticated)
      })
    );
  }

  // VLT-04: RFC 5869 HKDF-SHA256 Domain Separation & Exact Derivation
  const hkdf = b.hkdf && typeof b.hkdf === "object" ? b.hkdf : {};
  const domainLabel = String(hkdf.domain_info_label || "").trim();
  let hkdfVectorOk = true;
  let computedOkmHex = null;
  if (hkdf.kat_check && typeof hkdf.kat_check === "object") {
    try {
      const derived = hkdfSha256Hex(
        hkdf.kat_check.ikm_hex,
        hkdf.kat_check.salt_hex || "",
        hkdf.kat_check.info_hex || "",
        Number(hkdf.kat_check.length_bytes)
      );
      computedOkmHex = derived.okm_hex;
      hkdfVectorOk =
        derived.prk_hex === String(hkdf.kat_check.expected_prk_hex || "").toLowerCase() &&
        derived.okm_hex === String(hkdf.kat_check.expected_okm_hex || "").toLowerCase();
    } catch (_err) {
      hkdfVectorOk = false;
    }
  }
  if (!domainLabel || hkdf.uses_hkdf_sha256 !== true || !hkdfVectorOk) {
    findings.push(
      makeFinding("VLT-04", "Missing RFC 5869 HKDF-SHA256 domain separation label or HKDF derivation vector mismatch", {
        uses_hkdf_sha256: Boolean(hkdf.uses_hkdf_sha256),
        domain_info_label: domainLabel,
        hkdf_vector_ok: hkdfVectorOk,
        computed_okm_hex: computedOkmHex
      })
    );
  }

  // VLT-05: E2EE Sync Metadata Privacy
  const sync = b.sync && typeof b.sync === "object" ? b.sync : {};
  const syncBad =
    sync.filenames_encrypted !== true ||
    sync.search_index_local_only !== true ||
    sync.server_receives_master_key === true;
  if (syncBad) {
    findings.push(
      makeFinding("VLT-05", "Sync design leaks plaintext filenames/search index or transmits master key material to relay", {
        filenames_encrypted: Boolean(sync.filenames_encrypted),
        search_index_local_only: Boolean(sync.search_index_local_only),
        server_receives_master_key: Boolean(sync.server_receives_master_key)
      })
    );
  }

  // VLT-06: Recovery Key Entropy & Local File Permissions
  const rec = b.recovery && typeof b.recovery === "object" ? b.recovery : {};
  const entropyBits = Number(rec.entropy_bits || 0);
  const modeStr = String(rec.posix_file_mode || "").trim();
  const modeParsed = /^[0-7]{3,4}$/.test(modeStr) ? parseInt(modeStr, 8) : null;
  const modeSafe = modeParsed !== null && (modeParsed & 0o077) === 0 && (modeParsed & 0o400) !== 0;
  if (!Number.isFinite(entropyBits) || entropyBits < SOVEREIGNTY_CONSTANTS.min_recovery_entropy_bits || !modeSafe) {
    findings.push(
      makeFinding("VLT-06", "Recovery key entropy below 128 bits or overly permissive local POSIX file mode (expected 0600/0400)", {
        entropy_bits: entropyBits,
        posix_file_mode: modeStr || "missing",
        mode_safe: modeSafe
      })
    );
  }

  return finalizeReport("verify_vault_kdf_aead", ["VLT-01", "VLT-02", "VLT-03", "VLT-04", "VLT-05", "VLT-06"], findings, {
    vault_name: String(b.vault_name || "unknown-vault"),
    computed_okm_hex: computedOkmHex,
    synthetic_calibration_fixture: Boolean(b.synthetic_calibration_fixture)
  });
}

// ---------------------------------------------------------------------------
// 3. Self-Hosted Container, Network & PKCE Isolation Verifier (HST-01..06)
// ---------------------------------------------------------------------------
export function verifySelfHostIsolation(bundle) {
  const b = bundle && typeof bundle === "object" ? bundle : {};
  const findings = [];

  // HST-01: Non-Root, Non-Privileged Container Runtime
  const ctr = b.container && typeof b.container === "object" ? b.container : {};
  const uid = ctr.run_as_uid;
  const badCtr =
    !Number.isInteger(uid) ||
    uid <= 0 ||
    ctr.privileged === true ||
    String(ctr.network_mode || "").toLowerCase() === "host" ||
    ctr.docker_sock_mounted === true;
  if (badCtr) {
    findings.push(
      makeFinding("HST-01", "Container executes as root/UID 0, privileged, host network, or mounts /var/run/docker.sock", {
        run_as_uid: uid ?? null,
        privileged: Boolean(ctr.privileged),
        network_mode: String(ctr.network_mode || ""),
        docker_sock_mounted: Boolean(ctr.docker_sock_mounted)
      })
    );
  }

  // HST-02: RFC 1918 / RFC 4193 / Loopback Bind for Internal DB & Admin Ports
  const bindings = Array.isArray(b.service_bindings) ? b.service_bindings : [];
  const exposedBindings = [];
  const classifiedBindings = [];
  for (const item of bindings) {
    if (!item || typeof item !== "object") continue;
    const port = Number(item.port || 0);
    const cls = classifyBindAddress(item.bind_address);
    const isInternal =
      item.internal_only === true || SOVEREIGNTY_CONSTANTS.sensitive_internal_ports.includes(port);
    classifiedBindings.push({
      service: String(item.service || "unnamed"),
      port,
      bind_address: cls.address,
      scope: cls.scope,
      is_private_or_loopback: cls.is_private_or_loopback,
      internal_only: isInternal
    });
    if (isInternal && !cls.is_private_or_loopback) {
      exposedBindings.push({
        service: String(item.service || "unnamed"),
        port,
        bind_address: cls.address,
        scope: cls.scope
      });
    }
  }
  if (bindings.length === 0 || exposedBindings.length > 0) {
    findings.push(
      makeFinding(
        "HST-02",
        exposedBindings.length > 0
          ? `Detected ${exposedBindings.length} internal DB/admin port(s) exposed on public or wildcard addresses`
          : "Missing service_bindings inventory for bind-address verification",
        { exposed_bindings: exposedBindings }
      )
    );
  }

  // HST-03: TLS >= 1.2, HSTS & Strict CSP
  const proxy = b.reverse_proxy && typeof b.reverse_proxy === "object" ? b.reverse_proxy : {};
  const tlsVer = String(proxy.tls_min_version || "").trim();
  const csp = String(proxy.csp_header || "").trim();
  const cspBad = !csp || csp.includes("unsafe-inline") || csp.includes("unsafe-eval") || !csp.includes("default-src");
  if (
    !SOVEREIGNTY_CONSTANTS.allowed_tls_versions.includes(tlsVer) ||
    proxy.hsts_enabled !== true ||
    proxy.cert_verify_enabled !== true ||
    cspBad
  ) {
    findings.push(
      makeFinding("HST-03", "Reverse proxy missing TLS >= 1.2, HSTS, cert verification, or hardened Content-Security-Policy", {
        tls_min_version: tlsVer || "missing",
        hsts_enabled: Boolean(proxy.hsts_enabled),
        cert_verify_enabled: Boolean(proxy.cert_verify_enabled),
        csp_safe: !cspBad
      })
    );
  }

  // HST-04: RFC 7636 PKCE S256 OAuth2/OIDC Verification
  const auth = b.auth && typeof b.auth === "object" ? b.auth : {};
  const flow = String(auth.oauth_flow || "").trim().toLowerCase();
  const pkceMethod = String(auth.pkce_method || "").trim();
  let computedChallenge = null;
  let pkceChallengeOk = true;
  if (auth.pkce_sample && typeof auth.pkce_sample === "object") {
    try {
      computedChallenge = computePkceS256Challenge(auth.pkce_sample.code_verifier);
      pkceChallengeOk = computedChallenge === String(auth.pkce_sample.expected_code_challenge || "");
    } catch (_err) {
      pkceChallengeOk = false;
    }
  }
  const authBad =
    flow === "implicit" ||
    (flow !== "local_only" && (pkceMethod !== "S256" || !pkceChallengeOk));
  if (authBad) {
    findings.push(
      makeFinding("HST-04", "Insecure OAuth2/OIDC flow or RFC 7636 PKCE S256 verification failure", {
        oauth_flow: flow || "missing",
        pkce_method: pkceMethod || "missing",
        computed_pkce_challenge: computedChallenge,
        pkce_challenge_ok: pkceChallengeOk
      })
    );
  }

  // HST-05: Read-Only Rootfs & Cap Drop
  const capDrop = Array.isArray(ctr.cap_drop) ? ctr.cap_drop.map((c) => String(c).toUpperCase()) : [];
  if (ctr.read_only_rootfs !== true || !capDrop.includes("ALL") || ctr.no_new_privileges !== true) {
    findings.push(
      makeFinding("HST-05", "Container lacks read_only rootfs, cap_drop: [ALL], or no-new-privileges hardening", {
        read_only_rootfs: Boolean(ctr.read_only_rootfs),
        cap_drop: capDrop,
        no_new_privileges: Boolean(ctr.no_new_privileges)
      })
    );
  }

  // HST-06: Resource Limits & Verified Offline Backups
  const res = b.resources_and_backup && typeof b.resources_and_backup === "object" ? b.resources_and_backup : {};
  const memMb = Number(res.mem_limit_mb || 0);
  const pids = Number(res.pids_limit || 0);
  if (
    !Number.isFinite(memMb) ||
    memMb <= 0 ||
    !Number.isFinite(pids) ||
    pids <= 0 ||
    res.encrypted_offline_backup !== true ||
    res.backup_checksum_verified !== true
  ) {
    findings.push(
      makeFinding("HST-06", "Missing container mem_limit/pids_limit caps or unverified offline encrypted backups", {
        mem_limit_mb: memMb,
        pids_limit: pids,
        encrypted_offline_backup: Boolean(res.encrypted_offline_backup),
        backup_checksum_verified: Boolean(res.backup_checksum_verified)
      })
    );
  }

  return finalizeReport("verify_selfhost_isolation", ["HST-01", "HST-02", "HST-03", "HST-04", "HST-05", "HST-06"], findings, {
    stack_name: String(b.stack_name || "unknown-stack"),
    classified_bindings: classifiedBindings,
    computed_pkce_challenge: computedChallenge,
    synthetic_calibration_fixture: Boolean(b.synthetic_calibration_fixture)
  });
}

// ---------------------------------------------------------------------------
// 4. Comment-Stripped Polyglot Static Config & Source Auditor (LHP-01..16)
// ---------------------------------------------------------------------------
export function stripCommentsPreserveLines(source) {
  const s = String(source || "");
  const out = [];
  let i = 0;
  const n = s.length;

  while (i < n) {
    const ch = s[i];
    const next = i + 1 < n ? s[i + 1] : "";
    const next2 = i + 2 < n ? s[i + 2] : "";

    // Python triple-quoted docstrings / multiline comments
    if ((ch === "\"" && next === "\"" && next2 === "\"") || (ch === "'" && next === "'" && next2 === "'")) {
      const q = ch;
      out.push("   ");
      i += 3;
      while (i < n) {
        if (s[i] === q && i + 2 < n && s[i + 1] === q && s[i + 2] === q) {
          out.push("   ");
          i += 3;
          break;
        }
        out.push(s[i] === "\n" ? "\n" : " ");
        i += 1;
      }
      continue;
    }

    // String literals: preserve content so URLs like "https://..." are NOT treated as // comments
    if (ch === "\"" || ch === "'" || ch === "`") {
      const quote = ch;
      out.push(ch);
      i += 1;
      while (i < n) {
        const c = s[i];
        out.push(c);
        if (c === "\\" && i + 1 < n) {
          i += 1;
          out.push(s[i]);
          i += 1;
          continue;
        }
        i += 1;
        if (c === quote) break;
      }
      continue;
    }

    // C/JS block comments /* ... */
    if (ch === "/" && next === "*") {
      out.push("  ");
      i += 2;
      while (i < n) {
        if (s[i] === "*" && i + 1 < n && s[i + 1] === "/") {
          out.push("  ");
          i += 2;
          break;
        }
        out.push(s[i] === "\n" ? "\n" : " ");
        i += 1;
      }
      continue;
    }

    // C/JS line comments // ...
    if (ch === "/" && next === "/") {
      while (i < n && s[i] !== "\n") {
        out.push(" ");
        i += 1;
      }
      continue;
    }

    // YAML/Python/Dockerfile/Shell line comments # ...
    if (ch === "#") {
      while (i < n && s[i] !== "\n") {
        out.push(" ");
        i += 1;
      }
      continue;
    }

    out.push(ch);
    i += 1;
  }

  return out.join("");
}

const STATIC_PATTERNS = [
  {
    id: "LHP-01",
    regex: /(?:google-analytics\.com|googletagmanager\.com|segment\.io|mixpanel\.com|amplitude\.com|sentry\.io|facebook\.net|hotjar\.com|datadoghq\.com|posthog\.com|clarity\.ms)/i,
    msg: "Third-party telemetry or analytics endpoint/SDK referenced in live config or source"
  },
  {
    id: "LHP-02",
    regex: /(?:fonts\.googleapis\.com|fonts\.gstatic\.com|cdn\.jsdelivr\.net|unpkg\.com|cdnjs\.cloudflare\.com|ajax\.googleapis\.com)/i,
    msg: "External CDN or remote web-font dependency referenced instead of local self-hosted assets"
  },
  {
    id: "LHP-03",
    regex: /(?:\bprivileged\s*:\s*true\b|\bnetwork_mode\s*:\s*["']?host["']?|\/var\/run\/docker\.sock)/i,
    msg: "Container privilege escalation: privileged: true, network_mode: host, or docker.sock mount"
  },
  {
    id: "LHP-04",
    regex: /(?:0\.0\.0\.0|\[::\]):(?:5432|3306|6379|27017|9200|9300|11211|2379|2375)\b/i,
    msg: "Internal database/cache/admin port bound to public wildcard 0.0.0.0 or [::]"
  },
  {
    id: "LHP-05",
    regex: /(?:^\s*FROM\s+[a-z0-9._/-]+:latest\b|\bimage\s*:\s*["']?[a-z0-9._/-]+:latest["']?)/i,
    msg: "Unpinned mutable :latest container image tag detected; pin an immutable SHA-256 digest"
  },
  {
    id: "LHP-06",
    regex: /(?:\baes-(?:128|192|256)-ecb\b|MODE_ECB|createHash\(\s*["'](?:md5|sha1)["']\s*\)|hashlib\.(?:md5|sha1)\s*\(|\bDES\b|\bRC4\b)/i,
    msg: "Broken digest (MD5/SHA1) or unauthenticated ECB/DES/RC4 cipher detected"
  },
  {
    id: "LHP-07",
    regex: /(?:(?:const|let|var)\s+(?:static_?salt|fixed_?salt|static_?iv|fixed_?iv|static_?nonce|hardcoded_?nonce|salt|iv|nonce)\s*=\s*["'][A-Za-z0-9+/=_-]{6,}["']|\b(?:STATIC_SALT|FIXED_IV|HARDCODED_NONCE)\s*=\s*b?["'][^"']+["'])/i,
    msg: "Hardcoded static salt, IV, or AEAD nonce literal detected"
  },
  {
    id: "LHP-08",
    regex: /(?:\bpbkdf2(?:Sync)?\s*\([^,\n]+,[^,\n]+,\s*([1-9][0-9]{0,9})\b|\bpbkdf2_hmac\s*\([^,\n]+,[^,\n]+,[^,\n]+,\s*([1-9][0-9]{0,9})\b)/i,
    msg: "PBKDF2 iteration count below the OWASP 600,000 minimum floor",
    validateMatch: (m) => {
      const n = Number(m[1] || m[2]);
      return Number.isFinite(n) && n < SOVEREIGNTY_CONSTANTS.owasp_pbkdf2_sha256_min_iterations;
    }
  },
  {
    id: "LHP-09",
    regex: /\bhttp:\/\/(?!(?:127\.0\.0\.1|localhost|\[::1\]|10\.|192\.168\.|172\.(?:1[6-9]|2[0-9]|3[01])\.))[a-z0-9.-]+/i,
    msg: "Plaintext HTTP non-local endpoint detected; require HTTPS or local loopback/RFC1918"
  },
  {
    id: "LHP-10",
    regex: /(?:\btelemetry_enabled\s*[:=]\s*true\b|\benableTelemetry\s*[:=]\s*true\b|\bsendCrashReports\s*[:=]\s*true\b|\bTELEMETRY_ENABLED\s*=\s*(?:1|true)\b)/i,
    msg: "Default-on telemetry or crash-reporting flag enabled"
  },
  {
    id: "LHP-11",
    regex: /(?:\brejectUnauthorized\s*:\s*false\b|\bverify\s*=\s*False\b|\bInsecureSkipVerify\s*:\s*true\b|\bNODE_TLS_REJECT_UNAUTHORIZED\s*=\s*["']?0["']?)/i,
    msg: "TLS certificate verification explicitly disabled"
  },
  {
    id: "LHP-12",
    regex: /\b(?:POSTGRES_PASSWORD|MYSQL_ROOT_PASSWORD|REDIS_PASSWORD|MONGO_INITDB_ROOT_PASSWORD|ADMIN_PASSWORD)\s*[:=]\s*["']?(?!\$\{)[A-Za-z0-9!@#$%^&*._-]{4,}["']?/i,
    msg: "Hardcoded database or admin password literal in configuration"
  },
  {
    id: "LHP-13",
    regex: /(?:^\s*USER\s+(?:root|0)\b|\buser\s*:\s*["']0(?::0)?["']|\buser\s*:\s*0(?::0)?\s*$)/i,
    msg: "Container explicitly configured to run as root (UID 0)"
  },
  {
    id: "LHP-14",
    regex: /(?:\bshell\s*=\s*True\b|\b(?:child_proc(?:ess)?\.)?exec\s*\(\s*`|\beval\s*\(|\bnew\s+Function\s*\()/i,
    msg: "Dynamic shell interpolation or eval/Function code-execution sink detected"
  },
  {
    id: "LHP-15",
    regex: /(?:Access-Control-Allow-Origin["']?\s*[:=]\s*["']?\*["']?[^\n]{0,120}(?:credentials|Allow-Credentials)[^\n]{0,30}true|(?:origin\s*:\s*["']\*["'][^\n]{0,80}credentials\s*:\s*true))/i,
    msg: "Wildcard CORS origin '*' paired with credentials enabled"
  },
  {
    id: "LHP-16",
    regex: /(?:\bchmod\s+(?:-R\s+)?(?:0?777|0?666)\b|\b0o?(?:777|666)\b)/i,
    msg: "World-writable POSIX permission (0777 or 0666) weakens local vault/storage isolation"
  }
];

export function auditSelfHostConfigSource(source, filename = "stack.config.js") {
  const cleaned = stripCommentsPreserveLines(source);
  const lines = cleaned.split(/\r?\n/);
  const findings = [];
  const seenRule = new Set();

  for (const pat of STATIC_PATTERNS) {
    for (let idx = 0; idx < lines.length; idx += 1) {
      const line = lines[idx];
      const m = pat.regex.exec(line);
      if (!m) continue;
      if (pat.validateMatch && !pat.validateMatch(m)) continue;
      if (!seenRule.has(pat.id)) {
        seenRule.add(pat.id);
        findings.push(
          makeFinding(pat.id, pat.msg, {
            file: String(filename),
            line: idx + 1,
            snippet: line.trim().slice(0, 140)
          })
        );
      }
      break;
    }
  }

  const staticIds = STATIC_PATTERNS.map((p) => p.id);
  return finalizeReport("audit_selfhost_config_source", staticIds, findings, {
    filename: String(filename),
    lines_scanned: lines.length
  });
}

export function toSarif(auditReport) {
  const r = auditReport && typeof auditReport === "object" ? auditReport : { findings: [], filename: "stack.config.js" };
  const sevMap = { CRITICAL: "error", HIGH: "error", MEDIUM: "warning", LOW: "note" };
  const usedIds = new Set((r.findings || []).map((f) => f.rule_id));
  const rules = RULES_CATALOG.filter((rc) => rc.category === "static_code" || usedIds.has(rc.id)).map((rc) => ({
    id: rc.id,
    name: rc.title,
    shortDescription: { text: rc.title },
    fullDescription: { text: rc.description },
    defaultConfiguration: { level: sevMap[rc.severity] || "warning" }
  }));

  const results = (r.findings || []).map((f) => ({
    ruleId: f.rule_id,
    level: sevMap[f.severity] || "warning",
    message: { text: f.message },
    locations: [
      {
        physicalLocation: {
          artifactLocation: { uri: (f.evidence && f.evidence.file) || r.filename || "stack.config.js" },
          region: { startLine: (f.evidence && f.evidence.line) || 1 }
        }
      }
    ]
  }));

  return {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: "LocalHostProof-MCP",
            version: LOCALHOSTPROOF_VERSION,
            informationUri: "https://github.com/duongynhi000006-tech/localhostproof-mcp",
            rules
          }
        },
        results
      }
    ]
  };
}

export function getRulesCatalog() {
  const counts = { total: RULES_CATALOG.length, sovereignty: 0, vault_kdf: 0, selfhost_isolation: 0, static_code: 0 };
  for (const r of RULES_CATALOG) counts[r.category] += 1;
  return {
    schema_version: "1.0.0",
    tool: "localhostproof-mcp",
    version: LOCALHOSTPROOF_VERSION,
    license: "MIT",
    rules_summary: counts,
    constants: SOVEREIGNTY_CONSTANTS,
    calibration_note:
      "Bundled fixtures are explicitly marked synthetic_calibration_fixture: true alongside official RFC 5869, RFC 6070, and RFC 7636 known-answer test vectors.",
    rules: RULES_CATALOG
  };
}
