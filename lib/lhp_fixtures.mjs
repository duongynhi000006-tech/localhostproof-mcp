// LocalHostProof-MCP v1.0.0 - Official RFC Known-Answer Test Vectors & Synthetic Calibration Fixtures.
// Every scenario bundle is explicitly labeled synthetic_calibration_fixture: true.
// Pure Web-Standard JS ESM - zero third-party dependencies.

import { bytesToHex, concatBytes, merkleRootFromCanonicalItems, sha256Bytes, utf8ToBytes } from "./lhp_kdf_primitives.mjs";

// Official NIST FIPS 180-4 SHA-256 vectors
export const SHA256_OFFICIAL_VECTORS = Object.freeze([
  { input: "", expected: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855" },
  { input: "abc", expected: "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad" }
]);

// Official RFC 5869 HKDF-SHA256 Test Cases 1 & 3
export const HKDF_RFC5869_VECTORS = Object.freeze([
  {
    name: "RFC5869_TC1",
    ikm_hex: "0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b",
    salt_hex: "000102030405060708090a0b0c",
    info_hex: "f0f1f2f3f4f5f6f7f8f9",
    length_bytes: 42,
    expected_prk_hex: "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5",
    expected_okm_hex: "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"
  },
  {
    name: "RFC5869_TC3_ZERO_SALT_INFO",
    ikm_hex: "0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b",
    salt_hex: "",
    info_hex: "",
    length_bytes: 42,
    expected_prk_hex: "19ef24a32c717b167f33a91d6f648bdf96596776afdb6377ac434c1c293ccb04",
    expected_okm_hex: "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8"
  }
]);

// Official PBKDF2-HMAC-SHA256 Test Vectors (RFC 7914 / NIST calibration)
export const PBKDF2_OFFICIAL_VECTORS = Object.freeze([
  {
    name: "PBKDF2_SHA256_C1",
    password: "password",
    salt: "salt",
    iterations: 1,
    dk_len: 32,
    expected_hex: "120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b"
  },
  {
    name: "PBKDF2_SHA256_C2",
    password: "password",
    salt: "salt",
    iterations: 2,
    dk_len: 32,
    expected_hex: "ae4d0c95af6b46d32d0adff928f06dd02a303f8ef3c251dfd6e2d85a95474c43"
  },
  {
    name: "PBKDF2_SHA256_C4096",
    password: "password",
    salt: "salt",
    iterations: 4096,
    dk_len: 32,
    expected_hex: "c5e478d59288c841aa530db6845c4c8d962893a001ce4e11a4963873aa98134a"
  }
]);

// Official RFC 7636 Appendix B PKCE S256 Test Vector
export const PKCE_RFC7636_VECTOR = Object.freeze({
  code_verifier: "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk",
  expected_code_challenge: "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
});

// RFC 1918 / RFC 4193 / RFC 4291 / RFC 6598 Tricky CIDR Boundary Matrix
export const CIDR_BOUNDARY_VECTORS = Object.freeze([
  { address: "127.0.0.1", scope: "LOOPBACK", is_private_or_loopback: true },
  { address: "127.255.255.254", scope: "LOOPBACK", is_private_or_loopback: true },
  { address: "::1", scope: "LOOPBACK", is_private_or_loopback: true },
  { address: "[::1]", scope: "LOOPBACK", is_private_or_loopback: true },
  { address: "10.0.0.1", scope: "RFC1918_10", is_private_or_loopback: true },
  { address: "172.16.0.1", scope: "RFC1918_172", is_private_or_loopback: true },
  { address: "172.31.255.254", scope: "RFC1918_172", is_private_or_loopback: true },
  { address: "172.15.255.254", scope: "PUBLIC_IPV4", is_private_or_loopback: false },
  { address: "172.32.0.1", scope: "PUBLIC_IPV4", is_private_or_loopback: false },
  { address: "192.168.1.50", scope: "RFC1918_192", is_private_or_loopback: true },
  { address: "100.64.0.1", scope: "RFC6598_WG_MESH", is_private_or_loopback: true },
  { address: "100.127.255.254", scope: "RFC6598_WG_MESH", is_private_or_loopback: true },
  { address: "100.63.255.254", scope: "PUBLIC_IPV4", is_private_or_loopback: false },
  { address: "100.128.0.1", scope: "PUBLIC_IPV4", is_private_or_loopback: false },
  { address: "fc00::1", scope: "RFC4193_IPV6_ULA", is_private_or_loopback: true },
  { address: "[fd12:3456:789a::1]", scope: "RFC4193_IPV6_ULA", is_private_or_loopback: true },
  { address: "fbff::1", scope: "PUBLIC_IPV6", is_private_or_loopback: false },
  { address: "fe00::1", scope: "PUBLIC_IPV6", is_private_or_loopback: false },
  { address: "fca::1", scope: "PUBLIC_IPV6", is_private_or_loopback: false },
  { address: "fe80::1", scope: "RFC4291_IPV6_LINK_LOCAL", is_private_or_loopback: true },
  { address: "0.0.0.0", scope: "PUBLIC_WILDCARD", is_private_or_loopback: false },
  { address: "::", scope: "PUBLIC_WILDCARD", is_private_or_loopback: false },
  { address: "::ffff:0.0.0.0", scope: "PUBLIC_WILDCARD", is_private_or_loopback: false },
  { address: "::ffff:127.0.0.1", scope: "LOOPBACK", is_private_or_loopback: true }
]);

// Deterministic Merkle proof for SOV-06 compliant fixture
const SOV_BUILD_ARTIFACTS = ["localhost-notes-v1.0.0-linux-x86_64.tar.gz", "localhost-notes-v1.0.0-sbom.json"];
const SOV_MERKLE_ROOT = merkleRootFromCanonicalItems(SOV_BUILD_ARTIFACTS);
const SOV_LEAF_1_HASH = bytesToHex(
  sha256Bytes(concatBytes(new Uint8Array([0x00]), utf8ToBytes(SOV_BUILD_ARTIFACTS[1])))
);

export const SOVEREIGNTY_COMPLIANT_BUNDLE = Object.freeze({
  synthetic_calibration_fixture: true,
  app_name: "local-notes-sovereign",
  outbound_endpoints: ["https://lan-sync.home.arpa/sync"],
  telemetry_opt_in_default: false,
  requires_cloud_account: false,
  offline_capable: true,
  identity_providers: ["local-passphrase"],
  ui_asset_urls: ["/assets/app.css", "/assets/inter-local.woff2"],
  data_export_formats: ["json", "markdown", "sqlite"],
  offline_export_supported: true,
  update_policy: {
    remote_kill_switch: false,
    silent_auto_update: false,
    signature_verified: true,
    update_url: "https://releases.local-notes.example/v1.0.0/checksums.sig"
  },
  build_provenance: {
    source_available: true,
    canonical_artifacts: SOV_BUILD_ARTIFACTS,
    expected_merkle_root: SOV_MERKLE_ROOT,
    inclusion_check: {
      leaf: SOV_BUILD_ARTIFACTS[0],
      proof: [{ side: "right", hash: SOV_LEAF_1_HASH }]
    }
  }
});

export const SOVEREIGNTY_BROKEN_BUNDLE = Object.freeze({
  synthetic_calibration_fixture: true,
  app_name: "cloud-locked-notes",
  outbound_endpoints: ["https://www.google-analytics.com/g/collect", "https://api.segment.io/v1/t"],
  telemetry_opt_in_default: true,
  requires_cloud_account: true,
  offline_capable: false,
  identity_providers: ["https://accounts.google.com", "https://auth0.com"],
  ui_asset_urls: ["https://fonts.googleapis.com/css2?family=Inter", "https://cdn.jsdelivr.net/npm/app.min.js"],
  data_export_formats: ["proprietary-blob"],
  offline_export_supported: false,
  update_policy: {
    remote_kill_switch: true,
    silent_auto_update: true,
    signature_verified: false,
    update_url: "http://updates.cloud-locked.example/latest.bin"
  },
  build_provenance: {
    source_available: false,
    canonical_artifacts: SOV_BUILD_ARTIFACTS,
    expected_merkle_root: "0".repeat(64)
  }
});

export const VAULT_COMPLIANT_BUNDLE = Object.freeze({
  synthetic_calibration_fixture: true,
  vault_name: "sovereign-local-vault",
  kdf: {
    algorithm: "argon2id",
    memory_kib: 65536,
    iterations: 3,
    salt_bytes: 32,
    unique_per_vault_salt: true
  },
  cipher: {
    algorithm: "xchacha20-poly1305",
    authenticated: true,
    nonce_bytes: 24,
    unique_per_record_nonce: true
  },
  hkdf: {
    uses_hkdf_sha256: true,
    domain_info_label: "localhostproof-vault-v1-record-key",
    kat_check: HKDF_RFC5869_VECTORS[0]
  },
  sync: {
    filenames_encrypted: true,
    search_index_local_only: true,
    server_receives_master_key: false
  },
  recovery: {
    entropy_bits: 256,
    posix_file_mode: "0600"
  }
});

export const VAULT_BROKEN_BUNDLE = Object.freeze({
  synthetic_calibration_fixture: true,
  vault_name: "weak-cloud-vault",
  kdf: {
    algorithm: "pbkdf2-hmac-sha256",
    iterations: 10000,
    salt_bytes: 8,
    unique_per_vault_salt: false
  },
  cipher: {
    algorithm: "aes-256-ecb",
    authenticated: false,
    nonce_bytes: 8,
    unique_per_record_nonce: false
  },
  hkdf: {
    uses_hkdf_sha256: false,
    domain_info_label: "",
    kat_check: {
      ...HKDF_RFC5869_VECTORS[0],
      expected_okm_hex: "0".repeat(84)
    }
  },
  sync: {
    filenames_encrypted: false,
    search_index_local_only: false,
    server_receives_master_key: true
  },
  recovery: {
    entropy_bits: 64,
    posix_file_mode: "0644"
  }
});

export const ISOLATION_COMPLIANT_BUNDLE = Object.freeze({
  synthetic_calibration_fixture: true,
  stack_name: "hardened-home-server",
  container: {
    run_as_uid: 10001,
    privileged: false,
    network_mode: "bridge",
    docker_sock_mounted: false,
    read_only_rootfs: true,
    cap_drop: ["ALL"],
    no_new_privileges: true
  },
  service_bindings: [
    { service: "postgres", port: 5432, bind_address: "127.0.0.1", internal_only: true },
    { service: "redis-cache", port: 6379, bind_address: "172.16.0.10", internal_only: true },
    { service: "wg-admin", port: 9090, bind_address: "fd12:3456:789a::1", internal_only: true },
    { service: "https-gateway", port: 443, bind_address: "0.0.0.0", internal_only: false }
  ],
  reverse_proxy: {
    tls_min_version: "1.3",
    hsts_enabled: true,
    cert_verify_enabled: true,
    csp_header: "default-src 'none'; style-src 'self'; img-src 'self'; base-uri 'none'"
  },
  auth: {
    oauth_flow: "authorization_code_pkce",
    pkce_method: "S256",
    pkce_sample: PKCE_RFC7636_VECTOR
  },
  resources_and_backup: {
    mem_limit_mb: 512,
    pids_limit: 128,
    encrypted_offline_backup: true,
    backup_checksum_verified: true
  }
});

export const ISOLATION_BROKEN_BUNDLE = Object.freeze({
  synthetic_calibration_fixture: true,
  stack_name: "exposed-home-server",
  container: {
    run_as_uid: 0,
    privileged: true,
    network_mode: "host",
    docker_sock_mounted: true,
    read_only_rootfs: false,
    cap_drop: [],
    no_new_privileges: false
  },
  service_bindings: [
    { service: "postgres", port: 5432, bind_address: "0.0.0.0", internal_only: true },
    { service: "redis", port: 6379, bind_address: "172.32.0.5", internal_only: true }
  ],
  reverse_proxy: {
    tls_min_version: "1.0",
    hsts_enabled: false,
    cert_verify_enabled: false,
    csp_header: "default-src * 'unsafe-inline'"
  },
  auth: {
    oauth_flow: "implicit",
    pkce_method: "plain",
    pkce_sample: {
      code_verifier: PKCE_RFC7636_VECTOR.code_verifier,
      expected_code_challenge: "WRONG_CHALLENGE"
    }
  },
  resources_and_backup: {
    mem_limit_mb: 0,
    pids_limit: 0,
    encrypted_offline_backup: false,
    backup_checksum_verified: false
  }
});

// Synthetic vulnerable self-hosted config & app fixture triggering all 16 LHP-01..16 rules
export const VULNERABLE_SELFHOST_SOURCE = [
  "// Synthetic calibration fixture (NOT production code) triggering LHP-01..16",
  "const ANALYTICS_URL = \"https://www.google-analytics.com/g/collect\";",
  "const FONT_CDN = \"https://fonts.googleapis.com/css2?family=Inter\";",
  "const COMPOSE_DANGER = \"privileged: true\\nnetwork_mode: host\\n/var/run/docker.sock\";",
  "const DB_PORT_BIND = \"0.0.0.0:5432:5432\";",
  "const BASE_IMAGE = \"image: postgres:latest\";",
  "const LEGACY_CIPHER = \"aes-256-ecb\";",
  "const static_salt = \"hardcoded_demo_salt_1234\";",
  "const weakKey = pbkdf2Sync(pw, static_salt, 10000, 32, \"sha256\");",
  "const UPDATE_ENDPOINT = \"http://updates.untrusted-mirror.example/app.tar.gz\";",
  "const config = { telemetry_enabled: true, rejectUnauthorized: false };",
  "const ENV_LINE = \"POSTGRES_PASSWORD=demo_plain_pass_01\";",
  "const DOCKER_USER = { user: \"0:0\" };",
  "function runHook(arg) { return eval(arg); }",
  "const CORS_BAD = { origin: \"*\", credentials: true };",
  "const STORAGE_CHMOD = \"chmod 0777 /data/vault\";"
].join("\n") + "\n";

// Synthetic hardened self-hosted config & app fixture triggering 0 LHP rules
export const HARDENED_SELFHOST_SOURCE = [
  "// Synthetic calibration fixture (hardened self-hosted baseline: 0 findings)",
  "const LOCAL_SYNC_URL = \"https://127.0.0.1:8443/sync\";",
  "const LOCAL_FONT = \"/assets/inter-local.woff2\";",
  "const COMPOSE_SAFE = \"read_only: true\\ncap_drop: [ALL]\\nsecurity_opt: [no-new-privileges:true]\";",
  "const DB_PORT_BIND = \"127.0.0.1:5432:5432\";",
  "const BASE_IMAGE = \"image: postgres@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\";",
  "const MODERN_CIPHER = \"xchacha20-poly1305\";",
  "const derived = pbkdf2Sync(pw, randomSaltBytes, 600000, 32, \"sha256\");",
  "const LOCAL_DEV_HEALTH = \"http://127.0.0.1:8080/health\";",
  "const config = { telemetry_enabled: false, rejectUnauthorized: true };",
  "const ENV_LINE = \"POSTGRES_PASSWORD=${VAULT_POSTGRES_PASSWORD}\";",
  "const RUN_UID = 10001;",
  "const CORS_SAFE = { origin: \"https://notes.home.arpa\", credentials: true };",
  "const STORAGE_MODE = \"0600\";"
].join("\n") + "\n";

// Synthetic comment-trap fixture: every LHP-01..16 trigger is inside comments/docstrings -> 0 findings!
export const COMMENT_TRAP_SELFHOST_SOURCE = [
  "// google-analytics.com fonts.googleapis.com privileged: true 0.0.0.0:5432",
  "/* image: postgres:latest aes-256-ecb const static_salt = \"abcd1234\";",
  "   pbkdf2Sync(pw, s, 5000, 32) http://evil.example/up.bin telemetry_enabled: true",
  "   rejectUnauthorized: false POSTGRES_PASSWORD=hardcoded eval(x) chmod 0777 */",
  "# USER root origin: \"*\", credentials: true /var/run/docker.sock",
  "\"\"\"Python docstring trap: google-analytics.com privileged: true 0.0.0.0:6379 verify=False\"\"\"",
  "const SAFE_LOCAL_ONLY = true;"
].join("\n") + "\n";
