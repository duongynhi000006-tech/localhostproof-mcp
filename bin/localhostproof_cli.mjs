#!/usr/bin/env node
// LocalHostProof-MCP v1.0.0 CLI - Pre-Import Hardcoded Companion SHA-256 Pin Gate & Fail-Closed Interface.

import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const STAGE_ROOT = path.resolve(__dirname, "..");

// Hardcoded pre-import SHA-256 pins verified with O_NOFOLLOW & POSIX non-WW BEFORE importing any companion module.
export const COMPANION_SHA256_PINS = Object.freeze({
  "lib/lhp_kdf_primitives.mjs": "9b7b15008ee435f07019a4081bdbcf95e403a3a5de4d4d946b497478a940fa64",
  "lib/lhp_engine.mjs": "dcd85bb922a2f39b6cb2591bc561547460311c3d09441b70db085398aabc9cf9",
  "lib/lhp_fixtures.mjs": "fd37a00d2aa91c300a94c6ece83546dbe62a74a827a950eba5e4df9976beb4a2",
  "lib/lhp_stage_integrity.mjs": "ddf177df10afe67a63c61d147784d3e93b873321c8e01189f351babeb628bed1"
});

const PRE_IMPORT_FORBIDDEN_ENV = [
  "VAST_API_KEY",
  "VASTAI_API_KEY",
  "VAST_API_TOKEN",
  "RUNPOD_API_KEY",
  "LAMBDA_API_KEY",
  "LAMBDA_LABS_API_KEY",
  "PAPERSPACE_API_KEY",
  "COREWEAVE_API_KEY",
  "PRIME_INTELLECT_API_KEY",
  "TENSORDOCK_API_KEY",
  "FLUIDSTACK_API_KEY",
  "GENESIS_CLOUD_API_KEY",
  "SFCOMPUTE_API_KEY",
  "MODAL_TOKEN_ID",
  "MODAL_TOKEN_SECRET"
];

function preImportHashNoFollow(filePath) {
  const lst = fs.lstatSync(filePath);
  if (lst.isSymbolicLink() || !lst.isFile()) {
    throw new Error(`SECURITY_ERROR:COMPANION_SYMLINK_OR_NON_FILE:${filePath}`);
  }
  if (process.platform !== "win32" && (lst.mode & 0o002) !== 0) {
    throw new Error(`SECURITY_ERROR:COMPANION_WORLD_WRITABLE:${filePath}`);
  }
  const flags = fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW || 0);
  const fd = fs.openSync(filePath, flags);
  try {
    return crypto.createHash("sha256").update(fs.readFileSync(fd)).digest("hex");
  } finally {
    fs.closeSync(fd);
  }
}

function verifyPreImportCompanions() {
  for (const [rel, expected] of Object.entries(COMPANION_SHA256_PINS)) {
    const actual = preImportHashNoFollow(path.join(STAGE_ROOT, rel));
    if (actual !== expected) {
      throw new Error(`SECURITY_ERROR:COMPANION_PIN_MISMATCH:${rel}`);
    }
  }
}

function checkPreImportEnv() {
  for (const key of PRE_IMPORT_FORBIDDEN_ENV) {
    if (process.env[key] !== undefined && String(process.env[key]).trim() !== "") {
      throw new Error(`SECURITY_ERROR:FORBIDDEN_ENV_PRESENT:${key}`);
    }
  }
}

function parseArgs(argv) {
  const knownFlags = new Set([
    "--version",
    "--self-test",
    "--verify-stage",
    "--verify-sovereignty",
    "--verify-vault",
    "--verify-isolation",
    "--audit-code",
    "--classify-bind",
    "--sarif",
    "--out-json"
  ]);
  const opts = {
    version: false,
    selfTest: false,
    verifyStage: false,
    verifySovereignty: null,
    verifyVault: null,
    verifyIsolation: null,
    auditCode: null,
    classifyBind: null,
    sarif: false,
    outJson: null
  };
  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i];
    if (!knownFlags.has(a)) {
      throw new Error(`SECURITY_ERROR:UNKNOWN_OR_FORBIDDEN_FLAG:${a}`);
    }
    if (a === "--version") opts.version = true;
    else if (a === "--self-test") opts.selfTest = true;
    else if (a === "--verify-stage") opts.verifyStage = true;
    else if (a === "--sarif") opts.sarif = true;
    else if (a === "--verify-sovereignty") {
      opts.verifySovereignty = argv[++i];
      if (!opts.verifySovereignty) throw new Error("SECURITY_ERROR:MISSING_VALUE:--verify-sovereignty");
    } else if (a === "--verify-vault") {
      opts.verifyVault = argv[++i];
      if (!opts.verifyVault) throw new Error("SECURITY_ERROR:MISSING_VALUE:--verify-vault");
    } else if (a === "--verify-isolation") {
      opts.verifyIsolation = argv[++i];
      if (!opts.verifyIsolation) throw new Error("SECURITY_ERROR:MISSING_VALUE:--verify-isolation");
    } else if (a === "--audit-code") {
      opts.auditCode = argv[++i];
      if (!opts.auditCode) throw new Error("SECURITY_ERROR:MISSING_VALUE:--audit-code");
    } else if (a === "--classify-bind") {
      opts.classifyBind = argv[++i];
      if (!opts.classifyBind) throw new Error("SECURITY_ERROR:MISSING_VALUE:--classify-bind");
    } else if (a === "--out-json") {
      opts.outJson = argv[++i];
      if (!opts.outJson) throw new Error("SECURITY_ERROR:MISSING_VALUE:--out-json");
    }
  }
  return opts;
}

async function main() {
  const argv = process.argv.slice(2);
  if (argv.length === 0) {
    process.stderr.write(
      "HOLD: provide --version, --self-test, --verify-stage, --verify-sovereignty <json>, --verify-vault <json>, --verify-isolation <json>, --audit-code <file>, or --classify-bind <ip>\n"
    );
    return 3;
  }

  let opts;
  try {
    checkPreImportEnv();
    opts = parseArgs(argv);
    verifyPreImportCompanions();
  } catch (err) {
    process.stderr.write(`${err.message}\n`);
    return 2;
  }

  const integrity = await import("../lib/lhp_stage_integrity.mjs");
  const prim = await import("../lib/lhp_kdf_primitives.mjs");
  const engine = await import("../lib/lhp_engine.mjs");
  const fixtures = await import("../lib/lhp_fixtures.mjs");

  let safeOutJson = null;
  if (opts.outJson !== null) {
    try {
      safeOutJson = integrity.validateSafeOutJsonPath(opts.outJson, STAGE_ROOT);
    } catch (err) {
      process.stderr.write(`${err.message}\n`);
      return 2;
    }
  }

  const emit = (payload) => {
    const serialized = JSON.stringify(payload, null, 2) + "\n";
    if (safeOutJson) {
      fs.mkdirSync(path.dirname(safeOutJson), { recursive: true });
      fs.writeFileSync(safeOutJson, serialized, "utf8");
    }
    process.stdout.write(serialized);
  };

  if (opts.version) {
    emit({ ok: true, tool: "localhostproof-mcp", version: "1.0.0", license: "MIT" });
    return 0;
  }

  if (opts.verifyStage) {
    const res = integrity.verifyStageIntegrity(STAGE_ROOT);
    emit(res);
    return res.ok ? 0 : 1;
  }

  if (opts.selfTest) {
    const shaOk = fixtures.SHA256_OFFICIAL_VECTORS.every((v) => prim.sha256Hex(v.input) === v.expected);
    const hkdfOk = fixtures.HKDF_RFC5869_VECTORS.every((v) => {
      const r = prim.hkdfSha256Hex(v.ikm_hex, v.salt_hex, v.info_hex, v.length_bytes);
      return r.prk_hex === v.expected_prk_hex && r.okm_hex === v.expected_okm_hex;
    });
    const pbkdf2Ok = fixtures.PBKDF2_OFFICIAL_VECTORS.every(
      (v) => prim.pbkdf2HmacSha256Hex(v.password, v.salt, v.iterations, v.dk_len) === v.expected_hex
    );
    const pkceOk =
      prim.computePkceS256Challenge(fixtures.PKCE_RFC7636_VECTOR.code_verifier) ===
      fixtures.PKCE_RFC7636_VECTOR.expected_code_challenge;
    const cidrOk = fixtures.CIDR_BOUNDARY_VECTORS.every((v) => {
      const r = prim.classifyBindAddress(v.address);
      return r.scope === v.scope && r.is_private_or_loopback === v.is_private_or_loopback;
    });
    const sovOk = engine.verifyLocalSovereignty(fixtures.SOVEREIGNTY_COMPLIANT_BUNDLE);
    const sovBad = engine.verifyLocalSovereignty(fixtures.SOVEREIGNTY_BROKEN_BUNDLE);
    const vltOk = engine.verifyVaultKdfAead(fixtures.VAULT_COMPLIANT_BUNDLE);
    const vltBad = engine.verifyVaultKdfAead(fixtures.VAULT_BROKEN_BUNDLE);
    const hstOk = engine.verifySelfHostIsolation(fixtures.ISOLATION_COMPLIANT_BUNDLE);
    const hstBad = engine.verifySelfHostIsolation(fixtures.ISOLATION_BROKEN_BUNDLE);
    const vuln = engine.auditSelfHostConfigSource(fixtures.VULNERABLE_SELFHOST_SOURCE, "vulnerable_selfhost_stack.js");
    const hard = engine.auditSelfHostConfigSource(fixtures.HARDENED_SELFHOST_SOURCE, "hardened_selfhost_stack.js");
    const trap = engine.auditSelfHostConfigSource(fixtures.COMMENT_TRAP_SELFHOST_SOURCE, "comment_trap.js");

    const ok =
      shaOk &&
      hkdfOk &&
      pbkdf2Ok &&
      pkceOk &&
      cidrOk &&
      sovOk.verdict === "PASS" &&
      sovOk.score === 100 &&
      sovBad.findings_count === 6 &&
      sovBad.score === 0 &&
      vltOk.verdict === "PASS" &&
      vltOk.score === 100 &&
      vltBad.findings_count === 6 &&
      vltBad.score === 0 &&
      hstOk.verdict === "PASS" &&
      hstOk.score === 100 &&
      hstBad.findings_count === 6 &&
      hstBad.score === 0 &&
      vuln.findings_count === 16 &&
      vuln.score === 0 &&
      hard.findings_count === 0 &&
      hard.score === 100 &&
      trap.findings_count === 0 &&
      trap.score === 100;

    emit({
      ok,
      tool: "localhostproof-mcp",
      version: "1.0.0",
      sha256_kats_ok: shaOk,
      rfc5869_hkdf_kats_ok: hkdfOk,
      pbkdf2_kats_ok: pbkdf2Ok,
      rfc7636_pkce_s256_ok: pkceOk,
      cidr_boundary_matrix_ok: cidrOk,
      cidr_vectors_checked: fixtures.CIDR_BOUNDARY_VECTORS.length,
      sovereignty_pass_score: sovOk.score,
      sovereignty_broken_findings: sovBad.findings_count,
      vault_pass_score: vltOk.score,
      vault_broken_findings: vltBad.findings_count,
      isolation_pass_score: hstOk.score,
      isolation_broken_findings: hstBad.findings_count,
      static_vulnerable_findings: vuln.findings_count,
      static_hardened_findings: hard.findings_count,
      static_comment_trap_findings: trap.findings_count,
      rules_total: engine.RULES_CATALOG.length,
      synthetic_calibration_fixture: true
    });
    return ok ? 0 : 1;
  }

  if (opts.classifyBind !== null) {
    emit({ ok: true, result: prim.classifyBindAddress(opts.classifyBind) });
    return 0;
  }

  const readJsonBundle = (filePath) => {
    const abs = path.resolve(filePath);
    const lst = fs.lstatSync(abs);
    if (lst.isSymbolicLink() || !lst.isFile()) {
      throw new Error(`SECURITY_ERROR:INPUT_SYMLINK_OR_NON_FILE:${abs}`);
    }
    return JSON.parse(fs.readFileSync(abs, "utf8"));
  };

  try {
    if (opts.verifySovereignty) {
      const raw = readJsonBundle(opts.verifySovereignty);
      const bundle = raw && raw.compliant && raw.broken ? raw.compliant : raw;
      const rep = engine.verifyLocalSovereignty(bundle);
      emit(rep);
      return rep.verdict === "PASS" ? 0 : 1;
    }
    if (opts.verifyVault) {
      const raw = readJsonBundle(opts.verifyVault);
      const bundle = raw && raw.compliant && raw.broken ? raw.compliant : raw;
      const rep = engine.verifyVaultKdfAead(bundle);
      emit(rep);
      return rep.verdict === "PASS" ? 0 : 1;
    }
    if (opts.verifyIsolation) {
      const raw = readJsonBundle(opts.verifyIsolation);
      const bundle = raw && raw.compliant && raw.broken ? raw.compliant : raw;
      const rep = engine.verifySelfHostIsolation(bundle);
      emit(rep);
      return rep.verdict === "PASS" ? 0 : 1;
    }
    if (opts.auditCode) {
      const abs = path.resolve(opts.auditCode);
      const lst = fs.lstatSync(abs);
      if (lst.isSymbolicLink() || !lst.isFile()) {
        throw new Error(`SECURITY_ERROR:INPUT_SYMLINK_OR_NON_FILE:${abs}`);
      }
      const src = fs.readFileSync(abs, "utf8");
      const rep = engine.auditSelfHostConfigSource(src, path.basename(abs));
      emit(opts.sarif ? engine.toSarif(rep) : rep);
      return rep.findings_count === 0 ? 0 : 1;
    }
  } catch (err) {
    process.stderr.write(`${err.message}\n`);
    return 2;
  }

  return 3;
}

if (process.argv[1] && path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url))) {
  main().then((code) => {
    process.exitCode = code;
  });
}
