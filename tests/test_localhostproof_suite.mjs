// LocalHostProof-MCP v1.0.0 - Comprehensive Node.js Test Suite (17 Tests).
// Covers RFC 5869/6070/7636 KATs, RFC 1918/4193 CIDR boundaries, 34-rule parity,
// PureWebResponse Workers edge purity (Buffer=undefined), 64 KiB body cap (413),
// pre-import companion pinning + active tamper/WW/symlink probes, 15-key GPU env firewall,
// upfront --out-json firewall, deterministic PDF --check, and strict scope hygiene.

import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import {
  classifyBindAddress,
  computePkceS256Challenge,
  hkdfSha256Hex,
  merkleRootFromCanonicalItems,
  pbkdf2HmacSha256Hex,
  sha256Hex,
  verifyMerkleInclusionProof
} from "../lib/lhp_kdf_primitives.mjs";
import {
  RULES_CATALOG,
  auditSelfHostConfigSource,
  getRulesCatalog,
  toSarif,
  verifyLocalSovereignty,
  verifySelfHostIsolation,
  verifyVaultKdfAead
} from "../lib/lhp_engine.mjs";
import {
  CIDR_BOUNDARY_VECTORS,
  COMMENT_TRAP_SELFHOST_SOURCE,
  HARDENED_SELFHOST_SOURCE,
  HKDF_RFC5869_VECTORS,
  ISOLATION_BROKEN_BUNDLE,
  ISOLATION_COMPLIANT_BUNDLE,
  PBKDF2_OFFICIAL_VECTORS,
  PKCE_RFC7636_VECTOR,
  SHA256_OFFICIAL_VECTORS,
  SOVEREIGNTY_BROKEN_BUNDLE,
  SOVEREIGNTY_COMPLIANT_BUNDLE,
  VAULT_BROKEN_BUNDLE,
  VAULT_COMPLIANT_BUNDLE,
  VULNERABLE_SELFHOST_SOURCE
} from "../lib/lhp_fixtures.mjs";
import { onRequestGet as healthGet, onRequestOptions as healthOptions } from "../functions/health.js";
import { MCP_TOOL_DEFINITIONS, onRequestOptions as mcpOptions, onRequestPost as mcpPost } from "../functions/mcp.js";
import { COMPANION_SHA256_PINS } from "../bin/localhostproof_cli.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const STAGE_ROOT = path.resolve(__dirname, "..");
const CLI_PATH = path.join(STAGE_ROOT, "bin", "localhostproof_cli.mjs");

function runCli(args, envExtra = {}, cliFile = CLI_PATH) {
  const cleanEnv = { ...process.env };
  for (const k of [
    "VAST_API_KEY", "VASTAI_API_KEY", "VAST_API_TOKEN", "RUNPOD_API_KEY",
    "LAMBDA_API_KEY", "LAMBDA_LABS_API_KEY", "PAPERSPACE_API_KEY", "COREWEAVE_API_KEY",
    "PRIME_INTELLECT_API_KEY", "TENSORDOCK_API_KEY", "FLUIDSTACK_API_KEY",
    "GENESIS_CLOUD_API_KEY", "SFCOMPUTE_API_KEY", "MODAL_TOKEN_ID", "MODAL_TOKEN_SECRET"
  ]) {
    delete cleanEnv[k];
  }
  return spawnSync(process.execPath, [cliFile, ...args], {
    env: { ...cleanEnv, ...envExtra },
    encoding: "utf8"
  });
}

test("01. NIST FIPS 180-4 SHA-256, RFC 5869 HKDF, PBKDF2 & RFC 7636 PKCE S256 KATs", () => {
  for (const v of SHA256_OFFICIAL_VECTORS) {
    assert.equal(sha256Hex(v.input), v.expected);
  }
  for (const v of HKDF_RFC5869_VECTORS) {
    const r = hkdfSha256Hex(v.ikm_hex, v.salt_hex, v.info_hex, v.length_bytes);
    assert.equal(r.prk_hex, v.expected_prk_hex);
    assert.equal(r.okm_hex, v.expected_okm_hex);
  }
  for (const v of PBKDF2_OFFICIAL_VECTORS) {
    const got = pbkdf2HmacSha256Hex(v.password, v.salt, v.iterations, v.dk_len);
    assert.equal(got, v.expected_hex);
    const ref = crypto.pbkdf2Sync(v.password, v.salt, v.iterations, v.dk_len, "sha256").toString("hex");
    assert.equal(got, ref);
  }
  assert.equal(
    computePkceS256Challenge(PKCE_RFC7636_VECTOR.code_verifier),
    PKCE_RFC7636_VECTOR.expected_code_challenge
  );
  assert.throws(() => computePkceS256Challenge("short"));
  assert.throws(() => computePkceS256Challenge("bad!char" + "a".repeat(40)));
});

test("02. RFC 1918 / RFC 4193 / RFC 4291 / RFC 6598 / Loopback CIDR Boundary Matrix (24 cases)", () => {
  assert.ok(CIDR_BOUNDARY_VECTORS.length >= 24);
  for (const vec of CIDR_BOUNDARY_VECTORS) {
    const got = classifyBindAddress(vec.address);
    assert.equal(got.scope, vec.scope, `scope mismatch for ${vec.address}`);
    assert.equal(got.is_private_or_loopback, vec.is_private_or_loopback, `privacy mismatch for ${vec.address}`);
  }
});

test("03. 0x00/0x01 Domain-Separated Merkle Tree & Inclusion Proof Tamper Rejection", () => {
  const items = ["release-a.tar.gz", "release-b.json", "release-c.sig"];
  const root = merkleRootFromCanonicalItems(items);
  assert.match(root, /^[0-9a-f]{64}$/);
  assert.notEqual(root, merkleRootFromCanonicalItems(["release-a.tar.gz", "release-b.json", "tampered.sig"]));
  const two = ["leaf-0", "leaf-1"];
  const twoRoot = merkleRootFromCanonicalItems(two);
  const leaf1 = crypto.createHash("sha256").update(Buffer.concat([Buffer.from([0x00]), Buffer.from("leaf-1")])).digest("hex");
  assert.equal(verifyMerkleInclusionProof("leaf-0", [{ side: "right", hash: leaf1 }], twoRoot), true);
  assert.equal(verifyMerkleInclusionProof("tampered", [{ side: "right", hash: leaf1 }], twoRoot), false);
});

test("04. SOV-01..06 Local Sovereignty Engine: Compliant (100) vs Broken (6/6, score 0)", () => {
  const ok = verifyLocalSovereignty(SOVEREIGNTY_COMPLIANT_BUNDLE);
  assert.equal(ok.verdict, "PASS");
  assert.equal(ok.score, 100);
  assert.equal(ok.findings_count, 0);
  assert.equal(ok.synthetic_calibration_fixture, true);

  const bad = verifyLocalSovereignty(SOVEREIGNTY_BROKEN_BUNDLE);
  assert.equal(bad.verdict, "FAIL");
  assert.equal(bad.score, 0);
  assert.equal(bad.findings_count, 6);
  assert.deepEqual(bad.findings.map((f) => f.rule_id), ["SOV-01", "SOV-02", "SOV-03", "SOV-04", "SOV-05", "SOV-06"]);
});

test("05. VLT-01..06 Local Vault KDF/HKDF/AEAD Engine: Compliant (100) vs Broken (6/6, score 0)", () => {
  const ok = verifyVaultKdfAead(VAULT_COMPLIANT_BUNDLE);
  assert.equal(ok.verdict, "PASS");
  assert.equal(ok.score, 100);
  assert.equal(ok.computed_okm_hex, HKDF_RFC5869_VECTORS[0].expected_okm_hex);

  const bad = verifyVaultKdfAead(VAULT_BROKEN_BUNDLE);
  assert.equal(bad.verdict, "FAIL");
  assert.equal(bad.score, 0);
  assert.equal(bad.findings_count, 6);
  assert.deepEqual(bad.findings.map((f) => f.rule_id), ["VLT-01", "VLT-02", "VLT-03", "VLT-04", "VLT-05", "VLT-06"]);
});

test("06. HST-01..06 Self-Hosted Isolation Engine: Compliant (100) vs Broken (6/6, score 0)", () => {
  const ok = verifySelfHostIsolation(ISOLATION_COMPLIANT_BUNDLE);
  assert.equal(ok.verdict, "PASS");
  assert.equal(ok.score, 100);
  assert.equal(ok.computed_pkce_challenge, PKCE_RFC7636_VECTOR.expected_code_challenge);

  const bad = verifySelfHostIsolation(ISOLATION_BROKEN_BUNDLE);
  assert.equal(bad.verdict, "FAIL");
  assert.equal(bad.score, 0);
  assert.equal(bad.findings_count, 6);
  assert.deepEqual(bad.findings.map((f) => f.rule_id), ["HST-01", "HST-02", "HST-03", "HST-04", "HST-05", "HST-06"]);
});

test("07. LHP-01..16 Polyglot Static Auditor: Vulnerable (16/16), Hardened (0), Comment-Trap (0), 7-Digit PBKDF2 (0), SARIF 2.1.0", () => {
  const vuln = auditSelfHostConfigSource(VULNERABLE_SELFHOST_SOURCE, "vulnerable_selfhost_stack.js");
  assert.equal(vuln.verdict, "FAIL");
  assert.equal(vuln.score, 0);
  assert.equal(vuln.findings_count, 16);
  assert.deepEqual(
    vuln.findings.map((f) => f.rule_id),
    Array.from({ length: 16 }, (_, i) => `LHP-${String(i + 1).padStart(2, "0")}`)
  );

  const hard = auditSelfHostConfigSource(HARDENED_SELFHOST_SOURCE, "hardened_selfhost_stack.js");
  assert.equal(hard.verdict, "PASS");
  assert.equal(hard.score, 100);
  assert.equal(hard.findings_count, 0);

  const trap = auditSelfHostConfigSource(COMMENT_TRAP_SELFHOST_SOURCE, "comment_trap.js");
  assert.equal(trap.verdict, "PASS");
  assert.equal(trap.findings_count, 0);

  const hi = auditSelfHostConfigSource('const k = pbkdf2Sync(pw, salt, 1000000, 32, "sha256");\n', "hi.js");
  assert.equal(hi.findings_count, 0);
  const pyLow = auditSelfHostConfigSource('dk = hashlib.pbkdf2_hmac("sha256", pw, salt, 150000)\n', "low.py");
  assert.deepEqual(pyLow.findings.map((f) => f.rule_id), ["LHP-08"]);

  const sarif = toSarif(vuln);
  assert.equal(sarif.version, "2.1.0");
  assert.equal(sarif.runs[0].results.length, 16);
  assert.equal(sarif.runs[0].tool.driver.name, "LocalHostProof-MCP");
});

test("08. 34-Rule Catalog, Exact 100-Weight Per Category & server-card.json 5/5 Parity", () => {
  const cat = getRulesCatalog();
  assert.equal(RULES_CATALOG.length, 34);
  assert.deepEqual(cat.rules_summary, { total: 34, sovereignty: 6, vault_kdf: 6, selfhost_isolation: 6, static_code: 16 });
  const sums = {};
  for (const r of RULES_CATALOG) sums[r.category] = (sums[r.category] || 0) + r.weight;
  assert.deepEqual(sums, { sovereignty: 100, vault_kdf: 100, selfhost_isolation: 100, static_code: 100 });

  const card = JSON.parse(fs.readFileSync(path.join(STAGE_ROOT, "public", ".well-known", "mcp", "server-card.json"), "utf8"));
  assert.deepEqual(card.rules_summary, cat.rules_summary);
  assert.deepEqual(card.tools.map((t) => t.name), MCP_TOOL_DEFINITIONS.map((t) => t.name));
  assert.equal(card.tools.length, 5);
});

test("09. Pure Cloudflare Workers Edge Purity (globalThis.Buffer = undefined via PureWebResponse)", async () => {
  class PureWebResponse {
    constructor(body, init = {}) {
      this._body = body === null || body === undefined ? "" : String(body);
      this.status = init.status ?? 200;
      this.headers = new Map(Object.entries(init.headers || {}));
    }
    async json() { return JSON.parse(this._body); }
    async text() { return this._body; }
  }
  const origBuf = globalThis.Buffer;
  const origResp = globalThis.Response;
  try {
    globalThis.Buffer = undefined;
    globalThis.Response = PureWebResponse;

    const hRes = healthGet();
    assert.equal(hRes.status, 200);
    const hJson = await hRes.json();
    assert.equal(hJson.ok, true);
    assert.equal(hJson.rules_total, 34);
    assert.equal(healthOptions().status, 204);
    assert.equal(mcpOptions().status, 204);

    const reqObj = (payload) => ({
      request: {
        method: "POST",
        headers: { get: () => null },
        text: async () => JSON.stringify(payload)
      }
    });

    const listRes = await mcpPost(reqObj({ jsonrpc: "2.0", id: 1, method: "tools/list" }));
    assert.equal(listRes.status, 200);
    const listJson = await listRes.json();
    assert.equal(listJson.result.tools.length, 5);

    const callRes = await mcpPost(reqObj({
      jsonrpc: "2.0",
      id: 2,
      method: "tools/call",
      params: { name: "verify_vault_kdf_aead", arguments: { bundle: VAULT_COMPLIANT_BUNDLE } }
    }));
    const callJson = await callRes.json();
    assert.equal(callJson.result.structuredContent.verdict, "PASS");
    assert.equal(callJson.result.structuredContent.score, 100);
  } finally {
    globalThis.Response = origResp;
    globalThis.Buffer = origBuf;
  }
});

test("10. Live Request MCP Endpoints: initialize, 5/5 tools/call, unknown tool (-32601), 64 KiB cap (413)", async () => {
  const post = async (body, extraHeaders = {}) => {
    const req = new Request("https://localhostproof-mcp.pages.dev/mcp", {
      method: "POST",
      headers: { "Content-Type": "application/json", ...extraHeaders },
      body: typeof body === "string" ? body : JSON.stringify(body)
    });
    return mcpPost({ request: req });
  };

  const init = await (await post({ jsonrpc: "2.0", id: 10, method: "initialize" })).json();
  assert.equal(init.result.serverInfo.name, "localhostproof-mcp");

  const calls = [
    ["verify_local_sovereignty", { bundle: SOVEREIGNTY_COMPLIANT_BUNDLE }],
    ["verify_vault_kdf_aead", { bundle: VAULT_COMPLIANT_BUNDLE }],
    ["verify_selfhost_isolation", { bundle: ISOLATION_COMPLIANT_BUNDLE }],
    ["audit_selfhost_config_source", { source: HARDENED_SELFHOST_SOURCE, filename: "ok.js", sarif: true }],
    ["list_localhostproof_rules", {}]
  ];
  for (let i = 0; i < calls.length; i += 1) {
    const [name, args] = calls[i];
    const r = await post({ jsonrpc: "2.0", id: 20 + i, method: "tools/call", params: { name, arguments: args } });
    assert.equal(r.status, 200);
    const j = await r.json();
    assert.equal(j.result.isError, false);
  }

  const unk = await (await post({ jsonrpc: "2.0", id: 99, method: "tools/call", params: { name: "nope" } })).json();
  assert.equal(unk.error.code, -32601);

  const big = await post(JSON.stringify({ jsonrpc: "2.0", id: 100, method: "ping", pad: "x".repeat(70000) }));
  assert.equal(big.status, 413);

  const badJson = await post("{not-json");
  assert.equal(badJson.status, 400);
});

test("11. Static Landing HTML (0 scripts, 0 external URLs) & _headers (#-only comments)", () => {
  const html = fs.readFileSync(path.join(STAGE_ROOT, "public", "index.html"), "utf8");
  assert.equal(/<script\b/i.test(html), false);
  assert.equal(/https?:\/\//i.test(html), false);
  assert.ok(html.includes("/LocalHostProof_MCP_FUTO_25k_Proposal.pdf"));
  assert.ok(html.includes("34 Rules"));

  const headers = fs.readFileSync(path.join(STAGE_ROOT, "public", "_headers"), "utf8");
  assert.equal(/\/\//.test(headers), false);
  assert.equal(/\*\//.test(headers), false);
  assert.ok(headers.includes("default-src 'none'"));
});

test("12. CLI Happy Paths: --version, --self-test, --verify-stage, --classify-bind, --audit-code --sarif, zero-arg HOLD rc=3", () => {
  assert.equal(runCli([]).status, 3);

  const v = runCli(["--version"]);
  assert.equal(v.status, 0);
  assert.equal(JSON.parse(v.stdout).tool, "localhostproof-mcp");

  const st = runCli(["--self-test"]);
  assert.equal(st.status, 0, st.stderr);
  const stJson = JSON.parse(st.stdout);
  assert.equal(stJson.ok, true);
  assert.equal(stJson.rules_total, 34);
  assert.equal(stJson.cidr_vectors_checked, 24);

  const vs = runCli(["--verify-stage"]);
  assert.equal(vs.status, 0, vs.stderr);
  const vsJson = JSON.parse(vs.stdout);
  assert.equal(vsJson.ok, true);
  assert.equal(vsJson.verified_files, 28);

  const cb = runCli(["--classify-bind", "172.15.255.254"]);
  assert.equal(cb.status, 0);
  assert.equal(JSON.parse(cb.stdout).result.is_private_or_loopback, false);

  const auditHard = runCli(["--audit-code", path.join(STAGE_ROOT, "fixtures", "hardened_selfhost_stack.js"), "--sarif"]);
  assert.equal(auditHard.status, 0);
  assert.equal(JSON.parse(auditHard.stdout).version, "2.1.0");
});

test("13. 15-Key Paid-GPU Env Firewall Blocks Even --version (rc=2)", () => {
  const keys = [
    "VAST_API_KEY", "VASTAI_API_KEY", "VAST_API_TOKEN", "RUNPOD_API_KEY",
    "LAMBDA_API_KEY", "LAMBDA_LABS_API_KEY", "PAPERSPACE_API_KEY", "COREWEAVE_API_KEY",
    "PRIME_INTELLECT_API_KEY", "TENSORDOCK_API_KEY", "FLUIDSTACK_API_KEY",
    "GENESIS_CLOUD_API_KEY", "SFCOMPUTE_API_KEY", "MODAL_TOKEN_ID", "MODAL_TOKEN_SECRET"
  ];
  for (const k of keys) {
    const r = runCli(["--version"], { [k]: "blocked-test-val" });
    assert.equal(r.status, 2, `Expected rc=2 for ${k}`);
    assert.match(r.stderr, /FORBIDDEN_ENV_PRESENT/);
  }
});

test("14. Upfront --out-json Path Firewall & Unknown Flag Rejection (rc=2)", () => {
  const badFlags = [
    ["--unknown-flag"],
    ["--version", "--out-json", "/etc/pwn.json"],
    ["--version", "--out-json", path.join(os.tmpdir(), "bad.csv")],
    ["--version", "--out-json", path.join(os.tmpdir(), "secret_dump.json")],
    ["--version", "--out-json", path.join(STAGE_ROOT, "inside_stage.json")],
    ["--version", "--out-json", "D:\\root_file.json"]
  ];
  for (const args of badFlags) {
    const r = runCli(args);
    assert.equal(r.status, 2, `Expected rc=2 for ${args.join(" ")}`);
    assert.match(r.stderr, /SECURITY_ERROR/);
  }
});

test("15. Active Tamper Probes: Simultaneous Companion+SHA256SUMS Forgery, POSIX 0o666 WW & Symlink Reject (rc=2)", () => {
  assert.equal(Object.keys(COMPANION_SHA256_PINS).length, 4);
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "lhp_tamper_"));
  try {
    fs.cpSync(STAGE_ROOT, tmpDir, { recursive: true });
    const tmpCli = path.join(tmpDir, "bin", "localhostproof_cli.mjs");
    const tmpEng = path.join(tmpDir, "lib", "lhp_engine.mjs");

    // Probe A: Tamper companion AND forge SHA256SUMS.txt -> pre-import pin STILL catches it (rc=2)
    fs.appendFileSync(tmpEng, "\n// tampered\n");
    const forgedHash = crypto.createHash("sha256").update(fs.readFileSync(tmpEng)).digest("hex");
    const sumsPath = path.join(tmpDir, "SHA256SUMS.txt");
    const sumsTxt = fs.readFileSync(sumsPath, "utf8").replace(/[0-9a-f]{64}  lib\/lhp_engine\.mjs/, `${forgedHash}  lib/lhp_engine.mjs`);
    fs.writeFileSync(sumsPath, sumsTxt, "utf8");

    const rTamper = runCli(["--verify-stage"], {}, tmpCli);
    assert.equal(rTamper.status, 2);
    assert.match(rTamper.stderr, /COMPANION_PIN_MISMATCH/);

    // Restore clean copy for POSIX WW & symlink checks on non-Windows
    if (process.platform !== "win32") {
      fs.copyFileSync(path.join(STAGE_ROOT, "lib", "lhp_engine.mjs"), tmpEng);
      fs.chmodSync(tmpEng, 0o666);
      const rWw = runCli(["--version"], {}, tmpCli);
      assert.equal(rWw.status, 2);
      assert.match(rWw.stderr, /COMPANION_WORLD_WRITABLE/);
      fs.chmodSync(tmpEng, 0o644);

      const decoy = path.join(tmpDir, "decoy_eng.mjs");
      fs.copyFileSync(tmpEng, decoy);
      fs.unlinkSync(tmpEng);
      fs.symlinkSync(decoy, tmpEng);
      const rSym = runCli(["--version"], {}, tmpCli);
      assert.equal(rSym.status, 2);
      assert.match(rSym.stderr, /COMPANION_SYMLINK_OR_NON_FILE/);
    }
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("16. Deterministic 1-Page Proposal PDF --check & Pure-ASCII Verification", () => {
  const r = spawnSync(process.execPath, [path.join(STAGE_ROOT, "tools", "build_proposal_pdf.mjs"), "--check"], {
    encoding: "utf8"
  });
  assert.equal(r.status, 0, r.stderr);
  const out = JSON.parse(r.stdout);
  assert.equal(out.ok, true);
  assert.ok(out.bytes > 4000);
  const raw = fs.readFileSync(path.join(STAGE_ROOT, "public", "LocalHostProof_MCP_FUTO_25k_Proposal.pdf"));
  for (let i = 0; i < raw.length; i += 1) {
    assert.ok(raw[i] <= 0x7f, `Non-ASCII PDF byte at ${i}`);
  }
});

test("17. Stage Hygiene: 0 CRLF, 0 Non-ASCII, Strict Scope Purity, Edge Purity & FUTO Payload Parity", () => {
  const forbiddenTerms = [
    ["block", "chain"],
    ["web", "3"],
    ["eth", "ereum"],
    ["sol", "idity"],
    ["de", "fi"],
    ["bit", "coin"],
    ["cryp", "tocurrency"],
    ["wal", "let"],
    ["tok", "enomics"],
    ["smart\\s+con", "tract"],
    ["neo", "vm"],
    ["main", "net"],
    ["test", "net"],
    ["on-?ch", "ain"],
    ["air", "drop"]
  ].map((p) => p.join(""));
  const scopeRe = new RegExp(`\\b(${forbiddenTerms.join("|")})\\b`, "i");
  const edgeFiles = [
    "lib/lhp_kdf_primitives.mjs",
    "lib/lhp_engine.mjs",
    "lib/lhp_fixtures.mjs",
    "functions/health.js",
    "functions/mcp.js"
  ];
  for (const rel of edgeFiles) {
    const txt = fs.readFileSync(path.join(STAGE_ROOT, rel), "utf8");
    assert.equal(/\bBuffer\b|node:|process\./.test(txt), false, `Edge purity violation in ${rel}`);
  }

  const walk = (dir) => {
    for (const ent of fs.readdirSync(dir, { withFileTypes: true })) {
      const full = path.join(dir, ent.name);
      if (ent.isDirectory()) walk(full);
      else if (ent.isFile()) {
        const buf = fs.readFileSync(full);
        assert.equal(buf.includes(0x0d), false, `CRLF found in ${full}`);
        for (let i = 0; i < buf.length; i += 1) {
          assert.ok(buf[i] <= 0x7f, `Non-ASCII byte in ${full} at ${i}`);
        }
        const rel = path.relative(STAGE_ROOT, full).replace(/\\/g, "/");
        assert.equal(scopeRe.test(buf.toString("utf8")), false, `Out-of-scope term found in ${rel}`);
      }
    }
  };
  walk(STAGE_ROOT);

  const payload = JSON.parse(fs.readFileSync(path.join(STAGE_ROOT, "manifests", "futo_25k_portal_payload.json"), "utf8"));
  assert.equal(payload.recipient_email, "grantapps@futo.org");
  assert.equal(payload.microgrant_pilot_option_usd, 5000);
  assert.equal(payload.funding_ask_usd, 25000);
  assert.equal(payload.milestones_full_track.reduce((s, m) => s + m.amount_usd, 0), 25000);
});
