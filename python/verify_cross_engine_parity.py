"""Bit-Exact Cross-Engine Parity Verifier (Pure Python 3.10+ vs Pure Web-Standard JS ESM).

Compares 12 canonical output sections (SHA-256 KATs, RFC 5869 HKDF KATs,
PBKDF2-HMAC-SHA256 KATs, RFC 7636 PKCE S256 KAT, RFC 1918/4193 CIDR matrix,
SOV compliant/broken, VLT compliant/broken, HST compliant/broken, LHP vulnerable/
hardened/SARIF, and 34-rule catalog). Zero ast.Assert, zero bare except.
"""

from __future__ import annotations

import hashlib
import json
import pathlib
import subprocess
import sys
from typing import Any

STAGE_ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(STAGE_ROOT / "python"))

from lhp_engine import (
    audit_selfhost_config_source,
    get_rules_catalog,
    to_sarif,
    verify_local_sovereignty,
    verify_selfhost_isolation,
    verify_vault_kdf_aead,
)
from lhp_kdf_primitives import (
    canonical_json,
    classify_bind_address,
    compute_pkce_s256_challenge,
    hkdf_sha256_hex,
    pbkdf2_hmac_sha256_hex,
    sha256_hex,
)

JS_EVAL_SCRIPT = """
import fs from "node:fs";
import path from "node:path";
import {
  canonicalJson,
  classifyBindAddress,
  computePkceS256Challenge,
  hkdfSha256Hex,
  pbkdf2HmacSha256Hex,
  sha256Hex
} from "./lib/lhp_kdf_primitives.mjs";
import {
  auditSelfHostConfigSource,
  getRulesCatalog,
  toSarif,
  verifyLocalSovereignty,
  verifySelfHostIsolation,
  verifyVaultKdfAead
} from "./lib/lhp_engine.mjs";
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
} from "./lib/lhp_fixtures.mjs";

const vuln = auditSelfHostConfigSource(VULNERABLE_SELFHOST_SOURCE, "vulnerable_selfhost_stack.js");
const hard = auditSelfHostConfigSource(HARDENED_SELFHOST_SOURCE, "hardened_selfhost_stack.js");
const trap = auditSelfHostConfigSource(COMMENT_TRAP_SELFHOST_SOURCE, "comment_trap.js");

const out = {
  sha256_kats: SHA256_OFFICIAL_VECTORS.map((v) => ({ input: v.input, hash: sha256Hex(v.input) })),
  hkdf_kats: HKDF_RFC5869_VECTORS.map((v) => ({ name: v.name, ...hkdfSha256Hex(v.ikm_hex, v.salt_hex, v.info_hex, v.length_bytes) })),
  pbkdf2_kats: PBKDF2_OFFICIAL_VECTORS.map((v) => ({ name: v.name, hex: pbkdf2HmacSha256Hex(v.password, v.salt, v.iterations, v.dk_len) })),
  pkce_kat: { challenge: computePkceS256Challenge(PKCE_RFC7636_VECTOR.code_verifier) },
  cidr_matrix: CIDR_BOUNDARY_VECTORS.map((v) => classifyBindAddress(v.address)),
  sov_compliant: verifyLocalSovereignty(SOVEREIGNTY_COMPLIANT_BUNDLE),
  sov_broken: verifyLocalSovereignty(SOVEREIGNTY_BROKEN_BUNDLE),
  vlt_compliant: verifyVaultKdfAead(VAULT_COMPLIANT_BUNDLE),
  vlt_broken: verifyVaultKdfAead(VAULT_BROKEN_BUNDLE),
  hst_compliant: verifySelfHostIsolation(ISOLATION_COMPLIANT_BUNDLE),
  hst_broken: verifySelfHostIsolation(ISOLATION_BROKEN_BUNDLE),
  static_and_catalog: { vuln, hard, trap, sarif: toSarif(vuln), catalog: getRulesCatalog() }
};
process.stdout.write(canonicalJson(out));
"""


def build_python_sections() -> dict[str, Any]:
    sov_data = json.loads((STAGE_ROOT / "fixtures" / "sovereignty_bundles.json").read_text(encoding="utf-8"))
    vlt_data = json.loads((STAGE_ROOT / "fixtures" / "vault_kdf_bundles.json").read_text(encoding="utf-8"))
    hst_data = json.loads((STAGE_ROOT / "fixtures" / "selfhost_isolation_bundles.json").read_text(encoding="utf-8"))
    vuln_src = (STAGE_ROOT / "fixtures" / "vulnerable_selfhost_stack.js").read_text(encoding="utf-8")
    hard_src = (STAGE_ROOT / "fixtures" / "hardened_selfhost_stack.js").read_text(encoding="utf-8")
    trap_src = (
        "// google-analytics.com fonts.googleapis.com privileged: true 0.0.0.0:5432\n"
        "/* image: postgres:latest aes-256-ecb const static_salt = \"abcd1234\";\n"
        "   pbkdf2Sync(pw, s, 5000, 32) http://evil.example/up.bin telemetry_enabled: true\n"
        "   rejectUnauthorized: false POSTGRES_PASSWORD=hardcoded eval(x) chmod 0777 */\n"
        "# USER root origin: \"*\", credentials: true /var/run/docker.sock\n"
        "\"\"\"Python docstring trap: google-analytics.com privileged: true 0.0.0.0:6379 verify=False\"\"\"\n"
        "const SAFE_LOCAL_ONLY = true;\n"
    )

    vuln = audit_selfhost_config_source(vuln_src, "vulnerable_selfhost_stack.js")
    hard = audit_selfhost_config_source(hard_src, "hardened_selfhost_stack.js")
    trap = audit_selfhost_config_source(trap_src, "comment_trap.js")

    return {
        "sha256_kats": [{"input": v["input"], "hash": sha256_hex(v["input"])} for v in sov_data["sha256_official_vectors"]],
        "hkdf_kats": [
            {"name": v["name"], **hkdf_sha256_hex(v["ikm_hex"], v["salt_hex"], v["info_hex"], v["length_bytes"])}
            for v in vlt_data["hkdf_rfc5869_vectors"]
        ],
        "pbkdf2_kats": [
            {"name": v["name"], "hex": pbkdf2_hmac_sha256_hex(v["password"], v["salt"], v["iterations"], v["dk_len"])}
            for v in vlt_data["pbkdf2_official_vectors"]
        ],
        "pkce_kat": {"challenge": compute_pkce_s256_challenge(hst_data["pkce_rfc7636_vector"]["code_verifier"])},
        "cidr_matrix": [classify_bind_address(v["address"]) for v in hst_data["cidr_boundary_vectors"]],
        "sov_compliant": verify_local_sovereignty(sov_data["compliant"]),
        "sov_broken": verify_local_sovereignty(sov_data["broken"]),
        "vlt_compliant": verify_vault_kdf_aead(vlt_data["compliant"]),
        "vlt_broken": verify_vault_kdf_aead(vlt_data["broken"]),
        "hst_compliant": verify_selfhost_isolation(hst_data["compliant"]),
        "hst_broken": verify_selfhost_isolation(hst_data["broken"]),
        "static_and_catalog": {"vuln": vuln, "hard": hard, "trap": trap, "sarif": to_sarif(vuln), "catalog": get_rules_catalog()},
    }


def main() -> int:
    py_sections = build_python_sections()
    py_canon = canonical_json(py_sections)
    py_sha = hashlib.sha256(py_canon.encode("utf-8")).hexdigest()

    proc = subprocess.run(
        ["node", "--input-type=module", "-e", JS_EVAL_SCRIPT],
        cwd=str(STAGE_ROOT),
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        sys.stderr.write(f"JS_PARITY_EXEC_FAILED:rc={proc.returncode}:{proc.stderr}\n")
        return 1

    js_canon = proc.stdout
    js_sha = hashlib.sha256(js_canon.encode("utf-8")).hexdigest()
    js_sections = json.loads(js_canon)

    mismatches: list[str] = []
    section_names = sorted(py_sections.keys())
    for name in section_names:
        if canonical_json(py_sections[name]) != canonical_json(js_sections.get(name)):
            mismatches.append(name)

    ok = len(mismatches) == 0 and py_sha == js_sha
    sys.stdout.write(
        json.dumps(
            {
                "ok": ok,
                "sections_total": len(section_names),
                "sections_matched": len(section_names) - len(mismatches),
                "mismatches": mismatches,
                "python_canonical_sha256": py_sha,
                "js_canonical_sha256": js_sha,
            },
            indent=2,
        )
        + "\n"
    )
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
