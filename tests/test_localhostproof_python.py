"""LocalHostProof-MCP v1.0.0 - Pure Python 3.10+ Unittest Suite (14 Tests).

Zero third-party dependencies, zero ast.Assert, zero bare except, -O -B -W error clean.
"""

from __future__ import annotations

import hashlib
import json
import pathlib
import sys
import unittest

STAGE_ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(STAGE_ROOT / "python"))

from lhp_engine import (
    RULES_CATALOG,
    audit_selfhost_config_source,
    get_rules_catalog,
    to_sarif,
    verify_local_sovereignty,
    verify_selfhost_isolation,
    verify_vault_kdf_aead,
)
from lhp_kdf_primitives import (
    classify_bind_address,
    compute_pkce_s256_challenge,
    hkdf_sha256_hex,
    merkle_root_from_canonical_items,
    pbkdf2_hmac_sha256_hex,
    sha256_hex,
    verify_merkle_inclusion_proof,
)


class TestLocalHostProofPython(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.sov_data = json.loads((STAGE_ROOT / "fixtures" / "sovereignty_bundles.json").read_text(encoding="utf-8"))
        cls.vlt_data = json.loads((STAGE_ROOT / "fixtures" / "vault_kdf_bundles.json").read_text(encoding="utf-8"))
        cls.hst_data = json.loads((STAGE_ROOT / "fixtures" / "selfhost_isolation_bundles.json").read_text(encoding="utf-8"))
        cls.vuln_src = (STAGE_ROOT / "fixtures" / "vulnerable_selfhost_stack.js").read_text(encoding="utf-8")
        cls.hard_src = (STAGE_ROOT / "fixtures" / "hardened_selfhost_stack.js").read_text(encoding="utf-8")

    def test_01_sha256_nist_kats(self) -> None:
        for vec in self.sov_data["sha256_official_vectors"]:
            self.assertEqual(sha256_hex(vec["input"]), vec["expected"])

    def test_02_rfc5869_hkdf_sha256_kats(self) -> None:
        for vec in self.vlt_data["hkdf_rfc5869_vectors"]:
            res = hkdf_sha256_hex(vec["ikm_hex"], vec["salt_hex"], vec["info_hex"], vec["length_bytes"])
            self.assertEqual(res["prk_hex"], vec["expected_prk_hex"])
            self.assertEqual(res["okm_hex"], vec["expected_okm_hex"])

    def test_03_pbkdf2_hmac_sha256_kats_and_stdlib_cross_check(self) -> None:
        for vec in self.vlt_data["pbkdf2_official_vectors"]:
            got = pbkdf2_hmac_sha256_hex(vec["password"], vec["salt"], vec["iterations"], vec["dk_len"])
            self.assertEqual(got, vec["expected_hex"])
            ref = hashlib.pbkdf2_hmac(
                "sha256", vec["password"].encode("utf-8"), vec["salt"].encode("utf-8"), vec["iterations"], dklen=vec["dk_len"]
            ).hex()
            self.assertEqual(got, ref)

    def test_04_rfc7636_pkce_s256_kat_and_invalid_verifier_reject(self) -> None:
        vec = self.hst_data["pkce_rfc7636_vector"]
        self.assertEqual(compute_pkce_s256_challenge(vec["code_verifier"]), vec["expected_code_challenge"])
        with self.assertRaises(ValueError):
            compute_pkce_s256_challenge("too-short")
        with self.assertRaises(ValueError):
            compute_pkce_s256_challenge("bad!char" + "a" * 40)

    def test_05_rfc1918_rfc4193_cidr_boundary_matrix(self) -> None:
        vectors = self.hst_data["cidr_boundary_vectors"]
        self.assertGreaterEqual(len(vectors), 24)
        for vec in vectors:
            res = classify_bind_address(vec["address"])
            self.assertEqual(res["scope"], vec["scope"], f"Scope mismatch for {vec['address']}")
            self.assertEqual(res["is_private_or_loopback"], vec["is_private_or_loopback"], f"Privacy mismatch for {vec['address']}")

    def test_06_merkle_domain_separation_and_tamper_reject(self) -> None:
        items = ["artifact-a.tar.gz", "artifact-b.json"]
        root = merkle_root_from_canonical_items(items)
        leaf1_hash = hashlib.sha256(b"\x00" + items[1].encode("utf-8")).hexdigest()
        self.assertTrue(verify_merkle_inclusion_proof(items[0], [{"side": "right", "hash": leaf1_hash}], root))
        self.assertFalse(verify_merkle_inclusion_proof("tampered.tar.gz", [{"side": "right", "hash": leaf1_hash}], root))

    def test_07_sovereignty_compliant_vs_broken(self) -> None:
        ok = verify_local_sovereignty(self.sov_data["compliant"])
        bad = verify_local_sovereignty(self.sov_data["broken"])
        self.assertEqual(ok["verdict"], "PASS")
        self.assertEqual(ok["score"], 100)
        self.assertTrue(ok["synthetic_calibration_fixture"])
        self.assertEqual(bad["verdict"], "FAIL")
        self.assertEqual(bad["score"], 0)
        self.assertEqual(bad["findings_count"], 6)

    def test_08_vault_kdf_compliant_vs_broken(self) -> None:
        ok = verify_vault_kdf_aead(self.vlt_data["compliant"])
        bad = verify_vault_kdf_aead(self.vlt_data["broken"])
        self.assertEqual(ok["verdict"], "PASS")
        self.assertEqual(ok["score"], 100)
        self.assertEqual(bad["verdict"], "FAIL")
        self.assertEqual(bad["score"], 0)
        self.assertEqual(bad["findings_count"], 6)

    def test_09_selfhost_isolation_compliant_vs_broken(self) -> None:
        ok = verify_selfhost_isolation(self.hst_data["compliant"])
        bad = verify_selfhost_isolation(self.hst_data["broken"])
        self.assertEqual(ok["verdict"], "PASS")
        self.assertEqual(ok["score"], 100)
        self.assertEqual(bad["verdict"], "FAIL")
        self.assertEqual(bad["score"], 0)
        self.assertEqual(bad["findings_count"], 6)

    def test_10_static_auditor_vulnerable_16_of_16(self) -> None:
        rep = audit_selfhost_config_source(self.vuln_src, "vulnerable_selfhost_stack.js")
        self.assertEqual(rep["verdict"], "FAIL")
        self.assertEqual(rep["score"], 0)
        self.assertEqual(rep["findings_count"], 16)
        found_ids = [f["rule_id"] for f in rep["findings"]]
        expected_ids = [f"LHP-{i:02d}" for i in range(1, 17)]
        self.assertEqual(found_ids, expected_ids)

    def test_11_static_auditor_hardened_and_7digit_pbkdf2_zero_fp(self) -> None:
        rep = audit_selfhost_config_source(self.hard_src, "hardened_selfhost_stack.js")
        self.assertEqual(rep["verdict"], "PASS")
        self.assertEqual(rep["score"], 100)
        self.assertEqual(rep["findings_count"], 0)
        hi = audit_selfhost_config_source('const k = pbkdf2Sync(pw, salt, 1000000, 32, "sha256");\n', "hi.js")
        self.assertEqual(hi["findings_count"], 0)
        py_low = audit_selfhost_config_source('dk = hashlib.pbkdf2_hmac("sha256", pw, salt, 150000)\n', "low.py")
        self.assertEqual([f["rule_id"] for f in py_low["findings"]], ["LHP-08"])

    def test_12_static_auditor_comment_trap_zero_fp(self) -> None:
        trap = (
            "// google-analytics.com fonts.googleapis.com privileged: true 0.0.0.0:5432\n"
            "/* image: postgres:latest aes-256-ecb const static_salt = \"abcd1234\";\n"
            "   pbkdf2Sync(pw, s, 5000, 32) http://evil.example/up.bin telemetry_enabled: true\n"
            "   rejectUnauthorized: false POSTGRES_PASSWORD=hardcoded eval(x) chmod 0777 */\n"
            "# USER root origin: \"*\", credentials: true /var/run/docker.sock\n"
            "\"\"\"Python docstring trap: google-analytics.com privileged: true 0.0.0.0:6379 verify=False\"\"\"\n"
            "const SAFE_LOCAL_ONLY = true;\n"
        )
        rep = audit_selfhost_config_source(trap, "comment_trap.js")
        self.assertEqual(rep["verdict"], "PASS")
        self.assertEqual(rep["findings_count"], 0)

    def test_13_oasis_sarif_210_output(self) -> None:
        rep = audit_selfhost_config_source(self.vuln_src, "vulnerable_selfhost_stack.js")
        sarif = to_sarif(rep)
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertEqual(len(sarif["runs"]), 1)
        self.assertEqual(len(sarif["runs"][0]["results"]), 16)
        self.assertEqual(sarif["runs"][0]["tool"]["driver"]["name"], "LocalHostProof-MCP")

    def test_14_rules_catalog_34_rules_and_exact_weight_100_per_category(self) -> None:
        cat = get_rules_catalog()
        self.assertEqual(len(RULES_CATALOG), 34)
        self.assertEqual(cat["rules_summary"], {"total": 34, "sovereignty": 6, "vault_kdf": 6, "selfhost_isolation": 6, "static_code": 16})
        by_cat: dict[str, int] = {}
        for r in RULES_CATALOG:
            by_cat[r["category"]] = by_cat.get(r["category"], 0) + r["weight"]
        self.assertEqual(by_cat, {"sovereignty": 100, "vault_kdf": 100, "selfhost_isolation": 100, "static_code": 100})


if __name__ == "__main__":
    unittest.main()
