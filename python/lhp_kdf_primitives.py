"""Pure Python 3.10+ stdlib Key-Derivation, PKCE, RFC 1918/4193 & Merkle Primitives.

Bit-exact mirror of lib/lhp_kdf_primitives.mjs (zero third-party dependencies,
zero ast.Assert, zero bare except, -O -B -W error clean).
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import math
import re
from typing import Any


def utf8_to_bytes(val: Any) -> bytes:
    if isinstance(val, (bytes, bytearray)):
        return bytes(val)
    return str(val).encode("utf-8")


def bytes_to_hex(data: bytes) -> str:
    return data.hex()


def hex_to_bytes(hex_str: str) -> bytes:
    if not isinstance(hex_str, str):
        raise ValueError("Expected hex string")
    clean = hex_str[2:] if hex_str.startswith(("0x", "0X")) else hex_str
    if len(clean) % 2 != 0 or not re.fullmatch(r"[0-9a-fA-F]*", clean):
        raise ValueError("Invalid hex string")
    return bytes.fromhex(clean)


def constant_time_equal_bytes(a: bytes, b: bytes) -> bool:
    if not isinstance(a, (bytes, bytearray)) or not isinstance(b, (bytes, bytearray)):
        return False
    return hmac.compare_digest(bytes(a), bytes(b))


def sha256_bytes(data: Any) -> bytes:
    return hashlib.sha256(utf8_to_bytes(data)).digest()


def sha256_hex(data: Any) -> str:
    return hashlib.sha256(utf8_to_bytes(data)).hexdigest()


def hmac_sha256_bytes(key_input: Any, msg_input: Any) -> bytes:
    return hmac.new(utf8_to_bytes(key_input), utf8_to_bytes(msg_input), hashlib.sha256).digest()


def hmac_sha256_hex(key_input: Any, msg_input: Any) -> str:
    return hmac_sha256_bytes(key_input, msg_input).hex()


def hkdf_extract_sha256(salt_input: Any, ikm_input: Any) -> bytes:
    if salt_input is None or salt_input == b"" or salt_input == "":
        salt = b"\x00" * 32
    else:
        salt = utf8_to_bytes(salt_input)
    ikm = utf8_to_bytes(ikm_input)
    return hmac_sha256_bytes(salt, ikm)


def hkdf_expand_sha256(prk_bytes: bytes, info_input: Any, length_bytes: int) -> bytes:
    if not isinstance(length_bytes, int) or isinstance(length_bytes, bool) or length_bytes < 1 or length_bytes > 255 * 32:
        raise ValueError("Invalid HKDF output length")
    info = utf8_to_bytes(info_input if info_input is not None else b"")
    n = (length_bytes + 31) // 32
    prev = b""
    blocks: list[bytes] = []
    for i in range(1, n + 1):
        prev = hmac_sha256_bytes(prk_bytes, prev + info + bytes([i]))
        blocks.append(prev)
    return b"".join(blocks)[:length_bytes]


def hkdf_sha256_hex(ikm_hex: str, salt_hex: str, info_hex: str, length_bytes: int) -> dict[str, str]:
    ikm = hex_to_bytes(ikm_hex)
    salt = hex_to_bytes(salt_hex) if salt_hex else b""
    info = hex_to_bytes(info_hex) if info_hex else b""
    prk = hkdf_extract_sha256(salt, ikm)
    okm = hkdf_expand_sha256(prk, info, length_bytes)
    return {"prk_hex": prk.hex(), "okm_hex": okm.hex()}


def pbkdf2_hmac_sha256_bytes(password_input: Any, salt_input: Any, iterations: int, dk_len: int) -> bytes:
    if not isinstance(iterations, int) or isinstance(iterations, bool) or iterations < 1 or iterations > 200000:
        raise ValueError("PBKDF2 calibration helper expects 1..200000 iterations")
    if not isinstance(dk_len, int) or isinstance(dk_len, bool) or dk_len < 1 or dk_len > 1024:
        raise ValueError("Invalid dk_len")
    return hashlib.pbkdf2_hmac("sha256", utf8_to_bytes(password_input), utf8_to_bytes(salt_input), iterations, dklen=dk_len)


def pbkdf2_hmac_sha256_hex(password_input: Any, salt_input: Any, iterations: int, dk_len: int) -> str:
    return pbkdf2_hmac_sha256_bytes(password_input, salt_input, iterations, dk_len).hex()


def base64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def compute_pkce_s256_challenge(code_verifier: str) -> str:
    s = str(code_verifier or "")
    if len(s) < 43 or len(s) > 128 or not re.fullmatch(r"[A-Za-z0-9\-._~]+", s):
        raise ValueError("RFC 7636 code_verifier must be 43..128 unreserved ASCII characters")
    return base64url_encode(sha256_bytes(s.encode("utf-8")))


def classify_bind_address(raw_addr: Any) -> dict[str, Any]:
    s = str(raw_addr or "").strip().lower()
    if not s:
        return {"address": s, "scope": "INVALID", "is_private_or_loopback": False}
    if s.startswith("[") and s.endswith("]"):
        s = s[1:-1]
    if s in ("localhost", "::1"):
        return {"address": s, "scope": "LOOPBACK", "is_private_or_loopback": True}
    if s in ("0.0.0.0", "::", "*"):
        return {"address": s, "scope": "PUBLIC_WILDCARD", "is_private_or_loopback": False}
    if s.startswith("::ffff:"):
        mapped = classify_bind_address(s[7:])
        return {"address": s, "scope": mapped["scope"], "is_private_or_loopback": mapped["is_private_or_loopback"]}
    if ":" in s:
        if not re.fullmatch(r"[0-9a-f:]+", s):
            return {"address": s, "scope": "INVALID", "is_private_or_loopback": False}
        dbl = s.find("::")
        if dbl != -1 and s.find("::", dbl + 2) != -1:
            return {"address": s, "scope": "INVALID", "is_private_or_loopback": False}
        groups = [g for g in s.split(":") if g]
        if any(len(g) > 4 for g in groups) or len(groups) > 8:
            return {"address": s, "scope": "INVALID", "is_private_or_loopback": False}
        if not s.startswith(":"):
            first_hextet = int(s.split(":")[0], 16)
            if 0xFC00 <= first_hextet <= 0xFDFF:
                return {"address": s, "scope": "RFC4193_IPV6_ULA", "is_private_or_loopback": True}
            if 0xFE80 <= first_hextet <= 0xFEBF:
                return {"address": s, "scope": "RFC4291_IPV6_LINK_LOCAL", "is_private_or_loopback": True}
        return {"address": s, "scope": "PUBLIC_IPV6", "is_private_or_loopback": False}
    m = re.fullmatch(r"(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})", s)
    if not m:
        return {"address": s, "scope": "HOSTNAME_OR_PUBLIC", "is_private_or_loopback": False}
    octs = [int(m.group(i)) for i in range(1, 5)]
    if any(o < 0 or o > 255 for o in octs):
        return {"address": s, "scope": "INVALID", "is_private_or_loopback": False}
    a, b = octs[0], octs[1]
    if a == 127:
        return {"address": s, "scope": "LOOPBACK", "is_private_or_loopback": True}
    if a == 10:
        return {"address": s, "scope": "RFC1918_10", "is_private_or_loopback": True}
    if a == 172 and 16 <= b <= 31:
        return {"address": s, "scope": "RFC1918_172", "is_private_or_loopback": True}
    if a == 192 and b == 168:
        return {"address": s, "scope": "RFC1918_192", "is_private_or_loopback": True}
    if a == 100 and 64 <= b <= 127:
        return {"address": s, "scope": "RFC6598_WG_MESH", "is_private_or_loopback": True}
    return {"address": s, "scope": "PUBLIC_IPV4", "is_private_or_loopback": False}


def canonical_json(value: Any) -> str:
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return str(value)
    if isinstance(value, float):
        if not math.isfinite(value):
            raise ValueError("Non-finite number in canonical_json")
        if value.is_integer():
            return str(int(value))
        return json.dumps(value, ensure_ascii=False)
    if isinstance(value, str):
        return json.dumps(value, ensure_ascii=False)
    if isinstance(value, (list, tuple)):
        return "[" + ",".join(canonical_json(v) for v in value) + "]"
    if isinstance(value, dict):
        parts = [json.dumps(str(k), ensure_ascii=False) + ":" + canonical_json(value[k]) for k in sorted(value.keys())]
        return "{" + ",".join(parts) + "}"
    raise ValueError(f"Unsupported type in canonical_json: {type(value).__name__}")


def merkle_root_from_canonical_items(items: list[Any]) -> str:
    if not isinstance(items, list) or len(items) == 0:
        return sha256_hex(b"\x00")
    level = [
        sha256_bytes(b"\x00" + utf8_to_bytes(item if isinstance(item, str) else canonical_json(item)))
        for item in items
    ]
    while len(level) > 1:
        nxt: list[bytes] = []
        for i in range(0, len(level), 2):
            left = level[i]
            right = level[i + 1] if i + 1 < len(level) else level[i]
            nxt.append(sha256_bytes(b"\x01" + left + right))
        level = nxt
    return level[0].hex()


def verify_merkle_inclusion_proof(leaf_item: Any, proof_steps: list[dict[str, Any]], expected_root_hex: str) -> bool:
    if not isinstance(proof_steps, list) or not isinstance(expected_root_hex, str) or not re.fullmatch(r"[0-9a-f]{64}", expected_root_hex):
        return False
    payload = utf8_to_bytes(leaf_item if isinstance(leaf_item, str) else canonical_json(leaf_item))
    cur = sha256_bytes(b"\x00" + payload)
    for step in proof_steps:
        if not isinstance(step, dict):
            return False
        side = step.get("side")
        h = step.get("hash")
        if side not in ("left", "right") or not isinstance(h, str) or not re.fullmatch(r"[0-9a-f]{64}", h):
            return False
        sib = hex_to_bytes(h)
        cur = sha256_bytes(b"\x01" + sib + cur) if side == "left" else sha256_bytes(b"\x01" + cur + sib)
    return constant_time_equal_bytes(cur, hex_to_bytes(expected_root_hex))
