// Pure Web-Standard JS ESM Key-Derivation, PKCE, RFC 1918/4193 Egress & Merkle Primitives.
// Strict Cloudflare Pages Workers edge purity, zero third-party dependencies.
// Implements FIPS 180-4 SHA-256, RFC 4231 HMAC-SHA256, RFC 5869 HKDF-SHA256,
// RFC 2898 / NIST SP 800-132 PBKDF2-HMAC-SHA256, RFC 7636 PKCE S256 Base64URL,
// RFC 1918/Loopback IP classifier, and 0x00/0x01 domain-separated Merkle trees.

const UTF8_ENCODER = new TextEncoder();

const SHA256_K = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
]);

const SHA256_INIT = new Uint32Array([
  0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
  0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19
]);

const B64URL_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

export function utf8ToBytes(str) {
  return UTF8_ENCODER.encode(String(str));
}

export function bytesToHex(bytes) {
  let out = "";
  for (let i = 0; i < bytes.length; i += 1) {
    out += bytes[i].toString(16).padStart(2, "0");
  }
  return out;
}

export function hexToBytes(hex) {
  if (typeof hex !== "string") throw new Error("Expected hex string");
  const clean = hex.startsWith("0x") || hex.startsWith("0X") ? hex.slice(2) : hex;
  if (clean.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(clean)) {
    throw new Error("Invalid hex string");
  }
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i += 1) {
    out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

export function concatBytes(...arrays) {
  let total = 0;
  for (const a of arrays) total += a.length;
  const out = new Uint8Array(total);
  let off = 0;
  for (const a of arrays) {
    out.set(a, off);
    off += a.length;
  }
  return out;
}

export function constantTimeEqualBytes(a, b) {
  if (!(a instanceof Uint8Array) || !(b instanceof Uint8Array) || a.length !== b.length) {
    return false;
  }
  let diff = 0;
  for (let i = 0; i < a.length; i += 1) {
    diff |= a[i] ^ b[i];
  }
  return diff === 0;
}

function rotr32(x, n) {
  return ((x >>> n) | (x << (32 - n))) >>> 0;
}

export function sha256Bytes(input) {
  const msg = input instanceof Uint8Array ? input : utf8ToBytes(input);
  const bitLen = BigInt(msg.length) * 8n;
  const padLen = (64 - ((msg.length + 9) % 64)) % 64;
  const padded = new Uint8Array(msg.length + 1 + padLen + 8);
  padded.set(msg, 0);
  padded[msg.length] = 0x80;
  const view = new DataView(padded.buffer);
  view.setUint32(padded.length - 8, Number((bitLen >> 32n) & 0xffffffffn), false);
  view.setUint32(padded.length - 4, Number(bitLen & 0xffffffffn), false);

  let h0 = SHA256_INIT[0];
  let h1 = SHA256_INIT[1];
  let h2 = SHA256_INIT[2];
  let h3 = SHA256_INIT[3];
  let h4 = SHA256_INIT[4];
  let h5 = SHA256_INIT[5];
  let h6 = SHA256_INIT[6];
  let h7 = SHA256_INIT[7];

  const w = new Uint32Array(64);
  for (let off = 0; off < padded.length; off += 64) {
    for (let i = 0; i < 16; i += 1) {
      w[i] = view.getUint32(off + i * 4, false);
    }
    for (let i = 16; i < 64; i += 1) {
      const s0 = (rotr32(w[i - 15], 7) ^ rotr32(w[i - 15], 18) ^ (w[i - 15] >>> 3)) >>> 0;
      const s1 = (rotr32(w[i - 2], 17) ^ rotr32(w[i - 2], 19) ^ (w[i - 2] >>> 10)) >>> 0;
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
    }

    let a = h0;
    let b = h1;
    let c = h2;
    let d = h3;
    let e = h4;
    let f = h5;
    let g = h6;
    let h = h7;

    for (let i = 0; i < 64; i += 1) {
      const S1 = (rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25)) >>> 0;
      const ch = ((e & f) ^ (~e & g)) >>> 0;
      const temp1 = (h + S1 + ch + SHA256_K[i] + w[i]) >>> 0;
      const S0 = (rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22)) >>> 0;
      const maj = ((a & b) ^ (a & c) ^ (b & c)) >>> 0;
      const temp2 = (S0 + maj) >>> 0;

      h = g;
      g = f;
      f = e;
      e = (d + temp1) >>> 0;
      d = c;
      c = b;
      b = a;
      a = (temp1 + temp2) >>> 0;
    }

    h0 = (h0 + a) >>> 0;
    h1 = (h1 + b) >>> 0;
    h2 = (h2 + c) >>> 0;
    h3 = (h3 + d) >>> 0;
    h4 = (h4 + e) >>> 0;
    h5 = (h5 + f) >>> 0;
    h6 = (h6 + g) >>> 0;
    h7 = (h7 + h) >>> 0;
  }

  const out = new Uint8Array(32);
  const ov = new DataView(out.buffer);
  ov.setUint32(0, h0, false);
  ov.setUint32(4, h1, false);
  ov.setUint32(8, h2, false);
  ov.setUint32(12, h3, false);
  ov.setUint32(16, h4, false);
  ov.setUint32(20, h5, false);
  ov.setUint32(24, h6, false);
  ov.setUint32(28, h7, false);
  return out;
}

export function sha256Hex(input) {
  return bytesToHex(sha256Bytes(input));
}

export function hmacSha256Bytes(keyInput, msgInput) {
  const rawKey = keyInput instanceof Uint8Array ? keyInput : utf8ToBytes(keyInput);
  const msg = msgInput instanceof Uint8Array ? msgInput : utf8ToBytes(msgInput);
  const key = rawKey.length > 64 ? sha256Bytes(rawKey) : rawKey;
  const blockKey = new Uint8Array(64);
  blockKey.set(key, 0);

  const oPad = new Uint8Array(64);
  const iPad = new Uint8Array(64);
  for (let i = 0; i < 64; i += 1) {
    oPad[i] = blockKey[i] ^ 0x5c;
    iPad[i] = blockKey[i] ^ 0x36;
  }
  const inner = sha256Bytes(concatBytes(iPad, msg));
  return sha256Bytes(concatBytes(oPad, inner));
}

export function hmacSha256Hex(keyInput, msgInput) {
  return bytesToHex(hmacSha256Bytes(keyInput, msgInput));
}

// RFC 5869 HKDF-SHA256 Extract & Expand
export function hkdfExtractSha256(saltInput, ikmInput) {
  const salt =
    saltInput === null || saltInput === undefined || (saltInput instanceof Uint8Array && saltInput.length === 0)
      ? new Uint8Array(32)
      : saltInput instanceof Uint8Array
        ? saltInput
        : utf8ToBytes(saltInput);
  const ikm = ikmInput instanceof Uint8Array ? ikmInput : utf8ToBytes(ikmInput);
  return hmacSha256Bytes(salt, ikm);
}

export function hkdfExpandSha256(prkBytes, infoInput, lengthBytes) {
  if (!Number.isInteger(lengthBytes) || lengthBytes < 1 || lengthBytes > 255 * 32) {
    throw new Error("Invalid HKDF output length");
  }
  const info = infoInput instanceof Uint8Array ? infoInput : utf8ToBytes(infoInput || "");
  const n = Math.ceil(lengthBytes / 32);
  let prev = new Uint8Array(0);
  const blocks = [];
  for (let i = 1; i <= n; i += 1) {
    prev = hmacSha256Bytes(prkBytes, concatBytes(prev, info, new Uint8Array([i])));
    blocks.push(prev);
  }
  return concatBytes(...blocks).slice(0, lengthBytes);
}

export function hkdfSha256Hex(ikmHex, saltHex, infoHex, lengthBytes) {
  const ikm = hexToBytes(ikmHex);
  const salt = saltHex ? hexToBytes(saltHex) : new Uint8Array(0);
  const info = infoHex ? hexToBytes(infoHex) : new Uint8Array(0);
  const prk = hkdfExtractSha256(salt, ikm);
  const okm = hkdfExpandSha256(prk, info, lengthBytes);
  return { prk_hex: bytesToHex(prk), okm_hex: bytesToHex(okm) };
}

// RFC 2898 / NIST SP 800-132 PBKDF2-HMAC-SHA256
export function pbkdf2HmacSha256Bytes(passwordInput, saltInput, iterations, dkLen) {
  if (!Number.isInteger(iterations) || iterations < 1 || iterations > 200000) {
    throw new Error("PBKDF2 calibration helper expects 1..200000 iterations");
  }
  if (!Number.isInteger(dkLen) || dkLen < 1 || dkLen > 1024) {
    throw new Error("Invalid dkLen");
  }
  const pw = passwordInput instanceof Uint8Array ? passwordInput : utf8ToBytes(passwordInput);
  const salt = saltInput instanceof Uint8Array ? saltInput : utf8ToBytes(saltInput);
  const blocksNeeded = Math.ceil(dkLen / 32);
  const parts = [];
  for (let blockIdx = 1; blockIdx <= blocksNeeded; blockIdx += 1) {
    const idxBuf = new Uint8Array(4);
    new DataView(idxBuf.buffer).setUint32(0, blockIdx, false);
    let u = hmacSha256Bytes(pw, concatBytes(salt, idxBuf));
    const acc = new Uint8Array(u);
    for (let iter = 2; iter <= iterations; iter += 1) {
      u = hmacSha256Bytes(pw, u);
      for (let j = 0; j < 32; j += 1) acc[j] ^= u[j];
    }
    parts.push(acc);
  }
  return concatBytes(...parts).slice(0, dkLen);
}

export function pbkdf2HmacSha256Hex(passwordInput, saltInput, iterations, dkLen) {
  return bytesToHex(pbkdf2HmacSha256Bytes(passwordInput, saltInput, iterations, dkLen));
}

// RFC 4648 Base64URL (no padding) + RFC 7636 PKCE S256
export function base64UrlEncode(bytes) {
  let out = "";
  let i = 0;
  while (i + 2 < bytes.length) {
    const n = (bytes[i] << 16) | (bytes[i + 1] << 8) | bytes[i + 2];
    out +=
      B64URL_ALPHABET[(n >>> 18) & 63] +
      B64URL_ALPHABET[(n >>> 12) & 63] +
      B64URL_ALPHABET[(n >>> 6) & 63] +
      B64URL_ALPHABET[n & 63];
    i += 3;
  }
  const rem = bytes.length - i;
  if (rem === 1) {
    const n = bytes[i] << 16;
    out += B64URL_ALPHABET[(n >>> 18) & 63] + B64URL_ALPHABET[(n >>> 12) & 63];
  } else if (rem === 2) {
    const n = (bytes[i] << 16) | (bytes[i + 1] << 8);
    out +=
      B64URL_ALPHABET[(n >>> 18) & 63] +
      B64URL_ALPHABET[(n >>> 12) & 63] +
      B64URL_ALPHABET[(n >>> 6) & 63];
  }
  return out;
}

export function computePkceS256Challenge(codeVerifier) {
  const s = String(codeVerifier || "");
  if (s.length < 43 || s.length > 128 || !/^[A-Za-z0-9\-._~]+$/.test(s)) {
    throw new Error("RFC 7636 code_verifier must be 43..128 unreserved ASCII characters");
  }
  return base64UrlEncode(sha256Bytes(utf8ToBytes(s)));
}

// RFC 1918 / RFC 4193 ULA / RFC 4291 Link-Local / Loopback / RFC 6598 WireGuard Mesh Classifier
export function classifyBindAddress(rawAddr) {
  let s = String(rawAddr || "").trim().toLowerCase();
  if (!s) return { address: s, scope: "INVALID", is_private_or_loopback: false };
  if (s.startsWith("[") && s.endsWith("]")) {
    s = s.slice(1, -1);
  }
  if (s === "localhost" || s === "::1") {
    return { address: s, scope: "LOOPBACK", is_private_or_loopback: true };
  }
  if (s === "0.0.0.0" || s === "::" || s === "*") {
    return { address: s, scope: "PUBLIC_WILDCARD", is_private_or_loopback: false };
  }
  if (s.startsWith("::ffff:")) {
    const mapped = classifyBindAddress(s.slice(7));
    return { address: s, scope: mapped.scope, is_private_or_loopback: mapped.is_private_or_loopback };
  }
  if (s.includes(":")) {
    if (!/^[0-9a-f:]+$/.test(s)) {
      return { address: s, scope: "INVALID", is_private_or_loopback: false };
    }
    const dbl = s.indexOf("::");
    if (dbl !== -1 && s.indexOf("::", dbl + 2) !== -1) {
      return { address: s, scope: "INVALID", is_private_or_loopback: false };
    }
    const groups = s.split(":").filter((g) => g.length > 0);
    if (groups.some((g) => g.length > 4) || groups.length > 8) {
      return { address: s, scope: "INVALID", is_private_or_loopback: false };
    }
    if (!s.startsWith(":")) {
      const firstHextet = parseInt(s.split(":")[0], 16);
      if (firstHextet >= 0xfc00 && firstHextet <= 0xfdff) {
        return { address: s, scope: "RFC4193_IPV6_ULA", is_private_or_loopback: true };
      }
      if (firstHextet >= 0xfe80 && firstHextet <= 0xfebf) {
        return { address: s, scope: "RFC4291_IPV6_LINK_LOCAL", is_private_or_loopback: true };
      }
    }
    return { address: s, scope: "PUBLIC_IPV6", is_private_or_loopback: false };
  }
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(s);
  if (!m) {
    return { address: s, scope: "HOSTNAME_OR_PUBLIC", is_private_or_loopback: false };
  }
  const octs = [Number(m[1]), Number(m[2]), Number(m[3]), Number(m[4])];
  if (octs.some((o) => o < 0 || o > 255)) {
    return { address: s, scope: "INVALID", is_private_or_loopback: false };
  }
  const [a, b] = octs;
  if (a === 127) return { address: s, scope: "LOOPBACK", is_private_or_loopback: true };
  if (a === 10) return { address: s, scope: "RFC1918_10", is_private_or_loopback: true };
  if (a === 172 && b >= 16 && b <= 31) return { address: s, scope: "RFC1918_172", is_private_or_loopback: true };
  if (a === 192 && b === 168) return { address: s, scope: "RFC1918_192", is_private_or_loopback: true };
  if (a === 100 && b >= 64 && b <= 127) return { address: s, scope: "RFC6598_WG_MESH", is_private_or_loopback: true };
  return { address: s, scope: "PUBLIC_IPV4", is_private_or_loopback: false };
}

export function canonicalJson(value) {
  if (value === null) return "null";
  const t = typeof value;
  if (t === "boolean") return value ? "true" : "false";
  if (t === "number") {
    if (!Number.isFinite(value)) throw new Error("Non-finite number in canonicalJson");
    return JSON.stringify(value);
  }
  if (t === "bigint") return JSON.stringify(value.toString());
  if (t === "string") return JSON.stringify(value);
  if (Array.isArray(value)) {
    return "[" + value.map((v) => canonicalJson(v)).join(",") + "]";
  }
  if (t === "object") {
    const keys = Object.keys(value).sort();
    const parts = [];
    for (const k of keys) {
      if (value[k] === undefined) continue;
      parts.push(JSON.stringify(k) + ":" + canonicalJson(value[k]));
    }
    return "{" + parts.join(",") + "}";
  }
  throw new Error(`Unsupported type in canonicalJson: ${t}`);
}

export function merkleRootFromCanonicalItems(items) {
  if (!Array.isArray(items) || items.length === 0) {
    return sha256Hex(new Uint8Array([0x00]));
  }
  let level = items.map((item) => {
    const payload = utf8ToBytes(typeof item === "string" ? item : canonicalJson(item));
    return sha256Bytes(concatBytes(new Uint8Array([0x00]), payload));
  });
  while (level.length > 1) {
    const next = [];
    for (let i = 0; i < level.length; i += 2) {
      const left = level[i];
      const right = i + 1 < level.length ? level[i + 1] : level[i];
      next.push(sha256Bytes(concatBytes(new Uint8Array([0x01]), left, right)));
    }
    level = next;
  }
  return bytesToHex(level[0]);
}

export function verifyMerkleInclusionProof(leafItem, proofSteps, expectedRootHex) {
  if (!Array.isArray(proofSteps) || typeof expectedRootHex !== "string" || !/^[0-9a-f]{64}$/.test(expectedRootHex)) {
    return false;
  }
  const payload = utf8ToBytes(typeof leafItem === "string" ? leafItem : canonicalJson(leafItem));
  let cur = sha256Bytes(concatBytes(new Uint8Array([0x00]), payload));
  for (const step of proofSteps) {
    if (!step || (step.side !== "left" && step.side !== "right") || typeof step.hash !== "string" || !/^[0-9a-f]{64}$/.test(step.hash)) {
      return false;
    }
    const sib = hexToBytes(step.hash);
    cur = step.side === "left"
      ? sha256Bytes(concatBytes(new Uint8Array([0x01]), sib, cur))
      : sha256Bytes(concatBytes(new Uint8Array([0x01]), cur, sib));
  }
  return constantTimeEqualBytes(cur, hexToBytes(expectedRootHex));
}
