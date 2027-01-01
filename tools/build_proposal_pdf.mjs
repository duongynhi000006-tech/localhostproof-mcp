#!/usr/bin/env node
// Deterministic Pure-ASCII (0 bytes > 0x7F) 1-Page Letter PDF Builder for LocalHostProof-MCP.
// Programmatic anti-footer-overlap guard (y < 58 throws immediately) + --check bit-exact mode.

import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const STAGE_ROOT = path.resolve(__dirname, "..");
const DEFAULT_PDF_OUT = path.join(STAGE_ROOT, "public", "LocalHostProof_MCP_FUTO_25k_Proposal.pdf");

function escapePdfText(str) {
  const s = String(str);
  for (let i = 0; i < s.length; i += 1) {
    const code = s.charCodeAt(i);
    if (code < 0x20 || code > 0x7e) {
      throw new Error(`Non-ASCII or control byte detected in PDF text: U+${code.toString(16)}`);
    }
  }
  return s.replace(/\\/g, "\\\\").replace(/\(/g, "\\(").replace(/\)/g, "\\)");
}

function wrapLines(text, maxChars) {
  const words = String(text).trim().split(/\s+/);
  const lines = [];
  let cur = "";
  for (const w of words) {
    if (!cur) {
      cur = w;
    } else if (cur.length + 1 + w.length <= maxChars) {
      cur += " " + w;
    } else {
      lines.push(cur);
      cur = w;
    }
  }
  if (cur) lines.push(cur);
  return lines;
}

export function buildProposalPdfBytes() {
  const cmds = [];
  const PAGE_W = 612;
  const PAGE_H = 792;
  const MARGIN_X = 44;
  const FOOTER_Y = 34;
  const SAFE_MIN_Y = 58;

  // Header Deep Slate-Teal Banner
  cmds.push("0.04 0.11 0.15 rg");
  cmds.push(`0 ${PAGE_H - 96} ${PAGE_W} 96 re f`);
  // Accent FUTO-Sovereign Teal Bar
  cmds.push("0.11 0.75 0.68 rg");
  cmds.push(`0 ${PAGE_H - 100} ${PAGE_W} 4 re f`);

  // Header Text
  cmds.push("1 1 1 rg");
  cmds.push(`BT /F2 17 Tf ${MARGIN_X} ${PAGE_H - 36} Td (${escapePdfText("LocalHostProof-MCP v1.0.0")}) Tj ET`);
  cmds.push("0.42 0.93 0.86 rg");
  cmds.push(
    `BT /F2 9.1 Tf ${MARGIN_X} ${PAGE_H - 53} Td (${escapePdfText("Offline-First Local Sovereignty, Vault KDF/HKDF/AEAD & Self-Hosted Isolation Verifier")}) Tj ET`
  );
  cmds.push("0.88 0.94 0.96 rg");
  cmds.push(
    `BT /F1 8.1 Tf ${MARGIN_X} ${PAGE_H - 70} Td (${escapePdfText("FUTO Grants Proposal  |  $5,000 USD 2-Month Microgrant Pilot Option  |  $25,000 USD / 6-Month Full Roadmap")}) Tj ET`
  );
  cmds.push(
    `BT /F1 7.9 Tf ${MARGIN_X} ${PAGE_H - 84} Td (${escapePdfText("Applicant: Nguyen Quang Huy (Remote, Vietnam, Solo)  |  MIT License  |  github.com/duongynhi000006-tech/localhostproof-mcp")}) Tj ET`
  );

  // Summary Pill Strip
  cmds.push("0.92 0.97 0.98 rg");
  cmds.push(`${MARGIN_X} ${PAGE_H - 134} ${PAGE_W - 2 * MARGIN_X} 24 re f`);
  cmds.push("0.10 0.56 0.53 RG 0.6 w");
  cmds.push(`${MARGIN_X} ${PAGE_H - 134} ${PAGE_W - 2 * MARGIN_X} 24 re S`);
  cmds.push("0.05 0.22 0.24 rg");
  cmds.push(
    `BT /F2 7.7 Tf ${MARGIN_X + 8} ${PAGE_H - 125} Td (${escapePdfText("Offline CLI-First (0 Cloud)  |  Optional Stateless Demo: https://localhostproof-mcp.pages.dev  |  34 Rules  |  0 Deps")}) Tj ET`
  );

  let y = PAGE_H - 152;

  const drawSection = (numTitle, paragraphs, bullets = []) => {
    cmds.push("0.05 0.42 0.40 rg");
    cmds.push(`BT /F2 9.9 Tf ${MARGIN_X} ${y} Td (${escapePdfText(numTitle)}) Tj ET`);
    y -= 4;
    cmds.push("0.55 0.82 0.80 RG 0.6 w");
    cmds.push(`${MARGIN_X} ${y} m ${PAGE_W - MARGIN_X} ${y} l S`);
    y -= 11.5;

    cmds.push("0.11 0.15 0.18 rg");
    for (const p of paragraphs) {
      for (const line of wrapLines(p, 104)) {
        if (y < SAFE_MIN_Y) {
          throw new Error(`PDF vertical overflow at y=${y} (< ${SAFE_MIN_Y}) near: ${line}`);
        }
        cmds.push(`BT /F1 8.3 Tf ${MARGIN_X} ${y} Td (${escapePdfText(line)}) Tj ET`);
        y -= 10.6;
      }
      y -= 2.4;
    }

    for (const b of bullets) {
      const wrapped = wrapLines(b, 100);
      for (let i = 0; i < wrapped.length; i += 1) {
        if (y < SAFE_MIN_Y) {
          throw new Error(`PDF vertical overflow at y=${y} (< ${SAFE_MIN_Y}) near bullet: ${wrapped[i]}`);
        }
        const prefix = i === 0 ? "- " : "  ";
        cmds.push(`BT /F1 8.1 Tf ${MARGIN_X + 6} ${y} Td (${escapePdfText(prefix + wrapped[i])}) Tj ET`);
        y -= 10.2;
      }
      y -= 1.4;
    }
    y -= 4.5;
  };

  drawSection(
    "1. Problem & FUTO Alignment: Catching Silent Cloud Creep Before Release",
    [
      "Applicant: Nguyen Quang Huy (independent systems engineer, Vietnam; contact: duongynhi000005@gmail.com; $0 prior grant funding, 0% equity). Self-hosted and local-first apps routinely ship silent regressions: a dependency pulls Google Fonts or Sentry, a Docker Compose file binds PostgreSQL to 0.0.0.0:5432, or a local vault drops PBKDF2 below OWASP floors.",
      "LocalHostProof-MCP is an offline-first CLI and CI gate (MIT, zero runtime dependencies) that verifies local sovereignty, vault key derivation, and container isolation locally on developer laptops and airgapped runners. The stateless web endpoint is strictly an optional zero-state inspection demo with zero scripts and zero telemetry."
    ]
  );

  drawSection(
    "2. Working v1.0.0 Codebase (34 Deterministic Rules, Dual-Runtime JS + Python)",
    [
      "Already implemented and tested offline across 34 rules with bit-exact parity between pure JS ESM and pure Python 3.10+ stdlib on official RFC known-answer vectors plus explicitly labeled synthetic_calibration_fixture: true bundles:"
    ],
    [
      "SOV-01..06 (Local Sovereignty): Blocks 3rd-party telemetry/ad beacons (GA, Segment, Mixpanel, Sentry, Hotjar), proprietary cloud login gates, external CDNs/fonts, remote kill-switches; enforces open offline export & 0x00/0x01 Merkle custody.",
      "VLT-01..06 (Local Vault KDF/HKDF/AEAD): Enforces OWASP PBKDF2-HMAC-SHA256 (>=600k) or Argon2id (>=64 MiB, t>=3), >=16B unique salts & >=12B/24B AEAD nonces, authenticated ciphers, RFC 5869 HKDF-SHA256 KATs, E2EE sync privacy, and 0600 keyfiles.",
      "HST-01..06 (Self-Host Isolation): Verifies non-root read-only containers (cap_drop: ALL), strict RFC 1918/4193/4291/loopback DB binds (172.16/12 & fc00::/7 boundary checks, blocking 0.0.0.0 WAN exposure), TLS >=1.2 + HSTS + CSP, and RFC 7636 PKCE S256.",
      "LHP-01..16 (Polyglot Static Scanner + SARIF 2.1.0): Comment-stripped Docker/YAML/JS/TS/Python auditor (0 FP on comments/docstrings) with OASIS SARIF 2.1.0 export, fail-closed SHA-256 companion pinning, and 5 local/MCP tools."
    ]
  );

  drawSection(
    "3. Funding Options: $5,000 Microgrant Fast-Track OR $25,000 6-Month Roadmap",
    [
      "To fit FUTO's published Microgrant ($1,000-$5,000) and Grants tiers cleanly, I propose starting immediately with a self-contained $5,000 USD 2-Month Microgrant Pilot, or funding the full $25,000 USD 6-Month roadmap ($0 upfront, MIT):"
    ],
    [
      "Microgrant Pilot Option ($5,000 USD, Months 1-2): Audit 25 popular self-hosted apps (Immich, Vaultwarden, Nextcloud, Paperless-ngx, Syncthing, Grayjay/FUTO-adjacent stacks), add Compose/Helm/Caddy/Nginx AST parsers, and open upstream PRs.",
      "M1 Full Track (Months 1-2, $9,000): Full Pilot scope plus offline network-egress PCAP/eBPF packet verifier catching hidden runtime DNS/HTTPS phone-home calls during integration tests, and reusable GitHub/Forgejo Actions SARIF CI gates.",
      "M2 Full Track (Months 3-4, $8,000): Hardened local-first reference starter kits (Docker Compose + Caddy + SQLite/Argon2id/XChaCha20 vault), pre-commit hooks, and automated CVE/config regression benchmarks across 50 open-source repos.",
      "M3 Full Track (Months 5-6, $8,000): Standalone single-binary offline CLI release (Linux/macOS/Windows), zero-telemetry npm/PyPI packages, self-hoster verification badge spec, and public maintainer security guide. Long-term ops cost: $0/month."
    ]
  );

  if (y < SAFE_MIN_Y) {
    throw new Error(`Final y=${y} violated safe footer margin (${SAFE_MIN_Y})`);
  }

  // Footer rule + footer text
  cmds.push("0.55 0.82 0.80 RG 0.6 w");
  cmds.push(`${MARGIN_X} ${FOOTER_Y + 14} m ${PAGE_W - MARGIN_X} ${FOOTER_Y + 14} l S`);
  cmds.push("0.28 0.36 0.38 rg");
  cmds.push(
    `BT /F1 7.7 Tf ${MARGIN_X} ${FOOTER_Y} Td (${escapePdfText("LocalHostProof-MCP v1.0.0  |  Nguyen Quang Huy (duongynhi000005@gmail.com)  |  https://localhostproof-mcp.pages.dev  |  Page 1 of 1")}) Tj ET`
  );

  const stream = cmds.join("\n") + "\n";
  const objects = [
    "1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n",
    "2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n",
    `3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 ${PAGE_W} ${PAGE_H}] /Resources << /Font << /F1 4 0 R /F2 5 0 R >> >> /Contents 6 0 R >>\nendobj\n`,
    "4 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>\nendobj\n",
    "5 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>\nendobj\n",
    `6 0 obj\n<< /Length ${stream.length} >>\nstream\n${stream}endstream\nendobj\n`
  ];

  let pdf = "%PDF-1.4\n%LocalHostProof-MCP-Pure-ASCII\n";
  const offsets = [0];
  for (const obj of objects) {
    offsets.push(pdf.length);
    pdf += obj;
  }
  const xrefPos = pdf.length;
  pdf += `xref\n0 ${objects.length + 1}\n`;
  pdf += "0000000000 65535 f \n";
  for (let i = 1; i < offsets.length; i += 1) {
    pdf += `${String(offsets[i]).padStart(10, "0")} 00000 n \n`;
  }
  pdf += `trailer\n<< /Size ${objects.length + 1} /Root 1 0 R >>\nstartxref\n${xrefPos}\n%%EOF\n`;

  const bytes = new TextEncoder().encode(pdf);
  for (let i = 0; i < bytes.length; i += 1) {
    if (bytes[i] > 0x7f) {
      throw new Error(`Non-ASCII byte 0x${bytes[i].toString(16)} at offset ${i}`);
    }
  }
  return bytes;
}

if (process.argv[1] && path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url))) {
  const args = process.argv.slice(2);
  const checkMode = args.includes("--check");
  const outIdx = args.indexOf("--out");
  const outPath = outIdx !== -1 && args[outIdx + 1] ? path.resolve(args[outIdx + 1]) : DEFAULT_PDF_OUT;
  const pdfBytes = buildProposalPdfBytes();
  const sha = crypto.createHash("sha256").update(pdfBytes).digest("hex");

  if (checkMode) {
    if (!fs.existsSync(outPath)) {
      process.stderr.write(`PDF_CHECK_FAILED:MISSING:${outPath}\n`);
      process.exitCode = 1;
    } else {
      const disk = fs.readFileSync(outPath);
      const diskSha = crypto.createHash("sha256").update(disk).digest("hex");
      const ok = disk.length === pdfBytes.length && diskSha === sha;
      process.stdout.write(JSON.stringify({ ok, mode: "check", path: outPath, bytes: disk.length, sha256: diskSha }) + "\n");
      process.exitCode = ok ? 0 : 1;
    }
  } else {
    fs.mkdirSync(path.dirname(outPath), { recursive: true });
    fs.writeFileSync(outPath, pdfBytes);
    process.stdout.write(JSON.stringify({ ok: true, mode: "build", path: outPath, bytes: pdfBytes.length, sha256: sha }) + "\n");
  }
}
