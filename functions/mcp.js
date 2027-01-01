// Pure Web-Standard Cloudflare Pages Function: Stateless JSON-RPC 2.0 MCP Server (/mcp)
// Strict Cloudflare Pages Workers edge purity, 64 KiB body cap, 5/5 LocalHostProof tools.

import {
  LOCALHOSTPROOF_VERSION,
  auditSelfHostConfigSource,
  getRulesCatalog,
  toSarif,
  verifyLocalSovereignty,
  verifySelfHostIsolation,
  verifyVaultKdfAead
} from "../lib/lhp_engine.mjs";

const MAX_BODY_BYTES = 65536;
const UTF8_ENC = new TextEncoder();

const CORS_HEADERS = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "POST, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type"
};

export const MCP_TOOL_DEFINITIONS = [
  {
    name: "verify_local_sovereignty",
    description:
      "Verify local-first user sovereignty: zero third-party telemetry/ad beacons, no cloud identity lock-in, zero external CDN leaks, open data-export portability, signed reproducible updates, and Merkle build provenance (SOV-01..06).",
    inputSchema: {
      type: "object",
      properties: {
        bundle: { type: "object", description: "Local-first application sovereignty manifest JSON bundle" }
      },
      required: ["bundle"]
    }
  },
  {
    name: "verify_vault_kdf_aead",
    description:
      "Verify local encrypted vault security: OWASP PBKDF2-HMAC-SHA256 >=600k / Argon2id >=64MiB floors, >=16B random salt & AEAD nonce discipline, authenticated cipher modes, RFC 5869 HKDF-SHA256 domain separation, E2EE sync metadata privacy, and recovery key protection (VLT-01..06).",
    inputSchema: {
      type: "object",
      properties: {
        bundle: { type: "object", description: "Local encrypted vault KDF/HKDF/AEAD JSON bundle" }
      },
      required: ["bundle"]
    }
  },
  {
    name: "verify_selfhost_isolation",
    description:
      "Verify self-hosted container and reverse-proxy isolation: non-root & non-privileged containers, RFC 1918/4193/loopback DB port binding, TLS >=1.2 & strict CSP, RFC 7636 PKCE S256 verification, read-only rootfs/cap_drop, and memory/backup limits (HST-01..06).",
    inputSchema: {
      type: "object",
      properties: {
        bundle: { type: "object", description: "Self-hosted container, network binding & PKCE isolation JSON bundle" }
      },
      required: ["bundle"]
    }
  },
  {
    name: "audit_selfhost_config_source",
    description:
      "Comment-stripped polyglot static security auditor (Docker Compose, Dockerfile, JavaScript/TypeScript, Python, YAML) covering LHP-01..16 with optional OASIS SARIF 2.1.0 output.",
    inputSchema: {
      type: "object",
      properties: {
        source: { type: "string", description: "Self-hosted config, Dockerfile, Compose, JS/TS, or Python source" },
        filename: { type: "string", description: "Optional source filename (default: stack.config.js)" },
        sarif: { type: "boolean", description: "If true, return OASIS SARIF 2.1.0 document" }
      },
      required: ["source"]
    }
  },
  {
    name: "list_localhostproof_rules",
    description:
      "List all 34 deterministic LocalHostProof-MCP rules, RFC 5869/6070/7636 KDF/HKDF/PKCE verification constants, and synthetic calibration provenance metadata.",
    inputSchema: {
      type: "object",
      properties: {}
    }
  }
];

function jsonResponse(payload, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(payload), {
    status,
    headers: {
      ...CORS_HEADERS,
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store",
      ...extraHeaders
    }
  });
}

function rpcError(id, code, message, status = 200) {
  return jsonResponse({ jsonrpc: "2.0", id: id ?? null, error: { code, message } }, status);
}

function dispatchTool(name, args) {
  const a = args && typeof args === "object" ? args : {};
  if (name === "verify_local_sovereignty") {
    return verifyLocalSovereignty(a.bundle || a);
  }
  if (name === "verify_vault_kdf_aead") {
    return verifyVaultKdfAead(a.bundle || a);
  }
  if (name === "verify_selfhost_isolation") {
    return verifySelfHostIsolation(a.bundle || a);
  }
  if (name === "audit_selfhost_config_source") {
    const report = auditSelfHostConfigSource(String(a.source || ""), String(a.filename || "stack.config.js"));
    return a.sarif ? toSarif(report) : report;
  }
  if (name === "list_localhostproof_rules") {
    return getRulesCatalog();
  }
  throw new Error(`UNKNOWN_TOOL:${name}`);
}

export function onRequestOptions() {
  return new Response(null, { status: 204, headers: CORS_HEADERS });
}

export async function onRequestPost(context) {
  const req = context && context.request ? context.request : context;
  const rawCl = req && req.headers && typeof req.headers.get === "function" ? req.headers.get("content-length") : null;
  if (rawCl !== null && Number.isFinite(Number(rawCl)) && Number(rawCl) > MAX_BODY_BYTES) {
    return rpcError(null, -32600, "Payload Too Large (exceeds 64 KiB cap)", 413);
  }

  let bodyText = "";
  try {
    bodyText = await req.text();
  } catch (_err) {
    return rpcError(null, -32700, "Failed to read request body", 400);
  }

  if (UTF8_ENC.encode(bodyText).length > MAX_BODY_BYTES) {
    return rpcError(null, -32600, "Payload Too Large (exceeds 64 KiB cap)", 413);
  }

  let msg;
  try {
    msg = JSON.parse(bodyText);
  } catch (_err) {
    return rpcError(null, -32700, "Parse error: invalid JSON", 400);
  }

  if (!msg || typeof msg !== "object" || Array.isArray(msg) || msg.jsonrpc !== "2.0" || typeof msg.method !== "string") {
    return rpcError(msg && msg.id !== undefined ? msg.id : null, -32600, "Invalid JSON-RPC 2.0 request", 400);
  }

  const id = msg.id !== undefined ? msg.id : null;
  const method = msg.method;

  if (method === "initialize") {
    return jsonResponse({
      jsonrpc: "2.0",
      id,
      result: {
        protocolVersion: "2024-11-05",
        capabilities: { tools: {} },
        serverInfo: { name: "localhostproof-mcp", version: LOCALHOSTPROOF_VERSION }
      }
    });
  }

  if (method === "notifications/initialized" || method === "ping") {
    return jsonResponse({ jsonrpc: "2.0", id, result: {} });
  }

  if (method === "tools/list") {
    return jsonResponse({
      jsonrpc: "2.0",
      id,
      result: { tools: MCP_TOOL_DEFINITIONS }
    });
  }

  if (method === "tools/call") {
    const params = msg.params && typeof msg.params === "object" ? msg.params : {};
    const toolName = typeof params.name === "string" ? params.name : "";
    const toolArgs = params.arguments && typeof params.arguments === "object" ? params.arguments : {};
    try {
      const output = dispatchTool(toolName, toolArgs);
      return jsonResponse({
        jsonrpc: "2.0",
        id,
        result: {
          content: [{ type: "text", text: JSON.stringify(output, null, 2) }],
          structuredContent: output,
          isError: false
        }
      });
    } catch (err) {
      const errMsg = err && err.message ? err.message : "Tool execution failed";
      if (errMsg.startsWith("UNKNOWN_TOOL:")) {
        return rpcError(id, -32601, `Unknown tool: ${toolName}`, 200);
      }
      return rpcError(id, -32603, errMsg, 200);
    }
  }

  return rpcError(id, -32601, `Method not found: ${method}`, 200);
}
