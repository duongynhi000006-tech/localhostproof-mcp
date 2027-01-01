// Pure Web-Standard Cloudflare Pages Function: Stateless Health Endpoint (/health)
// Strict Cloudflare Pages Workers edge purity, zero third-party dependencies.

import { LOCALHOSTPROOF_VERSION } from "../lib/lhp_engine.mjs";

const CORS_HEADERS = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type"
};

export function onRequestOptions() {
  return new Response(null, { status: 204, headers: CORS_HEADERS });
}

export function onRequestGet() {
  return new Response(
    JSON.stringify({
      ok: true,
      service: "localhostproof-mcp",
      version: LOCALHOSTPROOF_VERSION,
      license: "MIT",
      stateless: true,
      telemetry: false,
      rules_total: 34,
      tools_total: 5,
      endpoints: {
        health: "/health",
        mcp: "/mcp",
        server_card: "/.well-known/mcp/server-card.json"
      }
    }),
    {
      status: 200,
      headers: {
        ...CORS_HEADERS,
        "Content-Type": "application/json; charset=utf-8",
        "Cache-Control": "no-store"
      }
    }
  );
}
