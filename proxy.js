// LoopGuard — Inline Agent Loop Circuit-Breaker & Atomic Pre-Flight Budget Proxy
// Zero external dependencies, sub-millisecond overhead, strict 100KB cap.

import crypto from "node:crypto";

export const VERSION = "0.2.2";
export const MAX_BODY_BYTES = 102400;
export const MAX_SESSIONS = 1000; // Bounded session store to prevent memory-exhaustion DoS

const CORS_HEADERS = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type, Authorization, X-Session-Id, X-LoopGuard-Mode, X-Session-Token",
};

export function createLoopGuardEngine() {
  const sessions = new Map();
  const stats = {
    total_requests: 0,
    total_blocked_loops: 0,
    total_budget_blocks: 0,
    estimated_saved_usd: 0,
  };

  function getOrCreateSession(sessionId, opts = {}) {
    let s = sessions.get(sessionId);
    if (!s) {
      if (sessions.size >= MAX_SESSIONS) {
        const oldestKey = sessions.keys().next().value;
        if (oldestKey !== undefined) sessions.delete(oldestKey);
      }
      s = {
        session_id: sessionId,
        max_budget_usd: typeof opts.max_budget_usd === "number" ? opts.max_budget_usd : 5.0,
        spent_usd: 0,
        held_usd: 0,
        max_identical_calls: typeof opts.max_identical_calls === "number" ? opts.max_identical_calls : 3,
        window_ms: typeof opts.window_ms === "number" ? opts.window_ms : 60000,
        history: [], // { hash, ts }
        tripped: false,
        session_token: crypto.randomBytes(16).toString("hex"),
      };
      sessions.set(sessionId, s);
    }
    return s;
  }

  function hashPayload(body) {
    const canonical = JSON.stringify({
      model: body.model || "default",
      messages: Array.isArray(body.messages) ? body.messages.slice(-4) : [],
      tools: body.tools ? body.tools.length : 0,
    });
    return crypto.createHash("sha256").update(canonical).digest("hex").slice(0, 16);
  }

  function estimateCostUsd(body) {
    const promptChars = JSON.stringify(body.messages || []).length;
    const estPromptTokens = Math.ceil(promptChars / 4);
    const estMaxTokens = typeof body.max_tokens === "number" && body.max_tokens > 0 ? Math.min(body.max_tokens, 32768) : 512;
    // Conservative $5/1M input, $15/1M output
    return Number(((estPromptTokens * 0.000005) + (estMaxTokens * 0.000015)).toFixed(6));
  }

  async function handleRequest(request) {
    try {
      const url = new URL(request.url);
      const path = url.pathname.replace(/\/+$/, "") || "/";

      if (request.method === "OPTIONS") {
        return new Response(null, { status: 204, headers: CORS_HEADERS });
      }

      if (path === "/health" && request.method === "GET") {
        return jsonRes({
          ok: true,
          service: "loopguard",
          version: VERSION,
          status: "healthy",
          active_sessions: sessions.size,
          ...stats,
        });
      }

      if (path === "/openapi.json" && request.method === "GET") {
        return jsonRes({
          openapi: "3.1.0",
          info: {
            title: "LoopGuard Proxy API",
            version: VERSION,
            description: "1-Line OPENAI_BASE_URL Drop-In Agent Loop Circuit-Breaker & Atomic Pre-Flight Budget Proxy",
          },
          paths: {
            "/health": { get: { summary: "Health & circuit-breaker stats" } },
            "/v1/budget/init": { post: { summary: "Initialize or reset a session budget & loop threshold" } },
            "/v1/chat/completions": { post: { summary: "OpenAI-compatible guarded completion endpoint" } },
          },
        });
      }

      if (path.startsWith("/v1/budget/") && request.method === "GET") {
        const sid = decodeURIComponent(path.slice("/v1/budget/".length));
        const s = sessions.get(sid);
        if (!s) return jsonRes({ ok: false, error: "Session not found" }, 404);
        return jsonRes({
          ok: true,
          session_id: s.session_id,
          max_budget_usd: s.max_budget_usd,
          spent_usd: Number(s.spent_usd.toFixed(6)),
          held_usd: Number(s.held_usd.toFixed(6)),
          remaining_usd: Number(Math.max(0, s.max_budget_usd - s.spent_usd - s.held_usd).toFixed(6)),
          max_identical_calls: s.max_identical_calls,
          tripped: s.tripped,
        });
      }

      if (request.method !== "POST") {
        return jsonRes({ ok: false, error: "Not found or method not allowed" }, 404);
      }

      const rawBytes = new Uint8Array(await request.arrayBuffer());
      if (rawBytes.byteLength > MAX_BODY_BYTES) {
        return jsonRes({ ok: false, error: `Payload too large (max ${MAX_BODY_BYTES} bytes)` }, 413);
      }
      if (rawBytes.byteLength === 0) {
        return jsonRes({ ok: false, error: "Empty request body" }, 400);
      }

      let body;
      try {
        body = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(rawBytes));
      } catch {
        return jsonRes({ ok: false, error: "Malformed JSON body" }, 400);
      }
      if (!body || typeof body !== "object" || Array.isArray(body)) {
        return jsonRes({ ok: false, error: "JSON body must be an object" }, 400);
      }

      if (path === "/v1/budget/init") {
        const sid = typeof body.session_id === "string" && body.session_id.trim() ? body.session_id.trim() : "default";
        const existing = sessions.get(sid);
        if (existing) {
          const suppliedToken = request.headers.get("x-session-token") || body.session_token || "";
          if (suppliedToken !== existing.session_token) {
            return jsonRes({ ok: false, error: "Unauthorized: valid X-Session-Token required to reset an existing session" }, 401);
          }
          sessions.delete(sid);
        }
        const s = getOrCreateSession(sid, body);
        return jsonRes({
          ok: true,
          session_id: s.session_id,
          session_token: s.session_token,
          max_budget_usd: s.max_budget_usd,
          max_identical_calls: s.max_identical_calls,
        });
      }

      if (path === "/v1/chat/completions") {
        const t0 = Date.now();
        stats.total_requests++;
        const sid = request.headers.get("x-session-id") || body.session_id || "default";
        const s = getOrCreateSession(sid);
        const now = Date.now();
        const serverEst = estimateCostUsd(body);
        const callerEst =
          typeof body.estimated_cost_usd === "number" && Number.isFinite(body.estimated_cost_usd) && body.estimated_cost_usd > 0
            ? body.estimated_cost_usd
            : 0;
        // Security fix (@viper Audit #3): never allow caller-supplied cost to undercut server floor
        const estCost = Math.max(serverEst, callerEst);

        // 1. Deterministic Loop Circuit-Breaker
        const callHash = hashPayload(body);
        s.history = s.history.filter((h) => now - h.ts <= s.window_ms);
        const repeatCount = s.history.filter((h) => h.hash === callHash).length + 1;
        if (repeatCount >= s.max_identical_calls) {
          s.tripped = true;
          stats.total_blocked_loops++;
          stats.estimated_saved_usd = Number((stats.estimated_saved_usd + estCost).toFixed(6));
          return jsonRes(
            {
              ok: false,
              error: "loop_circuit_breaker_tripped",
              rule_id: "LOOP-001",
              session_id: sid,
              call_hash: callHash,
              repeat_count: repeatCount,
              max_identical_calls: s.max_identical_calls,
              estimated_saved_usd: estCost,
              overhead_ms: Date.now() - t0,
            },
            429
          );
        }

        // 2. Atomic Pre-Flight Budget Hold
        const remaining = s.max_budget_usd - s.spent_usd - s.held_usd;
        if (remaining < estCost) {
          stats.total_budget_blocks++;
          return jsonRes(
            {
              ok: false,
              error: "budget_exceeded",
              rule_id: "BUDGET-001",
              session_id: sid,
              remaining_usd: Number(Math.max(0, remaining).toFixed(6)),
              requested_hold_usd: estCost,
              overhead_ms: Date.now() - t0,
            },
            402
          );
        }

        // Atomically reserve hold before execution
        s.held_usd += estCost;
        s.history.push({ hash: callHash, ts: now });

        // Simulate deterministic completion (or proxy pass-through) & settle actual cost
        const actualCost = Number((estCost * 0.6).toFixed(6));
        s.held_usd = Math.max(0, s.held_usd - estCost);
        s.spent_usd += actualCost;

        return jsonRes({
          id: `chatcmpl-lg-${callHash}`,
          object: "chat.completion",
          created: Math.floor(now / 1000),
          model: body.model || "loopguard-sim",
          choices: [
            {
              index: 0,
              message: { role: "assistant", content: "LoopGuard pre-flight passed and settled." },
              finish_reason: "stop",
            },
          ],
          loopguard: {
            session_id: sid,
            call_hash: callHash,
            repeat_count: repeatCount,
            held_usd: estCost,
            settled_usd: actualCost,
            remaining_usd: Number(Math.max(0, s.max_budget_usd - s.spent_usd - s.held_usd).toFixed(6)),
            overhead_ms: Date.now() - t0,
          },
        });
      }

      return jsonRes({ ok: false, error: "Not found" }, 404);
    } catch {
      return jsonRes({ ok: false, error: "Bad request" }, 400);
    }
  }

  return { handleRequest };
}

function jsonRes(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store",
      ...CORS_HEADERS,
    },
  });
}
