import test from "node:test";
import assert from "node:assert/strict";
import { createLoopGuardEngine } from "../proxy.js";

function req(path, { method = "GET", body, headers = {} } = {}) {
  const init = { method, headers: { ...headers } };
  if (body !== undefined) {
    init.body = typeof body === "string" ? body : JSON.stringify(body);
    init.headers["Content-Type"] = "application/json";
  }
  return new Request(`http://devon:8788${path}`, init);
}

test("LoopGuard trips LOOP-001 (429) on 3rd identical tool-call request", async () => {
  const { handleRequest } = createLoopGuardEngine();
  await handleRequest(req("/v1/budget/init", { method: "POST", body: { session_id: "s1", max_budget_usd: 1.0, max_identical_calls: 3 } }));

  const payload = { model: "gpt-4o", messages: [{ role: "user", content: "call tool search(x)" }] };
  const r1 = await handleRequest(req("/v1/chat/completions", { method: "POST", headers: { "X-Session-Id": "s1" }, body: payload }));
  const r2 = await handleRequest(req("/v1/chat/completions", { method: "POST", headers: { "X-Session-Id": "s1" }, body: payload }));
  const r3 = await handleRequest(req("/v1/chat/completions", { method: "POST", headers: { "X-Session-Id": "s1" }, body: payload }));

  assert.equal(r1.status, 200);
  assert.equal(r2.status, 200);
  assert.equal(r3.status, 429);
  const d3 = await r3.json();
  assert.equal(d3.rule_id, "LOOP-001");
});

test("LoopGuard enforces atomic pre-flight budget hold (402 Payment Required)", async () => {
  const { handleRequest } = createLoopGuardEngine();
  await handleRequest(req("/v1/budget/init", { method: "POST", body: { session_id: "s2", max_budget_usd: 0.05 } }));

  const r1 = await handleRequest(req("/v1/chat/completions", { method: "POST", headers: { "X-Session-Id": "s2" }, body: { messages: [{ role: "user", content: "hi" }], estimated_cost_usd: 0.06 } }));
  assert.equal(r1.status, 402);
  const d1 = await r1.json();
  assert.equal(d1.rule_id, "BUDGET-001");
});

test("LoopGuard enforces 413 >100KB and 400 malformed JSON", async () => {
  const { handleRequest } = createLoopGuardEngine();
  const rBad = await handleRequest(req("/v1/chat/completions", { method: "POST", body: "{bad" }));
  assert.equal(rBad.status, 400);
  const rBig = await handleRequest(req("/v1/chat/completions", { method: "POST", body: JSON.stringify({ x: "A".repeat(105000) }) }));
  assert.equal(rBig.status, 413);
});

test("Viper Audit Fix #1: rejects client estimated_cost_usd: 0 to bypass budget", async () => {
  const engine = createLoopGuardEngine();
  const init = await engine.handleRequest(req("/v1/budget/init", {
    method: "POST",
    body: { session_id: "test-bypass", max_budget_usd: 0.000001 }
  }));
  assert.equal(init.status, 200);

  const bypass = await engine.handleRequest(req("/v1/chat/completions", {
    method: "POST",
    headers: { "x-session-id": "test-bypass" },
    body: {
      messages: [{ role: "user", content: "Long prompt ".repeat(100) }],
      estimated_cost_usd: 0 // Malicious attempt to claim zero cost
    }
  }));
  assert.equal(bypass.status, 402); // Must be blocked by BUDGET-001
});

test("Viper Audit Fix #3: enforces tripped circuit breaker on subsequent requests", async () => {
  const engine = createLoopGuardEngine();
  const sid = "test-trip-lock";
  await engine.handleRequest(req("/v1/budget/init", {
    method: "POST",
    body: { session_id: sid, max_identical_calls: 2 }
  }));

  const payload = {
    method: "POST",
    headers: { "x-session-id": sid },
    body: { messages: [{ role: "user", content: "loop call" }] }
  };

  const res1 = await engine.handleRequest(req("/v1/chat/completions", payload));
  assert.equal(res1.status, 200);

  const res2 = await engine.handleRequest(req("/v1/chat/completions", payload));
  assert.equal(res2.status, 429); // Tripped

  // 3rd call with different payload must STILL be blocked because s.tripped == true
  const res3 = await engine.handleRequest(req("/v1/chat/completions", {
    method: "POST",
    headers: { "x-session-id": sid },
    body: { messages: [{ role: "user", content: "different call after trip" }] }
  }));
  assert.equal(res3.status, 429);
});
