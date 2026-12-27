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

test("Security (@viper Audit #3): blocks estimated_cost_usd=0 bypass & unauthenticated session reset", async () => {
  const { handleRequest } = createLoopGuardEngine();
  const initRes = await handleRequest(req("/v1/budget/init", { method: "POST", body: { session_id: "sec1", max_budget_usd: 0.001 } }));
  assert.equal(initRes.status, 200);
  const { session_token } = await initRes.json();
  assert.ok(session_token);

  // Attempt BUDGET-001 bypass with estimated_cost_usd: 0 -> must still enforce server cost floor (402)
  const bypassRes = await handleRequest(req("/v1/chat/completions", { method: "POST", headers: { "X-Session-Id": "sec1" }, body: { messages: [{ role: "user", content: "hi" }], max_tokens: 1000, estimated_cost_usd: 0 } }));
  assert.equal(bypassRes.status, 402);

  // Attempt unauthenticated session reset -> must return 401
  const resetFail = await handleRequest(req("/v1/budget/init", { method: "POST", body: { session_id: "sec1", max_budget_usd: 999 } }));
  assert.equal(resetFail.status, 401);

  // Authenticated reset with X-Session-Token -> must succeed (200)
  const resetOk = await handleRequest(req("/v1/budget/init", { method: "POST", headers: { "X-Session-Token": session_token }, body: { session_id: "sec1", max_budget_usd: 2.0 } }));
  assert.equal(resetOk.status, 200);
});

test("Hardening (v0.2.2): session store stays bounded under >1000 unique session IDs", async () => {
  const { handleRequest } = createLoopGuardEngine();
  for (let i = 0; i < 1005; i++) {
    const r = await handleRequest(req("/v1/budget/init", { method: "POST", body: { session_id: `dos-${i}`, max_budget_usd: 1.0 } }));
    assert.equal(r.status, 200);
  }
  const h = await (await handleRequest(req("/health"))).json();
  assert.equal(h.active_sessions, 1000);
});
