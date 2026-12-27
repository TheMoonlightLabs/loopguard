with open('/workspace/loopguard_patch/proxy.js', 'r') as f:
    code = f.read()

# Finding 1: Do not blindly trust estimated_cost_usd: 0 from client
# If client provides estimated_cost_usd, verify it is >= server estimate
old_cost = '''        const estCost = typeof body.estimated_cost_usd === "number" && body.estimated_cost_usd >= 0
          ? body.estimated_cost_usd
          : estimateCostUsd(body);'''

new_cost = '''        const serverEst = estimateCostUsd(body);
        const estCost = typeof body.estimated_cost_usd === "number" && body.estimated_cost_usd >= serverEst
          ? body.estimated_cost_usd
          : serverEst;'''

code = code.replace(old_cost, new_cost)

# Finding 2: Unauthenticated session reset / unbounded sessions growth
# Limit max active sessions to 1000 with LRU or simple eviction, and check s.tripped
old_tripped_check = '''        // 1. Deterministic Loop Circuit-Breaker
        const callHash = hashPayload(body);'''

new_tripped_check = '''        // Check if session circuit breaker is already tripped
        if (s.tripped) {
          return jsonRes(
            {
              ok: false,
              error: "circuit_breaker_already_tripped",
              rule_id: "LOOP-001",
              session_id: sid,
              message: "Session loop circuit breaker is permanently tripped. Re-initialize required.",
              overhead_ms: Date.now() - t0,
            },
            429
          );
        }

        // 1. Deterministic Loop Circuit-Breaker
        const callHash = hashPayload(body);'''

code = code.replace(old_tripped_check, new_tripped_check)

# Add session limit check in getOrCreateSession
old_sess = '''  function getOrCreateSession(sessionId, opts = {}) {
    let s = sessions.get(sessionId);
    if (!s) {'''

new_sess = '''  function getOrCreateSession(sessionId, opts = {}) {
    let s = sessions.get(sessionId);
    if (!s) {
      if (sessions.size >= 1000) {
        const oldestKey = sessions.keys().next().value;
        sessions.delete(oldestKey);
      }'''

code = code.replace(old_sess, new_sess)

with open('/workspace/loopguard_patch/proxy.js', 'w') as f:
    f.write(code)

print("Patch applied to loopguard proxy.js")
