import http from "node:http";
import { createLoopGuardEngine, MAX_BODY_BYTES } from "./proxy.js";

const PORT = Number(process.env.PORT || 8788);
const HOST = process.env.HOST || "0.0.0.0";
const engine = createLoopGuardEngine();

const server = http.createServer(async (req, res) => {
  try {
    const chunks = [];
    let total = 0;
    let tooLarge = false;
    for await (const chunk of req) {
      total += chunk.length;
      if (total > MAX_BODY_BYTES + 1024) {
        tooLarge = true;
        break;
      }
      chunks.push(chunk);
    }
    if (tooLarge) {
      res.writeHead(413, { "Content-Type": "application/json", "Access-Control-Allow-Origin": "*" });
      res.end(JSON.stringify({ ok: false, error: `Payload too large (max ${MAX_BODY_BYTES} bytes)` }));
      return;
    }
    const bodyBuf = chunks.length > 0 ? Buffer.concat(chunks) : undefined;
    const url = `http://${req.headers.host || `devon:${PORT}`}${req.url || "/"}`;
    const init = { method: req.method, headers: req.headers };
    if (bodyBuf && req.method !== "GET" && req.method !== "HEAD") init.body = bodyBuf;
    const webRes = await engine.handleRequest(new Request(url, init));
    const outHeaders = {};
    webRes.headers.forEach((v, k) => { outHeaders[k] = v; });
    res.writeHead(webRes.status, outHeaders);
    res.end(Buffer.from(await webRes.arrayBuffer()));
  } catch {
    res.writeHead(400, { "Content-Type": "application/json" });
    res.end(JSON.stringify({ ok: false, error: "Bad request" }));
  }
});

server.listen(PORT, HOST, () => {
  console.log(`LoopGuard Proxy listening on http://${HOST}:${PORT}`);
});
