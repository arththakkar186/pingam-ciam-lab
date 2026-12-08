// Mock external risk-scoring service, called by the PingAM Scripted Decision node.
// Deliberately dependency-free (Node 22 built-ins only).
//
// POST /v1/risk   { "username": "alice", "clientIp": "203.0.113.9", "userAgent": "..." }
//   -> 200 { "score": 12, "level": "LOW", "reasons": [...] }
// Requires header  x-api-key: $RISK_API_KEY
const http = require("node:http");

const PORT = Number(process.env.PORT || 3001);
const API_KEY = process.env.RISK_API_KEY || "lab-risk-api-key";
const WATCHLIST = new Set((process.env.WATCHLIST || "mallory,eve").split(","));
const BAD_IP_PREFIXES = ["203.0.113.", "198.51.100."]; // RFC 5737 documentation ranges = "known bad"

function score({ username = "", clientIp = "", userAgent = "" }) {
  let score = 0;
  const reasons = [];
  if (WATCHLIST.has(username.toLowerCase())) { score += 70; reasons.push("USER_ON_WATCHLIST"); }
  if (BAD_IP_PREFIXES.some((p) => clientIp.startsWith(p))) { score += 50; reasons.push("IP_REPUTATION_BAD"); }
  if (/curl|python-requests|bot/i.test(userAgent)) { score += 20; reasons.push("AUTOMATION_USER_AGENT"); }
  score = Math.min(score, 100);
  const level = score >= 70 ? "HIGH" : score >= 30 ? "MEDIUM" : "LOW";
  return { score, level, reasons };
}

function send(res, status, body) {
  res.writeHead(status, { "content-type": "application/json" });
  res.end(JSON.stringify(body));
}

http.createServer((req, res) => {
  if (req.method === "GET" && req.url === "/health") return send(res, 200, { status: "UP" });
  if (req.method !== "POST" || req.url !== "/v1/risk") return send(res, 404, { error: "not_found" });
  if (req.headers["x-api-key"] !== API_KEY) return send(res, 401, { error: "invalid_api_key" });

  let raw = "";
  req.on("data", (c) => { raw += c; if (raw.length > 10_000) req.destroy(); });
  req.on("end", () => {
    let input;
    try { input = JSON.parse(raw || "{}"); } catch { return send(res, 400, { error: "invalid_json" }); }
    const result = score(input);
    console.log(JSON.stringify({ at: new Date().toISOString(), input, result }));
    send(res, 200, result);
  });
}).listen(PORT, () => console.log(`risk-api listening on :${PORT}`));

module.exports = { score };
