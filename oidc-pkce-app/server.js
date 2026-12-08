// Minimal OIDC Relying Party implementing Authorization Code + PKCE (RFC 7636) by hand,
// with no OAuth library, so every redirect, parameter and token check is visible.
// Every step is recorded and shown on the result page as a "protocol trace".
const http = require("node:http");
const crypto = require("node:crypto");

const PORT = Number(process.env.PORT || 3000);
const ISSUER = process.env.ISSUER || "http://am.localtest.me:8080/am/oauth2";
const CLIENT_ID = process.env.CLIENT_ID || "pkce-demo-app";
const REDIRECT_URI = process.env.REDIRECT_URI || "http://localhost:3000/callback";
const AUTH_TREE = process.env.AUTH_TREE || ""; // optional: force a specific AM journey
const SCOPE = "openid profile email";

const b64url = (buf) => Buffer.from(buf).toString("base64url");
const pending = new Map(); // state -> { verifier, nonce, createdAt, trace }

let discovery;
async function getDiscovery() {
  if (!discovery) {
    const r = await fetch(`${ISSUER}/.well-known/openid-configuration`);
    if (!r.ok) throw new Error(`discovery failed: HTTP ${r.status}`);
    discovery = await r.json();
  }
  return discovery;
}

// --- ID token validation (OIDC Core 3.1.3.7) --------------------------------
async function validateIdToken(idToken, expectedNonce) {
  const [h, p, s] = idToken.split(".");
  const header = JSON.parse(Buffer.from(h, "base64url"));
  const claims = JSON.parse(Buffer.from(p, "base64url"));
  const checks = [];

  const { jwks_uri } = await getDiscovery();
  const { keys } = await (await fetch(jwks_uri)).json();
  const jwk = keys.find((k) => k.kid === header.kid);
  if (!jwk) throw new Error(`no JWK with kid ${header.kid}`);
  const alg = { RS256: "sha256", ES256: "sha256", PS256: "sha256" }[header.alg];
  if (!alg) throw new Error(`unexpected alg ${header.alg}`);
  const key = crypto.createPublicKey({ key: jwk, format: "jwk" });
  const opts = header.alg.startsWith("ES") ? { key, dsaEncoding: "ieee-p1363" }
             : header.alg.startsWith("PS") ? { key, padding: crypto.constants.RSA_PKCS1_PSS_PADDING }
             : key;
  const sigOk = crypto.verify(alg, Buffer.from(`${h}.${p}`), opts, Buffer.from(s, "base64url"));
  checks.push([`signature (${header.alg}, kid=${header.kid}) verified against jwks_uri`, sigOk]);

  const now = Math.floor(Date.now() / 1000);
  checks.push([`iss === ${ISSUER}`, claims.iss === ISSUER]);
  checks.push([`aud contains ${CLIENT_ID}`, [].concat(claims.aud).includes(CLIENT_ID)]);
  checks.push([`exp (${claims.exp}) > now (${now})`, claims.exp > now]);
  checks.push([`iat not in the future`, claims.iat <= now + 60]);
  checks.push([`nonce matches the one sent in /authorize`, claims.nonce === expectedNonce]);
  if (checks.some(([, ok]) => !ok)) {
    const failed = checks.filter(([, ok]) => !ok).map(([n]) => n).join("; ");
    throw Object.assign(new Error(`id_token validation failed: ${failed}`), { checks });
  }
  return { header, claims, checks };
}

// --- HTML helpers -----------------------------------------------------------
const esc = (s) => String(s).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const page = (title, body) => `<!doctype html><html><head><meta charset="utf-8"><title>${esc(title)}</title>
<meta name="viewport" content="width=device-width,initial-scale=1">
<style>
 body{font:15px/1.5 system-ui,sans-serif;max-width:980px;margin:2rem auto;padding:0 16px;color:#1d2433;background:#fafbfc}
 h1{font-size:1.5rem} h2{font-size:1.1rem;margin-top:2rem;border-bottom:1px solid #dde;padding-bottom:.3rem}
 pre{background:#0f172a;color:#e2e8f0;padding:12px;border-radius:6px;overflow:auto;font-size:12.5px;white-space:pre-wrap;word-break:break-all}
 .step{border-left:3px solid #3b6fd8;padding-left:12px;margin:1rem 0} .ok{color:#137333} .bad{color:#b3261e}
 a.btn{display:inline-block;background:#3b6fd8;color:#fff;padding:.6rem 1rem;border-radius:6px;text-decoration:none}
 code{background:#eef1f6;padding:1px 4px;border-radius:3px}
</style></head><body>${body}</body></html>`;

function renderTrace(trace) {
  return trace.map((t, i) => `<div class="step"><strong>${i + 1}. ${esc(t.title)}</strong>
    ${t.note ? `<div>${esc(t.note)}</div>` : ""}<pre>${esc(t.detail)}</pre></div>`).join("");
}

const redact = (tok) => (tok ? `${tok.slice(0, 24)}…(${tok.length} chars)` : tok);

// --- Routes -----------------------------------------------------------------
async function handle(req, res) {
  const url = new URL(req.url, `http://${req.headers.host}`);

  if (url.pathname === "/") {
    res.writeHead(200, { "content-type": "text/html" });
    return res.end(page("OIDC PKCE demo", `<h1>OIDC Authorization Code + PKCE demo</h1>
      <p>Relying party: <code>${esc(CLIENT_ID)}</code> (public client, no secret) &middot; OpenID Provider: <code>${esc(ISSUER)}</code></p>
      <p><a class="btn" href="/login">Sign in with PingAM</a></p>
      <p>Demo users: <code>alice</code> (low risk) and <code>mallory</code> (on the risk API watch list).</p>`));
  }

  if (url.pathname === "/login") {
    const d = await getDiscovery();
    // 1. PKCE: high-entropy verifier, S256 challenge
    const verifier = b64url(crypto.randomBytes(32));
    const challenge = b64url(crypto.createHash("sha256").update(verifier).digest());
    const state = b64url(crypto.randomBytes(16)); // CSRF protection for the redirect
    const nonce = b64url(crypto.randomBytes(16)); // binds the id_token to this login (replay protection)

    const authz = new URL(d.authorization_endpoint);
    authz.search = new URLSearchParams({
      response_type: "code", client_id: CLIENT_ID, redirect_uri: REDIRECT_URI, scope: SCOPE,
      state, nonce, code_challenge: challenge, code_challenge_method: "S256",
      ...(AUTH_TREE ? { acr_values: AUTH_TREE } : {}),
    }).toString();
    const trace = [
      { title: "Discovery", note: "GET /.well-known/openid-configuration", detail: JSON.stringify({
          authorization_endpoint: d.authorization_endpoint, token_endpoint: d.token_endpoint,
          jwks_uri: d.jwks_uri, userinfo_endpoint: d.userinfo_endpoint }, null, 2) },
      { title: "PKCE pair generated (verifier stays on the server)",
        detail: `code_verifier  = ${verifier}\ncode_challenge = BASE64URL(SHA256(code_verifier)) = ${challenge}` },
      { title: "302 redirect from the browser to /authorize", note: "Only the challenge goes over the front channel, never the verifier.",
        detail: `HTTP/1.1 302 Found\nLocation: ${authz}` },
    ];
    pending.set(state, { verifier, nonce, createdAt: Date.now(), trace });
    res.writeHead(302, { location: authz.toString() });
    return res.end();
  }

  if (url.pathname === "/callback") {
    const state = url.searchParams.get("state");
    const ctx = pending.get(state);
    pending.delete(state); // one-time use
    if (!ctx || Date.now() - ctx.createdAt > 10 * 60_000) {
      res.writeHead(400, { "content-type": "text/html" });
      return res.end(page("Error", `<h1 class="bad">Unknown or expired state</h1><p>Possible CSRF, replay or a stale tab. <a href="/">Start again</a></p>`));
    }
    const { trace } = ctx;
    if (url.searchParams.get("error")) {
      trace.push({ title: "Error returned to redirect_uri", detail: url.search });
      res.writeHead(200, { "content-type": "text/html" });
      return res.end(page("Login failed", `<h1 class="bad">Login failed</h1>${renderTrace(trace)}`));
    }
    const code = url.searchParams.get("code");
    trace.push({ title: "AM redirects back to redirect_uri with code + state",
      note: "state matched the value stored before the redirect, so this isn't a CSRF attempt.",
      detail: `GET ${REDIRECT_URI}?code=${redact(code)}&state=${state}&iss=${url.searchParams.get("iss") || ""}` });

    const d = await getDiscovery();
    const form = new URLSearchParams({ grant_type: "authorization_code", code, redirect_uri: REDIRECT_URI,
      client_id: CLIENT_ID, code_verifier: ctx.verifier });
    const tokenRes = await fetch(d.token_endpoint, { method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded", accept: "application/json" }, body: form });
    const tokens = await tokenRes.json();
    trace.push({ title: "Back-channel POST to /access_token (server to server)",
      note: "AM recomputes SHA256(code_verifier) and compares it to the stored code_challenge.",
      detail: `POST ${d.token_endpoint}\nContent-Type: application/x-www-form-urlencoded\n\n${form.toString().replace(code, redact(code))}\n\n→ HTTP ${tokenRes.status}\n${JSON.stringify({ ...tokens,
        access_token: redact(tokens.access_token), refresh_token: redact(tokens.refresh_token), id_token: redact(tokens.id_token) }, null, 2)}` });
    if (!tokenRes.ok) {
      res.writeHead(200, { "content-type": "text/html" });
      return res.end(page("Token error", `<h1 class="bad">Token exchange failed</h1>${renderTrace(trace)}`));
    }

    let idt;
    try {
      idt = await validateIdToken(tokens.id_token, ctx.nonce);
    } catch (e) {
      trace.push({ title: "id_token validation FAILED", detail: e.message });
      res.writeHead(200, { "content-type": "text/html" });
      return res.end(page("Invalid token", `<h1 class="bad">id_token rejected</h1>${renderTrace(trace)}`));
    }
    trace.push({ title: "id_token validated locally",
      detail: idt.checks.map(([n, ok]) => `${ok ? "✔" : "✘"} ${n}`).join("\n") + `\n\nheader: ${JSON.stringify(idt.header)}` });

    const ui = await fetch(d.userinfo_endpoint, { headers: { authorization: `Bearer ${tokens.access_token}` } });
    const userinfo = await ui.json();
    trace.push({ title: "GET /userinfo with the access token as a Bearer token", detail: `→ HTTP ${ui.status}\n${JSON.stringify(userinfo, null, 2)}` });

    res.writeHead(200, { "content-type": "text/html" });
    return res.end(page("Signed in", `<h1 class="ok">Signed in as ${esc(userinfo.sub || idt.claims.sub)}</h1>
      <h2>ID token claims</h2><pre>${esc(JSON.stringify(idt.claims, null, 2))}</pre>
      <h2>Protocol trace</h2>${renderTrace(trace)}<p><a href="/">Home</a></p>`));
  }

  res.writeHead(404); res.end("not found");
}

http.createServer((req, res) => handle(req, res).catch((e) => {
  console.error(e);
  res.writeHead(500, { "content-type": "text/plain" }); res.end(`Error: ${e.message}`);
})).listen(PORT, () => console.log(`oidc-pkce-app on :${PORT} (issuer ${ISSUER})`));
