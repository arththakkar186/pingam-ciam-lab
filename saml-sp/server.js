// SAML 2.0 Service Provider for the PingAM lab.
// SP-initiated SSO: AuthnRequest over HTTP-Redirect, signed Response/Assertion over HTTP-POST.
// Signature, Audience, Conditions, Destination and InResponseTo are validated by node-saml;
// the page shows the decoded XML so you can walk through a real assertion.
const http = require("node:http");
const { SAML } = require("@node-saml/node-saml");

const PORT = Number(process.env.PORT || 3002);
const BASE_URL = process.env.BASE_URL || `http://localhost:${PORT}`;
const SP_ENTITY_ID = process.env.SP_ENTITY_ID || "saml-demo-sp";
const IDP_ENTITY_ID = process.env.IDP_ENTITY_ID || "http://am.localtest.me:8080/am/saml2/idp";
const IDP_SSO_URL = process.env.IDP_SSO_URL || "http://am.localtest.me:8080/am/SSORedirect/metaAlias/idp";
const IDP_METADATA_URL = process.env.IDP_METADATA_URL ||
  `http://am.localtest.me:8080/am/saml2/jsp/exportmetadata.jsp?entityid=${encodeURIComponent(IDP_ENTITY_ID)}&realm=/`;

// Fetch the IdP signing certificate from AM's metadata (lazily, so the SP can start before AM).
let idpCertCache;
async function idpSigningCert() {
  if (!idpCertCache) {
    const xml = await (await fetch(IDP_METADATA_URL)).text();
    const m = xml.match(/<KeyDescriptor use="signing">[\s\S]*?<ds:X509Certificate>([\s\S]*?)<\/ds:X509Certificate>/);
    if (!m) throw new Error("no signing certificate in IdP metadata");
    idpCertCache = m[1].replace(/\s+/g, "");
  }
  return idpCertCache;
}

const saml = new SAML({
  issuer: SP_ENTITY_ID,
  callbackUrl: `${BASE_URL}/saml/acs`,
  entryPoint: IDP_SSO_URL,
  idpIssuer: IDP_ENTITY_ID,
  audience: SP_ENTITY_ID,
  idpCert: (cb) => idpSigningCert().then((c) => cb(null, c), cb),
  identifierFormat: "urn:oasis:names:tc:SAML:2.0:nameid-format:transient",
  wantAssertionsSigned: true,
  wantAuthnResponseSigned: false,
  validateInResponseTo: "always",      // reject unsolicited or replayed responses
  requestIdExpirationPeriodMs: 5 * 60_000,
  acceptedClockSkewMs: 5_000,
  disableRequestedAuthnContext: true,
});

const esc = (s) => String(s).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const prettyXml = (xml) => xml.replace(/>\s*</g, ">\n<").split("\n").reduce((acc, line) => {
  if (/^<\//.test(line)) acc.depth--;
  acc.out.push("  ".repeat(Math.max(acc.depth, 0)) + line);
  if (/^<[^!?/][^>]*[^/]>$/.test(line) && !/<\/[^>]+>$/.test(line)) acc.depth++;
  return acc;
}, { depth: 0, out: [] }).out.join("\n");
const page = (title, body) => `<!doctype html><html><head><meta charset="utf-8"><title>${esc(title)}</title>
<meta name="viewport" content="width=device-width,initial-scale=1">
<style>
 body{font:15px/1.5 system-ui,sans-serif;max-width:980px;margin:2rem auto;padding:0 16px;color:#1d2433;background:#fafbfc}
 pre{background:#0f172a;color:#e2e8f0;padding:12px;border-radius:6px;overflow:auto;font-size:12px;white-space:pre-wrap;word-break:break-all}
 a.btn{display:inline-block;background:#7a3bd8;color:#fff;padding:.6rem 1rem;border-radius:6px;text-decoration:none}
 table{border-collapse:collapse} td{border:1px solid #dde;padding:4px 8px;vertical-align:top} .ok{color:#137333} .bad{color:#b3261e}
 li{margin:.2rem 0}
</style></head><body>${body}</body></html>`;

function readBody(req) {
  return new Promise((resolve, reject) => {
    let raw = "";
    req.on("data", (c) => { raw += c; if (raw.length > 1_000_000) req.destroy(); });
    req.on("end", () => resolve(Object.fromEntries(new URLSearchParams(raw))));
    req.on("error", reject);
  });
}

async function handle(req, res) {
  const url = new URL(req.url, BASE_URL);

  if (url.pathname === "/") {
    res.writeHead(200, { "content-type": "text/html" });
    return res.end(page("SAML SP demo", `<h1>SAML 2.0 SP demo</h1>
      <p>SP entityID <code>${esc(SP_ENTITY_ID)}</code> &middot; IdP <code>${esc(IDP_ENTITY_ID)}</code></p>
      <p><a class="btn" href="/saml/login">Sign in with PingAM (SAML)</a></p>
      <p><a href="/saml/metadata">SP metadata</a></p>`));
  }

  if (url.pathname === "/saml/metadata") {
    res.writeHead(200, { "content-type": "application/samlmetadata+xml" });
    return res.end(saml.generateServiceProviderMetadata(null, null));
  }

  if (url.pathname === "/saml/login") {
    // Builds an AuthnRequest, deflates + base64-encodes it and redirects (HTTP-Redirect binding).
    const location = await saml.getAuthorizeUrlAsync("/", undefined, {});
    res.writeHead(302, { location });
    return res.end();
  }

  if (url.pathname === "/saml/acs" && req.method === "POST") {
    const body = await readBody(req);
    const xml = Buffer.from(body.SAMLResponse || "", "base64").toString("utf8");
    try {
      const { profile } = await saml.validatePostResponseAsync(body);
      const attrs = Object.entries(profile.attributes || {})
        .map(([k, v]) => `<tr><td>${esc(k)}</td><td>${esc([].concat(v).join(", "))}</td></tr>`).join("");
      res.writeHead(200, { "content-type": "text/html" });
      return res.end(page("SAML signed in", `<h1 class="ok">SAML SSO succeeded</h1>
        <table><tr><td>NameID</td><td>${esc(profile.nameID)}</td></tr>
        <tr><td>NameID format</td><td>${esc(profile.nameIDFormat)}</td></tr>
        <tr><td>Issuer</td><td>${esc(profile.issuer)}</td></tr>
        <tr><td>SessionIndex</td><td>${esc(profile.sessionIndex)}</td></tr>${attrs}</table>
        <h2>Checks performed by the SP</h2><ul class="ok">
          <li>✔ XML signature over the Assertion verified with the IdP signing certificate from metadata</li>
          <li>✔ Issuer is ${esc(IDP_ENTITY_ID)}</li>
          <li>✔ AudienceRestriction contains ${esc(SP_ENTITY_ID)}</li>
          <li>✔ Conditions NotBefore / NotOnOrAfter and SubjectConfirmationData NotOnOrAfter are valid</li>
          <li>✔ InResponseTo matches an AuthnRequest this SP sent (and can't be replayed)</li>
          <li>✔ Destination / Recipient is this ACS URL</li></ul>
        <h2>Decoded SAMLResponse</h2><pre>${esc(prettyXml(xml))}</pre><p><a href="/">Home</a></p>`));
    } catch (e) {
      res.writeHead(401, { "content-type": "text/html" });
      return res.end(page("SAML error", `<h1 class="bad">SAML response rejected</h1><pre>${esc(e.message)}</pre>
        <h2>Decoded SAMLResponse</h2><pre>${esc(prettyXml(xml))}</pre>`));
    }
  }

  res.writeHead(404); res.end("not found");
}

http.createServer((req, res) => handle(req, res).catch((e) => {
  console.error(e);
  res.writeHead(500, { "content-type": "text/plain" }); res.end(`Error: ${e.message}`);
})).listen(PORT, () => console.log(`saml-sp on :${PORT} (entityID ${SP_ENTITY_ID})`));
