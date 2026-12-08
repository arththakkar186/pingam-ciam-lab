#!/usr/bin/env bash
# Headless SP-initiated SAML SSO test:
#   SP /saml/login -> 302 AM /SSORedirect?SAMLRequest=... (HTTP-Redirect binding)
#   -> AM returns an auto-submitting HTML form with SAMLResponse (HTTP-POST binding)
#   -> POST to SP /saml/acs, which validates the signed assertion.
set -euo pipefail
AM=${AM_URL:-http://am.localtest.me:8080/am}
SP=${SP_URL:-http://localhost:3002}
USER=${1:-alice}; PASS=${2:-Ci4m-Lab-Demo#42}
OUT=${OUT_DIR:-$(mktemp -d)}

REDIRECT=$(curl -s -o /dev/null -w '%{redirect_url}' "$SP/saml/login")
echo "1. SP -> 302 to IdP with deflated+base64 AuthnRequest:"
python3 - "$REDIRECT" <<'PY'
import sys, urllib.parse, base64, zlib
q = urllib.parse.parse_qs(urllib.parse.urlparse(sys.argv[1]).query)
print("   " + zlib.decompress(base64.b64decode(q["SAMLRequest"][0]), -15).decode()[:400] + "...")
PY
TOKEN=$(curl -s -XPOST "$AM/json/realms/root/authenticate?authIndexType=service&authIndexValue=RiskBasedLogin" \
  -H 'Content-Type: application/json' -H 'Accept-API-Version: resource=2.0, protocol=1.0' -A 'Mozilla/5.0' \
  -H "X-OpenAM-Username: $USER" -H "X-OpenAM-Password: $PASS" | jq -r '.tokenId // empty')
[ -n "$TOKEN" ] || { echo "2. Login through RiskBasedLogin FAILED for $USER"; exit 1; }
echo "2. User authenticated at the IdP through the RiskBasedLogin journey"
FORM=$(curl -s -H "Cookie: iPlanetDirectoryPro=$TOKEN" "$REDIRECT")
# The form value is HTML-escaped base64 (AM inserts &#13;&#10; line breaks), so unescape it properly
SAMLRESPONSE=$(python3 -c '
import html, re, sys
m = re.search(r"name=\"SAMLResponse\"\s+value=\"([^\"]*)\"", sys.stdin.read())
print(re.sub(r"\s+", "", html.unescape(m.group(1))) if m else "")' <<<"$FORM")
[ -n "$SAMLRESPONSE" ] || { echo "IdP did not return a SAMLResponse:"; echo "$FORM" | head -20; exit 1; }
echo "$SAMLRESPONSE" | base64 -d > "$OUT/saml-response.xml" 2>/dev/null || true
echo "3. IdP returned an auto-POST form with SAMLResponse ($(wc -c < "$OUT/saml-response.xml" | tr -d ' ') bytes of XML, saved to $OUT/saml-response.xml)"
RESULT=$(curl -s -XPOST "$SP/saml/acs" --data-urlencode "SAMLResponse=$SAMLRESPONSE" --data-urlencode "RelayState=/")
echo "4. SP /saml/acs:"
sed 's/<[^>]*>/ /g; s/&quot;/"/g' <<<"$RESULT" | grep -E "succeeded|rejected|NameID|uid|mail|cn |✔" | grep -v "^\s*<" | sed 's/^ */   /' | head -16
