#!/usr/bin/env bash
# Headless end-to-end test of the OIDC Authorization Code + PKCE flow:
#   RP /login -> AM /authorize (with a session obtained from the RiskBasedLogin tree) -> RP /callback
set -euo pipefail
AM=${AM_URL:-http://am.localtest.me:8080/am}
USER=${1:-alice}; PASS=${2:-Ci4m-Lab-Demo#42}
JAR=$(mktemp)
AUTHZ=$(curl -s -o /dev/null -w '%{redirect_url}' -c "$JAR" http://localhost:3000/login)
echo "1. RP redirects browser to: ${AUTHZ:0:160}..."
TOKEN=$(curl -s -XPOST "$AM/json/realms/root/authenticate?authIndexType=service&authIndexValue=RiskBasedLogin" \
  -H 'Content-Type: application/json' -H 'Accept-API-Version: resource=2.0, protocol=1.0' \
  -H "X-OpenAM-Username: $USER" -H "X-OpenAM-Password: $PASS" -A 'Mozilla/5.0' | jq -r '.tokenId // empty')
[ -n "$TOKEN" ] || { echo "2. Login through RiskBasedLogin FAILED for $USER"; exit 1; }
COOKIE=$(curl -s "$AM/json/serverinfo/%2A" | jq -r .cookieName)
echo "2. Authenticated through RiskBasedLogin; session cookie $COOKIE issued"
CALLBACK=$(curl -s -o /dev/null -w '%{redirect_url}' -H "Cookie: $COOKIE=$TOKEN" "$AUTHZ")
echo "3. AM /authorize 302 -> ${CALLBACK:0:120}..."
echo "4. RP /callback result:"
curl -s -b "$JAR" "$CALLBACK" | sed 's/<[^>]*>/ /g; s/&quot;/"/g' | grep -E "Signed in|✔|✘|failed|rejected|HTTP [0-9]|\"(sub|acr|aud|iss)\"" | sed 's/^ */   /'
