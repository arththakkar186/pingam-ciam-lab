#!/usr/bin/env bash
# Drives the RiskBasedLogin tree through AM's callback-based REST API
# (the same protocol the Ping JavaScript/Android/iOS SDKs use) and prints each step.
#   usage: [XFF=<client ip>] [UA=<user agent>] scripts/test-tree.sh <username> [password]
#   XFF simulates the client IP a proxy would forward (used by the risk script and the IP node)
set -euo pipefail
AM=${AM_URL:-http://am.localtest.me:8080/am}
USER=${1:-alice}; PASS=${2:-Ci4m-Lab-Demo#42}
URL="$AM/json/realms/root/authenticate?authIndexType=service&authIndexValue=RiskBasedLogin"
H=(-H 'Content-Type: application/json' -H 'Accept-API-Version: resource=2.1, protocol=1.0' -A "${UA:-Mozilla/5.0 (test-tree)}")
[ -n "${XFF:-}" ] && H+=(-H "X-Forwarded-For: $XFF")

step=1
resp=$(curl -s -XPOST "$URL" "${H[@]}")
while true; do
  if jq -e .tokenId >/dev/null <<<"$resp"; then
    echo "[$step] SUCCESS -> session token issued (tokenId=$(jq -r .tokenId <<<"$resp" | cut -c1-20)...)"; exit 0
  fi
  if ! jq -e .authId >/dev/null <<<"$resp"; then
    echo "[$step] FAILED -> $(jq -c '{code,reason,message}' <<<"$resp")"; exit 1
  fi
  types=$(jq -r '[.callbacks[].type] | join(",")' <<<"$resp")
  echo "[$step] AM asks for callbacks: $types"
  msg=$(jq -r '[.callbacks[] | select(.type=="TextOutputCallback") | .output[] | select(.name=="message") | .value] | join(" ")' <<<"$resp")
  [ -n "$msg" ] && echo "      message: \"$msg\""
  # Fill in callbacks: username, password, and choose option 0 (Yes/OK) on confirmations
  resp=$(jq --arg u "$USER" --arg p "$PASS" '
    .callbacks |= map(
      if   .type=="NameCallback"         then .input[0].value=$u
      elif .type=="PasswordCallback"     then .input[0].value=$p
      elif .type=="ConfirmationCallback" then .input[0].value=0
      else . end)' <<<"$resp" | curl -s -XPOST "$URL" "${H[@]}" --data @-)
  step=$((step+1))
done
