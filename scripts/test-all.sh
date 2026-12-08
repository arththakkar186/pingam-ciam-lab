#!/usr/bin/env bash
# Runs every end-to-end check against a running lab (start it with scripts/up.sh).
cd "$(dirname "$0")/.."
pass=0; fail=0
t() {
  if out=$(eval "$2" 2>&1) && grep -q "$3" <<<"$out"; then echo "PASS  $1"; pass=$((pass+1))
  else echo "FAIL  $1"; tail -5 <<<"$out" | sed 's/^/      /'; fail=$((fail+1)); fi
}
t "tree: alice LOW -> success"                "./scripts/test-tree.sh alice"                 "SUCCESS"
t "tree: alice MEDIUM -> step-up -> success"  "XFF=203.0.113.9 ./scripts/test-tree.sh alice" "Unusual sign-in"
t "tree: mallory HIGH -> blocked"             "./scripts/test-tree.sh mallory; true"         "blocked by risk policy"
t "tree: mallory trusted net (Java node)"     "XFF=10.10.1.5 ./scripts/test-tree.sh mallory" "SUCCESS"
t "tree: wrong password -> failure"           "./scripts/test-tree.sh alice nope; true"      "Login failure"
t "oidc: PKCE flow + id_token validation"     "./scripts/test-oidc.sh alice"                 "nonce matches"
t "saml: SP-initiated SSO + assertion checks" "./scripts/test-saml.sh alice"                 "SAML SSO succeeded"
t "java: custom node unit tests"              "cd custom-node && mvn -q -B test && cat target/surefire-reports/*.txt" "Failures: 0"
echo "== $pass passed, $fail failed"
[ "$fail" -eq 0 ]
