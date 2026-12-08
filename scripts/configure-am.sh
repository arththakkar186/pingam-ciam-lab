#!/usr/bin/env bash
# Configuration as code: builds the lab's PingAM configuration via AM's REST API.
# Idempotent (every object is PUT with a fixed _id). Runs inside the am-configurator container; re-run via ./scripts/up.sh.
#
#   1. Scripted Decision node script  "Risk Check"    (next-gen JavaScript, calls risk-api)
#   2. Authentication tree            "RiskBasedLogin"
#   3. OAuth2/OIDC public client      "pkce-demo-app" (Authorization Code + PKCE)
#   4. OAuth2 provider: PKCE enforced, acr_values=RiskBasedLogin mapped to the tree
#   5. Realm default login tree       -> RiskBasedLogin (admin login stays on ldapService)
#   6. SAML 2.0: hosted IdP, remote SP "saml-demo-sp", circle of trust
set -euo pipefail
[ -f /.dockerenv ] || { echo "Run this inside Docker (./scripts/up.sh), not on the host."; exit 1; }
cd "$(dirname "$0")/.."

AM=${AM_URL:-http://am.localtest.me:8080/am}
REALM_PATH=${REALM_PATH:-realms/root}
ADMIN_PW=${AM_ADMIN_PASSWORD:-Passw0rd123}
B="$AM/json/$REALM_PATH"

say() { printf '\033[1;34m==>\033[0m %s\n' "$*"; }

# AM can report healthy a little before authentication is ready, so retry for ~2 minutes.
for i in $(seq 1 24); do
  TOKEN=$(curl -sf -XPOST "$AM/json/realms/root/authenticate" \
    -H 'Content-Type: application/json' -H 'Accept-API-Version: resource=2.0, protocol=1.0' \
    -H 'X-OpenAM-Username: amadmin' -H "X-OpenAM-Password: $ADMIN_PW" | jq -r .tokenId) || true
  [ -n "${TOKEN:-}" ] && [ "$TOKEN" != null ] && break
  sleep 5
done
[ -n "${TOKEN:-}" ] && [ "$TOKEN" != null ] || { echo "amadmin login failed"; exit 1; }

# put <url> <api-version> <json>
put() {
  local out code
  out=$(curl -s -w '\n%{http_code}' -XPUT "$1" -H "iPlanetDirectoryPro: $TOKEN" \
    -H 'Content-Type: application/json' -H "Accept-API-Version: $2" --data "$3")
  code=$(tail -n1 <<<"$out")
  if [[ "$code" != 2* ]]; then echo "PUT $1 -> HTTP $code"; sed '$d' <<<"$out" | head -c 800; echo; exit 1; fi
}

# ---------------------------------------------------------------------------
say "0. Base URL Source: http://am.localtest.me:8080 (the ForgeOps default assumes https on 443)"
put "$B/realm-config/services/baseurl" "resource=1.0" "$(jq -n --arg u "${AM%/am}" '{
  source:"FIXED_VALUE", fixedValue:$u, contextPath:"/am"}')"

# ---------------------------------------------------------------------------
say "1. Script: Risk Check (next-gen JavaScript)"
SCRIPT_ID=7a1c2f40-5b8e-4c3a-9d11-2f6e8a0b1c01
put "$B/scripts/$SCRIPT_ID" "resource=1.1" "$(jq -n --arg s "$(base64 < am/scripts/risk-check.js | tr -d '\n')" '{
  name: "Risk Check",
  description: "Calls the external risk API and routes low/medium/high/error",
  script: $s, language: "JAVASCRIPT",
  context: "AUTHENTICATION_TREE_DECISION_NODE", evaluatorVersion: "2.0"}')"

# ---------------------------------------------------------------------------
say "2. Tree: RiskBasedLogin"
N=$B/realm-config/authentication/authenticationtrees/nodes
USERNAME_ID=0b1c0001-0000-4000-8000-000000000001
PASSWORD_ID=0b1c0001-0000-4000-8000-000000000002
PAGE_ID=0b1c0001-0000-4000-8000-000000000003
DATASTORE_ID=0b1c0001-0000-4000-8000-000000000004
RISK_ID=0b1c0001-0000-4000-8000-000000000005
STEPUP_ID=0b1c0001-0000-4000-8000-000000000006
DENIED_ID=0b1c0001-0000-4000-8000-000000000007
IPALLOW_ID=0b1c0001-0000-4000-8000-000000000008
SUCCESS=70e691a5-1e33-4ac3-a356-e7b6d60d92e0   # built-in Success node
FAILURE=e301438c-0bd0-429c-ab0c-66126501069a   # built-in Failure node
V="resource=1.0"

put "$N/UsernameCollectorNode/$USERNAME_ID" $V '{}'
put "$N/PasswordCollectorNode/$PASSWORD_ID" $V '{}'
put "$N/PageNode/$PAGE_ID" $V "$(jq -n --arg u $USERNAME_ID --arg p $PASSWORD_ID '{
  nodes: [ {_id:$u, nodeType:"UsernameCollectorNode", displayName:"Username"},
           {_id:$p, nodeType:"PasswordCollectorNode", displayName:"Password"} ],
  pageHeader: {"en":"Sign in"}, pageDescription: {}}')"
put "$N/DataStoreDecisionNode/$DATASTORE_ID" $V '{}'
put "$N/ScriptedDecisionNode/$RISK_ID" $V "$(jq -n --arg s $SCRIPT_ID '{
  script:$s, outcomes:["low","medium","high","error"], inputs:["*"], outputs:["*"]}')"
# Medium risk: a confirmation step (stand-in for real MFA such as OATH/Push/WebAuthn)
put "$N/MessageNode/$STEPUP_ID" $V '{
  "message": {"en":"Unusual sign-in detected. Confirm this is you to continue."},
  "messageYes": {"en":"Yes, it is me"}, "messageNo": {"en":"No"}, "stateField": null}'
put "$N/MessageNode/$DENIED_ID" $V '{
  "message": {"en":"Sign-in blocked by risk policy. Contact the help desk."},
  "messageYes": {"en":"OK"}, "messageNo": {"en":"Cancel"}, "stateField": null}'

# Custom Java node (custom-node/): trusted-network bypass. Only used if the jar is deployed.
AFTER_DS=$RISK_ID
if curl -sf -XPOST "$N?_action=getAllTypes" -H "iPlanetDirectoryPro: $TOKEN" -H "Accept-API-Version: $V" \
     | jq -e '.result[] | select(._id=="IpAllowlistNode")' >/dev/null; then
  echo "    custom IpAllowlistNode found - adding trusted-network bypass"
  put "$N/IpAllowlistNode/$IPALLOW_ID" $V '{"allowedCidrs":["10.10.0.0/16"],"trustXForwardedFor":true}'
  AFTER_DS=$IPALLOW_ID
else
  echo "    custom IpAllowlistNode not deployed - skipping it"
fi

put "$B/realm-config/authentication/authenticationtrees/trees/RiskBasedLogin" $V "$(jq -n \
  --arg page $PAGE_ID --arg ds $DATASTORE_ID --arg risk $RISK_ID --arg stepup $STEPUP_ID \
  --arg denied $DENIED_ID --arg ok $SUCCESS --arg ko $FAILURE --arg ip $IPALLOW_ID --arg next $AFTER_DS '{
  description: "Username/password, then an external risk score decides allow / step-up / deny",
  entryNodeId: $page,
  nodes: ({
    ($page):   {nodeType:"PageNode", displayName:"Credentials", connections:{outcome:$ds}},
    ($ds):     {nodeType:"DataStoreDecisionNode", displayName:"Data Store Decision", connections:{"true":$next, "false":$ko}},
    ($risk):   {nodeType:"ScriptedDecisionNode", displayName:"Risk Check (external API)", connections:{low:$ok, medium:$stepup, high:$denied, error:$ko}},
    ($stepup): {nodeType:"MessageNode", displayName:"Step-up confirmation", connections:{"true":$ok, "false":$ko}},
    ($denied): {nodeType:"MessageNode", displayName:"Blocked message", connections:{"true":$ko, "false":$ko}}
  } + (if $next == $ip then
    {($ip): {nodeType:"IpAllowlistNode", displayName:"Trusted network? (custom Java node)", connections:{"true":$ok, "false":$risk}}}
  else {} end)),
  staticNodes: { startNode:{x:50,y:250}, ($ok):{x:1100,y:150}, ($ko):{x:1100,y:400} },
  enabled: true }')"

# ---------------------------------------------------------------------------
say "3. OAuth2 client: pkce-demo-app (public, auth code + PKCE)"
# Start from AM's own client template so every default (signing algs etc.) is present,
# then override only what this client needs.
TEMPLATE=$(curl -sf -XPOST "$B/realm-config/agents/OAuth2Client?_action=template" \
  -H "iPlanetDirectoryPro: $TOKEN" -H 'Accept-API-Version: resource=1.0')
curl -s -o /dev/null -XDELETE "$B/realm-config/agents/OAuth2Client/pkce-demo-app" \
  -H "iPlanetDirectoryPro: $TOKEN" -H 'Accept-API-Version: resource=1.0' || true
put "$B/realm-config/agents/OAuth2Client/pkce-demo-app" "resource=1.0" "$(jq '
  del(.coreUmaClientConfig) |
  .coreOAuth2ClientConfig.clientType      = "Public" |
  .coreOAuth2ClientConfig.redirectionUris = ["http://localhost:3000/callback"] |
  .coreOAuth2ClientConfig.scopes          = ["openid","profile","email"] |
  .coreOAuth2ClientConfig.defaultScopes   = ["openid"] |
  .coreOAuth2ClientConfig.status          = "Active" |
  .advancedOAuth2ClientConfig.grantTypes  = ["authorization_code","refresh_token"] |
  .advancedOAuth2ClientConfig.responseTypes = ["code"] |
  .advancedOAuth2ClientConfig.tokenEndpointAuthMethod = "none" |
  .advancedOAuth2ClientConfig.isConsentImplied = true |
  .coreOpenIDClientConfig.postLogoutRedirectUri = ["http://localhost:3000/"] |
  .signEncOAuth2ClientConfig.idTokenSignedResponseAlg = "RS256"' <<<"$TEMPLATE")"

# ---------------------------------------------------------------------------
say "4. OAuth2 provider: enforce PKCE, map acr RiskBasedLogin -> tree"
PROVIDER=$(curl -sf "$B/realm-config/services/oauth-oidc" -H "iPlanetDirectoryPro: $TOKEN" -H 'Accept-API-Version: resource=1.0')
put "$B/realm-config/services/oauth-oidc" "resource=1.0" "$(jq '
  del(._rev) |
  .advancedOAuth2Config.codeVerifierEnforced = "true" |
  .advancedOIDCConfig.loaMapping = {"RiskBasedLogin":"RiskBasedLogin"} |
  .advancedOIDCConfig.defaultACR = ["RiskBasedLogin"]' <<<"$PROVIDER")"

# ---------------------------------------------------------------------------
say "5. Realm default login journey -> RiskBasedLogin"
AUTHN=$(curl -sf "$B/realm-config/authentication" -H "iPlanetDirectoryPro: $TOKEN" -H 'Accept-API-Version: resource=1.0')
put "$B/realm-config/authentication" "resource=1.0" "$(jq 'del(._rev) | .core.orgConfig = "RiskBasedLogin"' <<<"$AUTHN")"

# ---------------------------------------------------------------------------
say "6. SAML 2.0: hosted IdP + remote SP + circle of trust"
IDP_ENTITY="${AM%/am}/am/saml2/idp"
SP_ENTITY=saml-demo-sp
SP_ACS=${SAML_SP_URL:-http://localhost:3002}/saml/acs
b64id() { printf %s "$1" | base64 | tr -d '\n=' | tr '+/' '-_'; }
SAML=$B/realm-config/saml2

DS_LDAP=${DS_LDAP_URL:-ldaps://ds:1636}
DS_PW=${DS_ADMIN_PASSWORD:-password}
IDP_DN="ou=$IDP_ENTITY,ou=default,ou=OrganizationConfig,ou=1.0,ou=sunFMSAML2MetadataService,ou=services,ou=am-config"
export LDAPTLS_REQCERT=never   # lab CA isn't in this container's trust store
idp_values() { ldapsearch -LLL -o ldif-wrap=no -H "$DS_LDAP" -D uid=admin -w "$DS_PW" -b "$IDP_DN" -s base sunKeyValue 2>/dev/null; }
idp_has_sso_in_ds() {
  idp_values | python3 -c 'import sys,base64
v=[base64.b64decode(l[13:].strip()).decode() for l in sys.stdin if l.startswith("sunKeyValue::")]
sys.exit(0 if any("SingleSignOnService" in x for x in v) else 1)'
}
exists() { curl -sf -o /dev/null "$1" -H "iPlanetDirectoryPro: $TOKEN" -H 'Accept-API-Version: resource=1.0'; }

# Hosted IdP. Created via REST; it signs with the secret-ID mapping
# am.default.applications.federation.entity.providers.saml2.idp.signing -> rsajwtsigningkey.
NEED_PATCH=false
if idp_has_sso_in_ds; then
  echo "    hosted IdP already configured - keeping it"
else
  NEED_PATCH=true
  for loc in hosted remote; do
    curl -s -o /dev/null -XDELETE "$SAML/$loc/$(b64id "$IDP_ENTITY")" -H "iPlanetDirectoryPro: $TOKEN" -H 'Accept-API-Version: resource=1.0' || true
  done
  curl -sf -XPOST "$SAML/hosted?_action=create" -H "iPlanetDirectoryPro: $TOKEN" -H 'Accept-API-Version: resource=1.0' \
    -H 'Content-Type: application/json' \
    -d "$(jq -n --arg e "$IDP_ENTITY" '{entityId:$e, identityProvider:{services:{metaAlias:"/idp"}}}')" >/dev/null
  # Attribute mapping: SAML attribute name <- LDAP attribute
  IDP=$(curl -sf "$SAML/hosted/$(b64id "$IDP_ENTITY")" -H "iPlanetDirectoryPro: $TOKEN" -H 'Accept-API-Version: resource=1.0')
  put "$SAML/hosted/$(b64id "$IDP_ENTITY")" "resource=1.0" "$(jq 'del(._rev) | del(.. | select(. == {})) |
    .identityProvider.assertionProcessing.attributeMapper.attributeMap = [
      {samlAttribute:"uid",  localAttribute:"uid"},
      {samlAttribute:"mail", localAttribute:"mail"},
      {samlAttribute:"cn",   localAttribute:"cn"} ]' <<<"$IDP")"
fi

# Remote SP from hand-written metadata (the SP serves equivalent metadata at /saml/metadata)
if ! exists "$SAML/remote/$(b64id "$SP_ENTITY")"; then
  SP_METADATA=$(cat <<XML
<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" entityID="$SP_ENTITY">
  <SPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol"
                   AuthnRequestsSigned="false" WantAssertionsSigned="true">
    <NameIDFormat>urn:oasis:names:tc:SAML:2.0:nameid-format:transient</NameIDFormat>
    <AssertionConsumerService index="1" isDefault="true"
        Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="$SP_ACS"/>
  </SPSSODescriptor>
</EntityDescriptor>
XML
)
  curl -sf -XPOST "$SAML/remote?_action=importEntity" -H "iPlanetDirectoryPro: $TOKEN" -H 'Accept-API-Version: resource=1.0' \
    -H 'Content-Type: application/json' \
    -d "$(jq -n --arg m "$(printf %s "$SP_METADATA" | base64 | tr -d '\n' | tr '+/' '-_' | tr -d '=')" '{standardMetadata:$m}')" >/dev/null
fi

# Circle of trust. Note: this rewrites the IdP entity from AM's in-memory copy, so it must
# run before the LDAP patch below, and is skipped once everything is in place.
if $NEED_PATCH || ! exists "$B/realm-config/federation/circlesoftrust/lab-cot"; then
  put "$B/realm-config/federation/circlesoftrust/lab-cot" "resource=1.0" "$(jq -n --arg i "$IDP_ENTITY" --arg s "$SP_ENTITY" '{
    status:"active", trustedProviders:[($i+"|saml2"), ($s+"|saml2")]}')"
fi

# AM 8's REST create leaves SingleSignOnService/SingleLogoutService out of the IdP's standard
# metadata (the admin console / Amster normally add them). The metadata is stored in the DS
# config store, so add the endpoints there directly over LDAPS.
if $NEED_PATCH; then
  idp_values > /tmp/idp.ldif
  python3 - "$AM" "$IDP_DN" /tmp/idp.ldif > /tmp/idp-mod.ldif <<'PY'
import base64, re, sys
am, dn, path = sys.argv[1:4]
vals = []
for line in open(path).read().splitlines():
    if line.startswith("sunKeyValue::"):
        vals.append(base64.b64decode(line.split("::", 1)[1].strip()).decode())
    elif line.startswith("sunKeyValue:"):
        vals.append(line.split(":", 1)[1].strip())
b = "urn:oasis:names:tc:SAML:2.0:bindings:"
endpoints = "".join([
    f'<SingleLogoutService Binding="{b}HTTP-Redirect" Location="{am}/IDPSloRedirect/metaAlias/idp" ResponseLocation="{am}/IDPSloRedirect/metaAlias/idp"/>',
    f'<SingleLogoutService Binding="{b}HTTP-POST" Location="{am}/IDPSloPOST/metaAlias/idp" ResponseLocation="{am}/IDPSloPOST/metaAlias/idp"/>',
    '<NameIDFormat>urn:oasis:names:tc:SAML:2.0:nameid-format:transient</NameIDFormat>',
    '<NameIDFormat>urn:oasis:names:tc:SAML:2.0:nameid-format:persistent</NameIDFormat>',
    f'<SingleSignOnService Binding="{b}HTTP-Redirect" Location="{am}/SSORedirect/metaAlias/idp"/>',
    f'<SingleSignOnService Binding="{b}HTTP-POST" Location="{am}/SSOPOST/metaAlias/idp"/>',
])
def add_endpoints(xml):
    # AM stores the descriptor either self-closing (<IDPSSODescriptor .../>) or with children
    xml = re.sub(r"<IDPSSODescriptor([^>]*?)\s*/>", r"<IDPSSODescriptor\1></IDPSSODescriptor>", xml, count=1)
    return xml.replace("</IDPSSODescriptor>", endpoints + "</IDPSSODescriptor>", 1)
out = [add_endpoints(v) if v.startswith("sun-fm-saml2-metadata=") and "SingleSignOnService" not in v else v
       for v in vals]
print(f"dn: {dn}\nchangetype: modify\nreplace: sunKeyValue")
for v in out:
    print("sunKeyValue:: " + base64.b64encode(v.encode()).decode())
PY
  ldapmodify -H "$DS_LDAP" -D uid=admin -w "$DS_PW" -f /tmp/idp-mod.ldif >/dev/null
fi

if curl -sf "$AM/saml2/jsp/exportmetadata.jsp?entityid=$IDP_ENTITY&realm=/" | grep -q SingleSignOnService; then
  echo "    IdP SSO endpoints active"
else
  # AM caches SAML metadata and doesn't reload this out-of-band change until it restarts.
  echo "    SAML_NEEDS_AM_RECREATE: run  docker compose up -d --force-recreate am am-configurator"
fi

say "Done. Try: $AM/XUI/?realm=/&service=RiskBasedLogin#login/   (alice / mallory, password Ci4m-Lab-Demo#42)"
