#!/usr/bin/env bash
# One-command bootstrap for the whole lab.
set -euo pipefail
cd "$(dirname "$0")/.."

[ -f secrets/am/keystore.jceks ] || ./scripts/gen-secrets.sh
[ -f custom-node/target/ip-allowlist-node.jar ] || ./custom-node/build.sh

echo "==> Starting DS, AM, the configurator and demo apps (first start takes ~3-4 minutes)"
docker compose up -d --build

wait_configurator() {
  while [ "$(docker inspect -f '{{.State.Running}}' pingam-lab-am-configurator-1 2>/dev/null)" != "false" ]; do sleep 5; done
  [ "$(docker inspect -f '{{.State.ExitCode}}' pingam-lab-am-configurator-1)" = 0 ] || {
    docker compose logs am-configurator | tail -20; echo "configurator failed"; exit 1; }
}
wait_configurator
if docker compose logs am-configurator 2>&1 | tail -5 | grep -q SAML_NEEDS_AM_RECREATE; then
  echo "==> Recreating AM once so it loads the SAML IdP endpoints from DS"
  docker compose up -d --force-recreate am am-configurator
  wait_configurator
fi
docker compose up -d oidc-app saml-sp

cat <<MSG

Lab is up:
  PingAM admin console   http://am.localtest.me:8080/am/ui-admin/   (amadmin / Passw0rd123)
  Login journey (XUI)    http://am.localtest.me:8080/am/XUI/?realm=/&service=RiskBasedLogin#login/
  OIDC + PKCE app        http://localhost:3000
  SAML SP app            http://localhost:3002
  Risk API               http://localhost:3001/health
  Demo users             alice / mallory   password: Ci4m-Lab-Demo#42

Headless tests: scripts/test-tree.sh alice | scripts/test-oidc.sh alice | scripts/test-saml.sh alice
MSG
