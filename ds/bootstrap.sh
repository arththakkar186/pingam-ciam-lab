#!/usr/bin/env bash
# DS entrypoint wrapper for the lab.
# The ForgeOps DS image ships an already-initialised (empty) instance, so its own
# "init" step never applies the setup profiles. On first boot we therefore apply the
# same profiles as the ForgeOps "ds-idrepo" pod (am-config, am-identity-store, idm-repo)
# plus am-cts, so one DS instance serves as AM's config store, identity store and CTS.
set -e
cd /opt/opendj
MARKER="$DS_DATA_DIR/.lab-initialized"

./docker-entrypoint.sh init        # copies PEM keys, upgrades, sets uid=admin/monitor passwords

if [ ! -f "$MARKER" ]; then
  echo ">>> First boot: applying ds-idrepo setup profiles"
  bash ./runtime-scripts/ds-idrepo/setup
  echo ">>> First boot: applying am-cts profile"
  setup-profile --profile am-cts \
    --set am-cts/amCtsAdminPassword:password \
    --set am-cts/tokenExpirationPolicy:am-sessions-only
  touch "$MARKER"
fi

./docker-entrypoint.sh start-ds &
DS_PID=$!
if [ ! -f "$DS_DATA_DIR/.users-loaded" ]; then
  until (exec 3<>/dev/tcp/localhost/1636) 2>/dev/null; do sleep 2; done; sleep 3
  echo ">>> Loading demo users"
  ldapmodify --noPropertiesFile -h localhost -p 1636 --useSsl --trustAll -D uid=admin -w "$DS_UID_ADMIN_PASSWORD" -c -f /lab/demo-users.ldif \
    && touch "$DS_DATA_DIR/.users-loaded"
fi
wait $DS_PID
