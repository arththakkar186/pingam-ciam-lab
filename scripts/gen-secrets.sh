#!/usr/bin/env bash
# Generates the lab-only secrets that the ForgeOps AM/DS images expect at /var/run/secrets.
# NEVER use these in production: passwords are fixed and keys are self-signed.
set -euo pipefail
cd "$(dirname "$0")/.."
OUT=secrets
[ -f "$OUT/am/keystore.jceks" ] && { echo "secrets/ already exists - delete it to regenerate"; exit 0; }
mkdir -p $OUT/{am,amster,ds-ssl-keypair,ds-master-keypair,truststore}

STOREPASS=$(openssl rand -hex 12)
KEYPASS=$(openssl rand -hex 12)
printf %s "$STOREPASS" > $OUT/am/.storepass
printf %s "$KEYPASS"   > $OUT/am/.keypass
KS=$OUT/am/keystore.jceks
kt() { keytool -noprompt -storetype JCEKS -keystore $KS -storepass "$STOREPASS" -keypass "$KEYPASS" "$@" >/dev/null 2>&1; }

# Aliases referenced by AM's default-keystore secret mappings (cdk/config/.../keystoresecretstore)
for a in rsajwtsigningkey test selfserviceenctest; do
  kt -genkeypair -alias $a -keyalg RSA -keysize 2048 -validity 3650 -dname "CN=$a,O=PingAM Lab"
done
kt -genkeypair -alias es256test -keyalg EC -groupname secp256r1 -sigalg SHA256withECDSA -validity 3650 -dname "CN=es256test,O=PingAM Lab"
kt -genkeypair -alias es384test -keyalg EC -groupname secp384r1 -sigalg SHA384withECDSA -validity 3650 -dname "CN=es384test,O=PingAM Lab"
kt -genkeypair -alias es512test -keyalg EC -groupname secp521r1 -sigalg SHA512withECDSA -validity 3650 -dname "CN=es512test,O=PingAM Lab"
kt -genseckey  -alias hmacsigningtest -keyalg HmacSHA256 -keysize 256
kt -genseckey  -alias directenctest   -keyalg AES        -keysize 256

# Amster key (only needed if you later use Amster to import/export config)
ssh-keygen -q -t rsa -b 2048 -N "" -m PEM -f $OUT/amster/id_rsa
cp $OUT/amster/id_rsa.pub $OUT/amster/authorized_keys

# DS TLS + master key pair (PEM), signed by a throwaway lab CA
openssl req -x509 -newkey rsa:2048 -nodes -days 3650 -subj "/CN=PingAM Lab CA" \
  -keyout $OUT/ca.key -out $OUT/ca.crt 2>/dev/null
for k in ds-ssl-keypair ds-master-keypair; do
  openssl req -newkey rsa:2048 -nodes -subj "/CN=ds" -keyout $OUT/$k/tls.key -out $OUT/$k/tls.csr 2>/dev/null
  printf "subjectAltName=DNS:ds,DNS:localhost\n" > $OUT/$k/ext.cnf
  openssl x509 -req -in $OUT/$k/tls.csr -CA $OUT/ca.crt -CAkey $OUT/ca.key -CAcreateserial \
    -days 3650 -extfile $OUT/$k/ext.cnf -out $OUT/$k/tls.crt 2>/dev/null
  cp $OUT/ca.crt $OUT/$k/ca.crt; rm $OUT/$k/tls.csr $OUT/$k/ext.cnf
done
cp $OUT/ca.crt $OUT/truststore/ca.crt
# AM truststore = JDK public CAs + lab CA, so AM can talk LDAPS to DS
JDK_CACERTS="$(dirname "$(dirname "$(readlink -f "$(command -v keytool)")")")/lib/security/cacerts"
cp "$JDK_CACERTS" $OUT/am/truststore.jks && chmod u+w $OUT/am/truststore.jks
keytool -noprompt -importcert -alias pingam-lab-ca -file $OUT/ca.crt -keystore $OUT/am/truststore.jks -storepass changeit >/dev/null 2>&1
chmod -R a+rX $OUT
echo "Lab secrets written to ./$OUT"
