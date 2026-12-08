#!/usr/bin/env bash
# Builds the custom node .jar.
# PingAM's node API isn't on a public Maven repo, so we compile against the exact jars shipped
# inside the AM image we run (they're "provided" at runtime by AM itself):
#   1. copy them out of the image   2. install them into ~/.m2   3. mvn package
set -euo pipefail
cd "$(dirname "$0")"
AM_IMAGE=${AM_IMAGE:-us-docker.pkg.dev/forgeops-public/images/am:8.0.0}
LIB=/usr/local/tomcat/webapps/am/WEB-INF/lib
mkdir -p lib
CID=$(docker create "$AM_IMAGE")
trap 'docker rm -f "$CID" >/dev/null' EXIT

install_jar() {  # <jar-name-in-AM> <groupId> <artifactId> <version>
  docker cp -q "$CID:$LIB/$1" "lib/$3.jar"
  mvn -q install:install-file -Dfile="lib/$3.jar" -DgroupId="$2" -DartifactId="$3" -Dversion="$4" -Dpackaging=jar
}
install_jar auth-node-api-8.0.0.jar           org.forgerock.am auth-node-api           8.0.0
install_jar openam-annotations-8.0.0.jar      org.forgerock.am openam-annotations      8.0.0
install_jar openam-plugin-framework-8.0.0.jar org.forgerock.am openam-plugin-framework 8.0.0
install_jar guice-assistedinject-6.0.0.jar    com.google.inject.extensions guice-assistedinject 6.0.0
install_jar guice-6.0.0.jar                   com.google.inject guice 6.0.0
install_jar jakarta.inject-api-2.0.1.jar      jakarta.inject jakarta.inject-api 2.0.1
install_jar slf4j-api-2.0.16.jar              org.slf4j slf4j-api 2.0.16

mvn -q -B package
echo "Built: $(pwd)/target/ip-allowlist-node.jar"
