# PingAM CIAM Lab

A self-contained customer identity and access management (CIAM) lab on **PingAM 8 + PingDS 8**, running locally in Docker. It shows:

| Capability | Where |
|---|---|
| Custom **authentication tree** (journey), defined as code through the AM REST API | [`scripts/configure-am.sh`](scripts/configure-am.sh) |
| **Scripted Decision node** (next-gen JavaScript) that calls an **external REST API** and routes on the result | [`am/scripts/risk-check.js`](am/scripts/risk-check.js), [`risk-api/`](risk-api/) |
| **Custom Java auth node**, built with Maven into a `.jar` plugin and loaded by AM | [`custom-node/`](custom-node/) |
| **OIDC Authorization Code + PKCE** relying party, written without an OAuth library so every step is visible | [`oidc-pkce-app/`](oidc-pkce-app/) |
| **SAML 2.0** SP-initiated SSO, with AM as the IdP | [`saml-sp/`](saml-sp/) |
| Headless end-to-end tests for every flow | [`scripts/test-*.sh`](scripts/) |

> Lab only: passwords are fixed, keys are self-signed and traffic is plain HTTP. Don't reuse any of it in production.

## Architecture

```
                    ┌──────────────────────────── docker network ─────────────────────────────┐
 Browser ──:8080──► │  PingAM 8 (Tomcat 10, Java 17)                                          │
   │                │   ├─ Tree "RiskBasedLogin"                                              │
   │                │   │    Credentials → Data Store Decision → IP Allowlist (custom Java)   │
   │                │   │      allowed → Success                                              │
   │                │   │      not allowed → Risk Check (Scripted Decision) ──HTTP──► risk-api│
   │                │   │          low → Success | medium → step-up | high → blocked          │
   │                │   ├─ OAuth2/OIDC provider (PKCE enforced)                               │
   │                │   └─ SAML2 hosted IdP  (/SSORedirect/metaAlias/idp)                     │
   │                │            │ LDAPS                                                      │
   │                │  PingDS 8 ─┴─ config store · identity store · CTS (token store)         │
   ├──:3000───────► │  oidc-pkce-app   (OIDC RP, public client)                               │
   └──:3002───────► │  saml-sp         (SAML SP, node-saml)                                   │
                    └─────────────────────────────────────────────────────────────────────────┘
```

* **Images:** the public ForgeOps evaluation images `us-docker.pkg.dev/forgeops-public/images/{am,ds}:8.0.0`. They're multi-arch, so they run natively on Apple Silicon. AM runs as a small derived image ([`am/Dockerfile`](am/Dockerfile)) that turns off the Secure cookie flag for plain-HTTP browser login.
* `am.localtest.me` resolves to `127.0.0.1` in public DNS, and it's also a Docker network alias for AM. The browser and the containers use the same URL, so you don't need to edit `/etc/hosts`.

## Quick start

Prerequisites: Docker (about 6 GB of RAM for Docker), JDK 17 and Maven (`brew install openjdk@17 maven`), `jq` and `python3`.

```bash
export PATH="/opt/homebrew/opt/openjdk@17/bin:$PATH"   # macOS/Homebrew
./scripts/up.sh          # generates secrets, builds the custom node, starts everything, configures AM
```

| URL | What |
|---|---|
| http://am.localtest.me:8080/am/ui-admin/ | AM admin console (`amadmin` / `Passw0rd123`) |
| http://am.localtest.me:8080/am/XUI/?realm=/&service=RiskBasedLogin#login/ | Login journey in the browser |
| http://localhost:3000 | OIDC + PKCE app, with a full protocol trace after sign-in |
| http://localhost:3002 | SAML SP app, showing the decoded and validated assertion |

Demo users (password `Ci4m-Lab-Demo#42`):

| User | Risk API says | Journey outcome |
|---|---|---|
| `alice` | LOW | signed in |
| `alice` from a bad-reputation IP (`X-Forwarded-For: 203.0.113.9`) | MEDIUM | step-up confirmation, then signed in |
| `mallory` (on the watch list) | HIGH | blocked |
| `mallory` from the "corporate" range `10.10.0.0/16` | not called | custom Java node bypasses the risk check |

## Tests

```bash
./scripts/test-all.sh                              # everything below, PASS/FAIL summary
./scripts/test-tree.sh alice                       # drives the tree through AM's callback REST API
XFF=203.0.113.9 ./scripts/test-tree.sh alice       # MEDIUM risk → step-up
./scripts/test-tree.sh mallory                     # HIGH risk → blocked
XFF=10.10.1.5 ./scripts/test-tree.sh mallory       # custom Java node: trusted network
./scripts/test-oidc.sh alice                       # Authorization Code + PKCE, id_token validation, userinfo
./scripts/test-saml.sh alice                       # SP-initiated SAML SSO, signed-assertion validation
(cd custom-node && mvn -q test)                    # unit tests for the node's CIDR logic
```

## How each piece works

### 1. Auth tree + Scripted Decision node calling a REST API
`configure-am.sh` creates the script and every node through `/json/realms/root/realm-config/authentication/authenticationtrees/...` with fixed UUIDs, so re-running it is safe.

[`risk-check.js`](am/scripts/risk-check.js) uses the **next-generation** scripting bindings (`nodeState`, `httpClient`, `requestHeaders`, `action`):
* reads `username` from shared state and the client IP from `X-Forwarded-For`
* `POST`s to `risk-api` with an API key
* stores `riskScore` and `riskLevel` in shared state for later nodes
* `action.goTo("low" | "medium" | "high" | "error")`, and **fails closed** on timeouts or errors.

### 2. Custom Java node (`.jar` plugin)
[`IpAllowlistNode`](custom-node/src/main/java/com/example/am/nodes/IpAllowlistNode.java) is an `AbstractDecisionNode` with a typed `Config` interface. AM renders that interface as the node's settings form in the tree designer. [`IpAllowlistNodePlugin`](custom-node/src/main/java/com/example/am/nodes/IpAllowlistNodePlugin.java) registers it through `META-INF/services/org.forgerock.openam.plugins.AmPlugin` (Java `ServiceLoader`).

Ping doesn't publish the AM node API to a public Maven repo, so [`build.sh`](custom-node/build.sh) copies the exact jars from the AM image we run, installs them into `~/.m2` as `provided` dependencies, and runs `mvn package`. Compose mounts the resulting jar into `WEB-INF/lib`. In production you'd bake it into a derived image instead.

> `trustXForwardedFor` is enabled in the lab so the tests can simulate client IPs. In production, only trust that header when AM sits behind a proxy that overwrites it.

### 3. OIDC Authorization Code + PKCE
See [docs/oidc-pkce.md](docs/oidc-pkce.md) for the full message-by-message walkthrough. The app records every redirect and request and shows it as a trace.

### 4. SAML 2.0
See [docs/saml-sso.md](docs/saml-sso.md) for an annotated walkthrough of a real assertion captured from this lab.

## Operational notes (things I learned)
* **The ForgeOps images are built for Kubernetes.** Running them under plain Compose takes some extra setup, all scripted here:
  * DS needs the `ds-idrepo` and `am-cts` setup profiles, PEM keys, and a writable `/var/run/secrets/keys`.
  * AM needs a JCEKS keystore whose aliases match its secret-ID mappings (`rsajwtsigningkey`, `es256test`, `hmacsigningtest`, `directenctest`, ...). [`gen-secrets.sh`](scripts/gen-secrets.sh) generates it.
* **Browser login over plain HTTP:** the ForgeOps CDK config hardcodes `com.iplanet.am.cookie.secure=true` because it assumes TLS at the ingress. Browsers drop `Secure` cookies on `http://`, so the AM session cookie never stuck. AM reads this property only at boot from the file-based config baked into the image, so [`am/Dockerfile`](am/Dockerfile) builds a lab-only derived image that sets it to `false`. A REST change wouldn't survive recreating the container. In production, serve AM over HTTPS instead.
* **XUI URLs need a route fragment:** use `#login/` or no fragment. With `#/`, XUI's router throws and the page stays on "Loading...".
* **DS refuses simple binds over plain LDAP** ("Confidentiality Required"), so AM connects over LDAPS with a truststore that contains the lab CA.
* **AM containers are immutable.** Use `docker compose up -d --force-recreate am am-configurator`, not `restart`. The entrypoint regenerates the boot keystore, so it isn't restart-safe.
* AM's config is file-based and lives inside the container (`/home/forgerock/openam/config`), so **`am-configurator` re-applies everything on each fresh start**. SAML metadata, CTS tokens and users live in DS and persist in the `ds-data` volume.
* AM 8's REST endpoint for creating a hosted SAML entity doesn't write `SingleSignOnService` endpoints. The configurator adds them to the entity's metadata in the DS config store, and `up.sh` recreates AM once so it loads them.
* The default Base URL Source assumed `https://<fqdn>` on port 443, which put the wrong OIDC `issuer` (no port) in discovery. It's set explicitly to `http://am.localtest.me:8080`.

## Tear down
```bash
docker compose down -v     # -v also deletes the DS volume (users, SAML config, tokens)
rm -rf secrets             # optional: regenerate keys next time
```

## Interview prep
[docs/interview-prep.md](docs/interview-prep.md) covers the questions this lab is designed to help answer.
