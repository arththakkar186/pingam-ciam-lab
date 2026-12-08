# Interview prep: questions this lab helps answer

## PingAM architecture
**Q: What are AM's data stores?**
In this lab all three are one DS instance; in production they're usually separate.
* **Configuration store:** service config, realms and SAML metadata (`ou=am-config`).
* **Identity store:** users and groups (`ou=identities`).
* **CTS (Core Token Service):** sessions, OAuth2 tokens, SAML artifacts and journey state for horizontal scaling (`ou=tokens`). AM 7+ can also use **file-based configuration (FBC)**, as the ForgeOps image does. With FBC the config ships with the image, which gives you immutable, GitOps-style deployments.

**Q: Trees (journeys) vs. the old chains and modules?**
Trees are graphs of nodes with explicit outcomes. They give branching, reuse through Inner Tree Evaluator, and visual design, and they're scriptable. Chains are deprecated.

**Q: Shared state vs. transient state vs. secure state?**
* `nodeState.putShared`: carried across the journey and kept server-side or in the JWT auth ID.
* `putTransient`: encrypted, never persisted. Use it for passwords and OTPs.
* Secure state: values set by trusted nodes, such as objects collected from IDM.

The Password Collector writes the password to **transient** state. That's why a script can't log it by accident.

**Q: How does a client drive a tree without the hosted UI?**
Through the callbacks protocol: `POST /json/realms/root/authenticate` returns `authId` and `callbacks[]` (NameCallback, PasswordCallback, ConfirmationCallback ...). The client fills them in and posts them back, repeating until it gets a `tokenId`. That's exactly what [`test-tree.sh`](../scripts/test-tree.sh) does, and what the Ping JS, Android and iOS SDKs do.

**Q: Server-side vs. client-side sessions?**
Server-side sessions live in CTS: easy to revoke, but every request needs a lookup. Client-side sessions are a signed and encrypted JWT in the cookie: stateless and scalable, but revoking them needs a deny list.

## Scripted Decision node
* **Legacy vs. next-gen engine:** next-gen (AM 7.3+) uses `nodeState` instead of `sharedState`/`transientState`, and `action.goTo()` instead of setting `outcome`. Its `httpClient.send()` returns a Promise-like object (use `.get()`), its library scripts are reusable, and its class allowlisting is stricter.
* **Error handling:** always have an `error` outcome and **fail closed**. Use a timeout on outbound calls. Never log PII or secrets. Keep API keys in a secret store (ESVs in PingOne AIC, the Secrets API in AM), not in the script.
* **Script or Java node?** Scripts are quick to write, can be changed at runtime and are good for glue logic. Java nodes are versioned, unit-testable and typed, perform better, and can have their own config schema. They're the right choice for reusable building blocks or heavy logic.

## Custom Java node
* `@Node.Metadata(outcomeProvider, configClass)`. `Config` is an interface, and each `@Attribute` method becomes a field in the tree-designer UI. Guice injects the config through `@Inject` and `@Assisted`.
* `AbstractDecisionNode` gives true/false outcomes. For more outcomes, implement `OutcomeProvider`.
* `AbstractNodeAmPlugin` registers the node through `META-INF/services/org.forgerock.openam.plugins.AmPlugin`. When the config schema changes, bump `getPluginVersion()` and implement `upgrade()`.
* Packaging: AM's own jars are `provided` scope, and the plugin goes into `WEB-INF/lib` (a derived Docker image in production). Third-party dependencies must either be shaded or not clash with AM's own classpath.

## OAuth2 / OIDC
See [oidc-pkce.md](oidc-pkce.md). Be able to draw: authorize → code → token (with `code_verifier`) → validate the ID token → userinfo. Also know:
* **Grant types:** use auth code + PKCE for users, client credentials for machine-to-machine, refresh token, and device code for TVs and CLIs. Implicit and ROPC (password grant) are deprecated and shouldn't be used.
* **Client authentication:** `client_secret_basic`, `client_secret_post`, `private_key_jwt`, `tls_client_auth` (mTLS), or `none` for public clients.
* **Token introspection vs. JWT validation:** opaque tokens need `/introspect`, which gives a revocation check on every call. JWTs can be validated locally but stay valid until they expire.
* **Scopes vs. claims vs. consent.** `acr_values` selects step-up journeys; in AM that works through the ACR-to-tree mapping.

## SAML
See [saml-sso.md](saml-sso.md). Know the bindings (Redirect, POST, Artifact), SP- vs. IdP-initiated SSO, metadata, signing vs. encryption, NameID formats, XSW attacks, and Single Logout with `SessionIndex`.

## CIAM design talking points
* **Progressive profiling, social login and account linking:** Social Provider Handler node, Identify Existing User node.
* **Passwordless:** WebAuthn/passkeys, magic links, push MFA. Use **adaptive or risk-based** step-up (exactly what this lab's tree does), not MFA on every login.
* **Account lockout vs. credential stuffing:** AM has persistent lockout, Retry Limit Decision, CAPTCHA and bot detection, and rate limiting at the edge.
* **Scaling:** stateless AM pods, CTS sized for tokens, DS replication, sticky sessions for in-flight journeys (or sending the journey state in the JWT authId), and promoting config between environments through FBC or GitOps.
