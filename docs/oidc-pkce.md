# OIDC Authorization Code Flow + PKCE: message by message

These are the actual messages exchanged in this lab (`oidc-pkce-app` ⇄ PingAM). Run `./scripts/test-oidc.sh alice`, or sign in at http://localhost:3000, to see your own trace.

```
 Browser                  RP (oidc-pkce-app :3000)                 OP (PingAM :8080)
   │  GET /login                 │                                        │
   │────────────────────────────►│ 0. GET /.well-known/openid-configuration ──►│ (cached)
   │                             │ 1. verifier = random(32B), challenge = B64URL(SHA256(verifier))
   │                             │    state = random, nonce = random — stored server-side
   │◄──── 302 Location: /authorize?response_type=code&client_id&redirect_uri&scope=openid…
   │        &state&nonce&code_challenge&code_challenge_method=S256&acr_values=RiskBasedLogin
   │──────────────────────────────────────────────────────────────────────►│ 2. no session → run tree
   │◄────────────────────── login journey (RiskBasedLogin) ──────────────────│    RiskBasedLogin
   │──────────────────────────────────────────────────────────────────────►│    (risk API called)
   │◄──── 302 Location: http://localhost:3000/callback?code=…&state=…&iss=… │ 3. code bound to challenge
   │  GET /callback?code&state   │                                        │
   │────────────────────────────►│ 4. check state (CSRF), one-time use     │
   │                             │ 5. POST /access_token  (back channel)    │
   │                             │    grant_type=authorization_code&code&redirect_uri
   │                             │    &client_id&code_verifier ───────────►│ 6. SHA256(verifier) == challenge?
   │                             │◄─── {access_token, id_token, refresh_token, expires_in} │
   │                             │ 7. validate id_token: sig (JWKS), iss, aud, exp, iat, nonce
   │                             │ 8. GET /userinfo  Authorization: Bearer <access_token> ─►│
   │◄──── signed-in page ────────│                                        │
```

## Why each parameter exists
| Parameter | Protects against |
|---|---|
| `code_challenge` / `code_verifier` (PKCE, RFC 7636) | **Authorization-code interception.** Someone who steals the `code` (from a malicious app registered for the same custom URL scheme, logs or the Referer header) can't redeem it without the verifier, which never leaves the client. This is what makes public clients (SPA, mobile) safe without a client secret. RFC 9700 recommends PKCE for confidential clients too. |
| `S256` (not `plain`) | `plain` sends the verifier itself over the front channel. With `S256` only a hash travels there. |
| `state` | **CSRF on the redirect URI.** It stops an attacker from logging the victim into the attacker's account (login CSRF). |
| `nonce` | **ID token replay or injection.** It binds the `id_token` to this specific authorization request. |
| `redirect_uri` exact match | **Open-redirect code theft.** AM only redirects to URIs registered on the client. |
| `iss` in the callback (RFC 9207) | **Mix-up attacks** when a client talks to several identity providers. |

## Validation the RP does on the ID token
1. Pick the JWK from `jwks_uri` whose `kid` matches the JWT header, and verify the **RS256** signature.
2. `iss` must equal the discovered issuer (`http://am.localtest.me:8080/am/oauth2`).
3. `aud` must contain our `client_id`. If there are several audiences, check `azp` too.
4. `exp` must be in the future and `iat` must be sane (allow some clock skew).
5. `nonce` must equal the value we stored before the redirect.
6. Optionally `acr` (here `RiskBasedLogin`) for step-up policy, and `auth_time` together with `max_age`.

## AM settings used here
* Client `pkce-demo-app`: **Public**, `token_endpoint_auth_method=none`, grant types `authorization_code` and `refresh_token`, redirect URI `http://localhost:3000/callback`.
* Provider: `codeVerifierEnforced=true` (AM rejects `/authorize` without `code_challenge`), and the ACR mapping `RiskBasedLogin → RiskBasedLogin` tree, which is how `acr_values` selects the journey.

## Negative tests (verified in this lab)
```bash
# Wrong code_verifier at the token endpoint
→ {"error":"invalid_grant","error_description":"The provided access grant is invalid, expired, or revoked."}
# /authorize without code_challenge (PKCE enforced)
→ 302 …/callback?error=invalid_request&error_description=Missing parameter, 'code_challenge'
```

## Access token vs ID token vs refresh token
* **ID token:** a JWT *for the client*. It says who logged in, how and when. Never send it to an API as a bearer token.
* **Access token:** *for the resource server*. It can be opaque (AM's default is a CTS-backed reference token, checked with `/introspect`) or a JWT (AM's "stateless" tokens).
* **Refresh token:** obtains new access tokens without user interaction. Rotate it, bind it to the client, and keep it out of the browser.
