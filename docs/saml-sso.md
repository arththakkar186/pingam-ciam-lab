# SAML 2.0 SP-initiated SSO: walkthrough of a real assertion

Captured from this lab with `./scripts/test-saml.sh alice` (PingAM = IdP, `saml-sp` = SP). Signature values and the certificate are elided.

## The flow
```
Browser                    SP (saml-sp :3002)                     IdP (PingAM)
  │ GET /saml/login            │                                      │
  │───────────────────────────►│ build AuthnRequest (ID=_3662…)        │
  │◄── 302 Location: /am/SSORedirect/metaAlias/idp?SAMLRequest=<deflate+base64>&RelayState
  │                                        (HTTP-Redirect binding)    │
  │───────────────────────────────────────────────────────────────────►│ no session → RiskBasedLogin tree
  │◄────────────────────────── login journey ──────────────────────────│
  │◄── 200 HTML auto-submit <form action=/saml/acs> SAMLResponse=<base64> (HTTP-POST binding)
  │ POST /saml/acs             │                                      │
  │───────────────────────────►│ validate signature + conditions → local session
```

## The AuthnRequest (SP → IdP)
```xml
<samlp:AuthnRequest ID="_36625cec47ecc496f87e39c6c180a4923535a983" Version="2.0"
    IssueInstant="2026-12-08T02:22:14.660Z"
    Destination="http://am.localtest.me:8080/am/SSORedirect/metaAlias/idp"
    ProtocolBinding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST"
    AssertionConsumerServiceURL="http://localhost:3002/saml/acs">
  <saml:Issuer>saml-demo-sp</saml:Issuer>
  <samlp:NameIDPolicy Format="urn:oasis:names:tc:SAML:2.0:nameid-format:transient" AllowCreate="true"/>
</samlp:AuthnRequest>
```
* Sent with the **HTTP-Redirect** binding: DEFLATE, then base64, then URL-encode, in the `SAMLRequest` query parameter. That's why requests must stay small.
* The SP **remembers `ID`** so it can check `InResponseTo` later.
* `ProtocolBinding` and `AssertionConsumerServiceURL` tell the IdP how and where to answer. AM only accepts an ACS URL that's in the SP's metadata.

## The Response (IdP → SP), annotated
```xml
<samlp:Response ID="s220b…" Version="2.0" IssueInstant="2026-12-08T02:22:14Z"
    Destination="http://localhost:3002/saml/acs"              ← ① must equal our ACS URL
    InResponseTo="_36625cec47ecc496f87e39c6c180a4923535a983"> ← ② must match a request WE sent
  <saml:Issuer>http://am.localtest.me:8080/am/saml2/idp</saml:Issuer>  ← ③ expected IdP entityID
  <samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status>

  <saml:Assertion ID="s2637…" IssueInstant="2026-12-08T02:22:14Z" Version="2.0">
    <saml:Issuer>http://am.localtest.me:8080/am/saml2/idp</saml:Issuer>
    <ds:Signature>                                            ← ④ enveloped signature over the ASSERTION
      <ds:SignedInfo>
        <ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/>
        <ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/>
        <ds:Reference URI="#s2637…">                          ← ⑤ reference must point at THIS assertion's ID
          <ds:Transforms>
            <ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/>
            <ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/>
          </ds:Transforms>
          <ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/>
          <ds:DigestValue>Pvdk7KQnbAMeemXu9YiEpUm8uaWhw5A/6MnRhNXQaMI=</ds:DigestValue>
        </ds:Reference>
      </ds:SignedInfo>
      <ds:SignatureValue>…</ds:SignatureValue>
      <ds:KeyInfo><ds:X509Data><ds:X509Certificate>…</ds:X509Certificate></ds:X509Data></ds:KeyInfo>
    </ds:Signature>

    <saml:Subject>
      <saml:NameID Format="urn:oasis:names:tc:SAML:2.0:nameid-format:transient"
                   NameQualifier="http://am.localtest.me:8080/am/saml2/idp"
                   SPNameQualifier="saml-demo-sp">IAfH4LDHfmoeReccBvOBW/EWz7+R</saml:NameID> ← ⑥
      <saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer">        ← ⑦
        <saml:SubjectConfirmationData InResponseTo="_36625cec…"
            NotOnOrAfter="2026-12-08T02:32:14Z" Recipient="http://localhost:3002/saml/acs"/>
      </saml:SubjectConfirmation>
    </saml:Subject>

    <saml:Conditions NotBefore="2026-12-08T02:12:14Z" NotOnOrAfter="2026-12-08T02:32:14Z"> ← ⑧
      <saml:AudienceRestriction><saml:Audience>saml-demo-sp</saml:Audience></saml:AudienceRestriction> ← ⑨
    </saml:Conditions>

    <saml:AuthnStatement AuthnInstant="2026-12-08T02:22:14Z" SessionIndex="s2894…">    ← ⑩
      <saml:AuthnContext>
        <saml:AuthnContextClassRef>urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport</saml:AuthnContextClassRef>
      </saml:AuthnContext>
    </saml:AuthnStatement>

    <saml:AttributeStatement>                                                        ← ⑪
      <saml:Attribute Name="mail"><saml:AttributeValue>alice@example.com</saml:AttributeValue></saml:Attribute>
      <saml:Attribute Name="uid"><saml:AttributeValue>alice</saml:AttributeValue></saml:Attribute>
      <saml:Attribute Name="cn"><saml:AttributeValue>Alice Anderson</saml:AttributeValue></saml:Attribute>
    </saml:AttributeStatement>
  </saml:Assertion>
</samlp:Response>
```

| # | What the SP checks | Attack it stops |
|---|---|---|
| ① | `Destination` equals our ACS URL | Forwarding a response meant for another SP |
| ② | `InResponseTo` matches an outstanding request ID, used once | Unsolicited or replayed responses |
| ③ | `Issuer` is the IdP from metadata | Spoofed IdP |
| ④⑤ | Signature verifies with the **IdP cert from metadata (not from `KeyInfo`)**, and the `Reference URI` is the assertion we actually read | Forgery and **XML Signature Wrapping (XSW)**, where an attacker inserts an unsigned assertion next to the signed one |
| ⑥ | NameID: `transient` gives a new opaque ID each login (privacy). `persistent` is a stable pairwise ID. | Correlating users across SPs |
| ⑦ | `bearer` confirmation, plus `Recipient` and `NotOnOrAfter` | Using a stolen assertion somewhere else or later |
| ⑧ | `NotBefore` ≤ now < `NotOnOrAfter` (with small clock skew) | Old assertions being replayed |
| ⑨ | `Audience` contains **our** entityID | An assertion for SP-A being accepted by SP-B |
| ⑩ | `SessionIndex` is kept for Single Logout. `AuthnContextClassRef` shows how the user authenticated. | Not having enough information to log out or enforce step-up |
| ⑪ | Attributes come from AM's IdP attribute map (`uid`, `mail`, `cn` ← LDAP) | — |

## Configured in AM (see `configure-am.sh`, step 6)
* **Hosted IdP** `http://am.localtest.me:8080/am/saml2/idp`, meta alias `/idp`. It signs with secret ID `am.default.applications.federation.entity.providers.saml2.idp.signing`, which is mapped to keystore alias `rsajwtsigningkey`.
* **Remote SP** `saml-demo-sp`, imported from metadata: ACS on the HTTP-POST binding, `WantAssertionsSigned="true"`.
* **Circle of trust** `lab-cot` containing both.

## SAML vs OIDC in one line each
* **SAML:** XML, signed assertions, browser-only bindings (Redirect/POST/Artifact). Common for enterprise web SSO and B2B federation.
* **OIDC:** JSON/JWT on top of OAuth 2.0. Works for SPAs, mobile and APIs, has discovery and JWKS key rotation, and is easier to implement safely.
