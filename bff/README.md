# Federated browser BFF (opt-in, single-instance laboratory)

Compose `oauthclient.OIDCRelyingParty` with the separate `oidcsecurity.IDTokenVerifier`, a configured issuer/client and exact `<HTTPS origin>/callback`, and `bff.New`. Supply a `NewLabMemory` store for local testing, a dedicated-purpose `KeyProtector`, a trusted issuer/subject-to-tenant mapper, an app authorization gate and a bounded `svchttp.Client` for a fixed protected API destination. Set the issuer ID, accepted scopes, explicit return routes, transaction/session deadlines and (optionally) periodic SID rotation at composition. The gateway must preserve the configured external host. The pinned OP profile requires an explicit matching issuer on the callback; ordinary OAuth client and access-token verifier contracts remain separate.

There is no `bff` CLI profile or generator. Compose the public modules
`bff`, `oauthclient`, `adapters/oidcsecurity` and `core` (including
`svchttp` and `tenant`) under the framework module prefix. Use the single-instance
fixture below for the minimum lab. [Enterprise BFF](../examples/bff-enterprise/README.md)
shows a separate opt-in persistence profile. The BFF handles admission,
session and backend credential custody; IAM and the operation/resource PEPs
retain their authorization responsibilities.

## OIDC and TLS checklist

- **Provider:** Register the exact HTTPS callback `<BFF origin>/callback`
  for the client. Provide the authorization and token endpoints used by the
  pinned client profile, its configured client authentication method, authorization
  code with PKCE S256, and a signed ID token for the configured client audience. Return the matching `iss` on the
  callback for this profile.
- **Discovery:** Serve JSON at `<configured issuer>/.well-known/openid-configuration`.
  The discovery `issuer` must exactly match the configured issuer; `jwks_uri`
  must match the issuer origin and the configured `JWKSPath`. Publish the public
  signing key in that JWKS. Setting authorization/token endpoints on
  `oauthclient` does not replace discovery for `oidcsecurity.IDTokenVerifier`.
- **Consumer:** Configure the same issuer, client ID/audience and approved
  signature algorithms in the appropriate client and verifier configs. Provide
  verified trust for the provider HTTPS connections (client and verifier),
  the protected upstream and the browser-facing BFF origin. Use the public
  `RootCAFile` options for scoped client/verifier/upstream trust when needed;
  the browser has separate trust for the BFF origin. For a disposable
  synthetic OP/API, use test-only keys and scope the fixture certificate or CA
  to the relevant lab trust stores. Do not change host trust or disable TLS,
  signature, issuer, audience, state, nonce or PKCE checks.
- **Troubleshoot a callback 401:** Check discovery reachability and certificate
  trust, exact issuer and pinned JWKS before diagnosing session storage. Then
  check the registered callback and the token/client settings. Do not log raw
  callback URLs, tokens, cookies or credentials. A synthetic OP and upstream
  only exercise the local profile, not IAM, APISIX or production interoperability.

## Local routes and fixture

Mount at the origin root. Start with `GET /login?provider=<configured-id>`; the callback consumes the browser-bound transaction. `GET /session` returns a finite projection and the session's anti-CSRF value, never an OAuth token. `GET /api` demonstrates a fixed protected request and exposes only a bounded status, not upstream content or headers. `POST /logout` requires exact Origin and `X-CSRF-Token`; it ends the local session only. Set finite `observe.HTTPConfig` route IDs and, if selected, a paired `audit.Recorder`, `audit.Store` and sanitized audit-failure observer. Do not log raw callback URLs or headers at any boundary.

The executable fixture `newLab` in `lab_test.go` is the minimal example of composition. From this module:

```sh
go test -mod=readonly -count=1 ./...
YBF_BFF_CHROMIUM=/path/to/chrome-headless-shell go test -mod=readonly -count=1 -run '^TestBrowserFederatedFlow$' .
```

Pin the disposable fixture certificate only. The executable browser test requires loopback fixtures, not production credentials. Use a browser sandbox whenever available; `YBF_BFF_BROWSER_NO_SANDBOX=1` is only for an already isolated, disposable laboratory executor with browser DNS/network destinations restricted to the local fixture.

Memory storage is not durable and is not for multiple replicas. No refresh token, provider logout, production integration or runtime credential provisioning is implemented. A protected API continues to make its own authorization decision. Calling the local logout does not revoke credentials at the provider or cancel already-dispatched requests.
