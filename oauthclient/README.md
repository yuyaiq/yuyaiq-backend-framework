# OAuth Client: contracts and opt-in operations

Independent opt-in Go module, with one project import: core/tlsconfig. No
Resource Server, IAM, BFF, storage, or browser callbacks. Wire operations are
opt-in through NewOperations (05E-02).
The Core module graph includes existing runtime dependencies; they are not
reachable package imports of this module. Same local replace convention as the
existing adapter modules. Downstream release/BOM wiring is not part of 05E-01.

1. Declare a ProfileSpec and use NewProfile. Origins are exact HTTPS scheme,
   host and port, separately configurable for each listed endpoint. Issuer is
   opaque identity and compared exactly by future metadata/client adapters;
   endpoints are not forced onto its host. Static endpoint declarations can
   coexist with an explicitly pinned discovery URL, never auto-discovered at
   initialization. The grammar deliberately rejects query-bearing endpoints,
   userinfo, percent-encoded/ambiguous paths and fragments in this release.
2. Bind a ClientIdentity and ClientAuth using NewConfig with a bounded timeout.
   Authorization Code requires S256. A confidential Basic profile references a
   logical credential ID; the primitive does not look it up or encode it.
   Public clients cannot request Client Credentials. Refresh, revocation, OIDC
   metadata, and RFC 8707 resources are not mandatory features. Request scope
   and resource are constrained to declarations. Authorization Code in OIDC
   requires openid and a validated ID token in the normalized response; OIDC
   refresh need not return an ID token or successor RT. Client Credentials
   never accepts an RT in its response, even under a mixed profile. The model
   recognizes Bearer only; no proprietary audience or sender-constrained grant.
3. Validate requests with Config before future adapter calls. The wire
   primitive is narrower than a general HTTP client and does not replace
   protocol parsing. HTTPS.Do accepts exact configured discovery GET and
   token/revoke POST; no redirects, proxy, cookies, connection reuse, HTTP/2,
   replayable body or idempotency headers. TLS verification via core/tlsconfig.
   Future code must verify metadata issuer/capabilities, parse strictly within
   response size limits, handle grant/ID token semantics and resolve credentials
   separately. It must not log wire responses, revealed values or raw requests.
4. Test against local TLS fixtures only. No real-provider test is implied. Unknown/ambiguous outcome never authorizes retry. An
   attempt that times out or loses the connection after dispatch may have been
   applied. No network is opened by either configuration or HTTPS constructor;
   root CA loading is a deliberate local startup read.

Configured destinations are not a network egress ACL: deployers must protect
DNS/resolution and enforce egress. A configured private CA is an operator trust
decision. No universal redaction or memory erasure is promised. Secret values
and logical credential references use redacted representations; Reveal and
ReferenceID are intentional handoffs to trusted code. Metadata fields that are
not secrets must not be populated with sensitive material.

### R1: callback, scopes and outcomes

- Configure the client's registered HTTPS redirect strings separately from provider
  endpoints. Authorization Code always requires one in this profile (including
  OAuth installations where RFC 6749 makes it conditional). At initiation,
  call BindAuthorization with the selected redirect, scopes and resource. Retain
  the opaque result alongside the original state/PKCE transaction in trusted
  code. Pass that original context and the same redirect string in
  AcquisitionRequest. Do not construct a new binding from callback parameters.
  Comparison uses the registered bytes, including path, query and escaping.
  No loopback HTTP/native scheme or callback processing is added. Client
  Credentials has no redirect or authorization transaction.
- Obtain an AcquisitionResponseContext or RefreshResponseContext before dispatch,
  and validate the corresponding normalized reply against it. ScopeField
  distinguishes omission from a malformed empty or contradictory field. A
  response never inherits the whole profile's allowed set. For acquisition it
  uses the explicitly requested set; unknown provider defaults fail closed.
  For refresh, use the original grant attached to that refresh credential.
  Omitted request scope uses the original grant; a narrower explicit request
  bounds that response even if response scope is omitted. Effective access
  scope is separate from the refresh authority preserved under RFC 6749 §6.
  Optional ID token and successor refresh token remain optional on refresh.
  These opaque values don't implement persistence, state, transport parsing or
  replay prevention.
- A Failure can be known local (NotDispatched), known rejected by the provider
  (ProviderRejected), unknown (no evidence permitting a stronger claim), or
  ambiguous (possible remote effect). Invalid pairs cannot manufacture a
  known-local or confirmed-rejected result. Timeout and cancellation preserve
  errors.Is even when the possible remote effect makes the outcome ambiguous.
  No Failure signals automatic retry.

### 05E-02: operational boundary

- NewOperations binds one validated OAuth2 configuration. For Basic, supply a
  context-aware CredentialResolver; it receives only the validated logical
  reference after local checks. No credential is loaded at construction.
  Code supports Basic and explicitly registered public clients; refresh needs
  Basic and profile opt-in; revocation needs the explicit endpoint and
  registered authentication; Client Credentials needs Basic and never accepts
  a refresh token. An unsupported OIDC profile is refused at construction.
- Protocol code exchange needs BindAuthorizationS256 at initiation. Retain the
  exact original challenge (not one derived again at callback time), private
  transaction, code verifier and approved callback separately from the provider
  endpoints. The client verifies the challenge before dispatch; the provider
  still binds code to challenge and decides whether the code may be consumed.
  There is no browser initiation, state/nonce handling or RP ID verification.
  OAuth-only responses carrying an ID token fail closed.
- The request contracts each carry at most one RFC 8707 resource. Refresh
  inherits the original bound target; an explicit different target is rejected.
  Profile resource values are never used as HTTP destinations. The trusted
  consumer must associate the matching RT and GrantedScopes without exposing
  or unilaterally increasing the grant. Obtain that opaque result via
  Config.ValidateResponse with the original AcquisitionResponseContext or
  RefreshResponseContext and that operation's reply. TokenResponse.Scopes
  retains wire presence; GrantedScopes.Effective exposes the effective set.
  A successor RT is a proposed replacement, not a storage event; omission is
  not deletion. Never reuse an RT automatically on an ambiguous outcome.
- Limits default to 65,536 decoded bytes and 604,800 s and may only decrease.
  Lifetime starts immediately before invoking HTTPS.Do, not upon response
  receipt. An already expired result is rejected, unknown expiration stays
  zero. No claims are read from access tokens. One HTTP/1.1 POST per valid
  operation; no fallback, automatic retry, or configured connection pooling.
- Revocation HTTP 200 is an acknowledgement only; no presence, propagation
  or logout claim. Real-provider tests, persistence and coordination, OAuth
  Token Exchange RFC 8693 (05E-05), and OIDC RP verification remain separate.

### Optional RFC 8693 Token Exchange

Select `NewExchangeClient(operations, &policy)` explicitly; a nil policy
means unsupported and never resolves credentials or contacts the server.
The selection is an operator assertion of RFC 8693 support, not a discovery
operation. The existing confidential OAuth2 Basic client, TLS trust, timeout
and response bounds are reused. The profile fixes one logical audience and/or
one configured resource and an explicit scope ceiling. Neither field becomes
a network destination. Callers should bind a separate composition for each
authority or target; the authorization server decides whether a particular
subject/actor pair and request are authorized.

The profile explicitly selects subject and requested token types; the optional
actor must have both a value and its selected type. Results distinguish an
access token usable as Bearer from an explicitly requested JWT with `N_A`
usage. A JWT result is an opaque artifact, not a locally verified assertion.
Result target fields describe the request; receiving services still verify
the token, its audience, and the applicable permissions. A present scope
field is checked against the explicit request, and omission remains observable.

The port is separate from acquisition, refresh, revocation and lifecycle.
No result contains a refresh credential or grant provenance. An unexpected
refresh token is rejected without exposure, storage or retry. Supporting a
refresh-enabled profile would require a separate, accredited renewal authority
and explicit custody; it is not enabled by this client.

An application that explicitly selects a trusted exchange profile permitting
a refresh token may compose `NewExchangeCustodian` with that client, an
authenticated `KeyProtector` and an `ExchangeCustodyPolicy`. The policy needs
an explicit revision, a positive retention of at most one hour, and a
trusted caller-authorizer for acceptance, verification and discard.
`ExchangeAndCustody` expects a refresh token in this opt-in profile and
returns the access result only after sealing the refresh material.

A custody receipt exposes neither plaintext nor ciphertext. `Verify` checks
integrity within the same authorized custodian and context; `Discard` invalidates
every copy. Expiry denies verification and drops the encrypted bytes through
an in-memory timer. The receipt cannot be serialized as a usable capability,
survive a restart or be passed as a `BoundGrant`. There is no store, refresh
dispatch or guarantee of physical memory erasure. A local failure after
exchange is not permission to retry. Ordinary `Exchange` continues to reject
a returned refresh token. Only the AS can authorize issuance or delegation;
storage and validity at the AS are separate questions.
