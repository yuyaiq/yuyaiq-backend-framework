# Opt-in OAuth refresh-grant lifecycle: 05E-03A

The `lifecycle` subpackage depends on `oauthclient`, not the reverse. Existing
operation ports continue to work without custody or persistence. There is no
lifecycle runner, database, scheduler, distributed lock, provider adapter or
production key provider in this increment.

## Authority boundary

Trusted application wiring pins the OAuth issuer and canonical configuration
and policy revision IDs. The policy revision also covers the CA bundle and
network/credential-resolver trust configuration. A change to deployment trust
requires a policy revision; no implicit migration. An authorized application
must tie the same authenticated tenant, namespace, principal and grant ID to
authorization initiation, its callback and every lifecycle operation. An input
parameter, possession of an ID or a store row is not authorization. This bridge
does not replace authorization or browser state checks.

The opt-in codec uses one existing Basic/PKCE code exchange through the existing
parser, transport, validation and conservative expiry. It never accepts a
caller-constructed TokenResponse or GrantedScopes. A missing RT is not a
lifecycle grant; a failure after sending the code is not permission to replay
it. The initialized codec is part of the trusted application boundary.
Never accept a caller-provided protector. A capability from another codec
cannot be sealed by this codec; reopen authenticated material under the trusted
codec instead.

The protector controls versioned envelope encryption and authenticates
domain, complete scope of grant identity, resource (including absence), policy,
configuration fingerprint and generation. Sealed plaintext carries the refresh
token and private scope information, not client secrets, access tokens, codes,
PKCE or raw responses. The refresh ceiling does not shrink to the effective
access-token scope. Rehydration creates only an opaque capability bound to the
new equivalent Config; it does not expose GrantedScopes or a credential getter.
Processors must not treat authentic older envelopes as current; generation,
state integrity, and replay protection require a non-rollback authoritative
writer. Opening on a key-service failure does not grant authority. Plaintext
buffers are cleared on the success paths where owned; Go copies and runtime
memory are not a zeroization guarantee. Do not log even ciphertext and grant IDs.

## Domain and ports

`Grant` is safe metadata; `Checkpoint` conveys state, local counters and retention
only. The store is responsible for authorization, freshness and integrity of the
checkpoint. Before returning eligible metadata, use the trusted codec, the
expected resource and generation from the authorized current grant and
`Restore`. When registering initial state, validate the expected key and use the
trusted codec to seal the provided capability before insertion; never store a
fabricated `GrantMetadata`. In the eventual coordinator, consume refreshed
successor material only from the trusted codec executing the exact confirmed
attempt, with its expected generation and original authority. This increment
models its local transition but deliberately does not mint a refresh successor.

Only confirmed durable `Prepared -> DispatchArmed` under the expected guard
admits its unique owner to dispatch. No lease-based takeover from DispatchArmed
or Quarantined. Confirmed NotDispatched is distinct from remote terminal
rejection, uncertain response and lost local write acknowledgement.
Reconciliation reads only from the authoritative writer and never retries
OAuth. Invalidation fences subsequent local writes, not an already armed
remote request. Tombstone is terminal, reserved identity; cleanup removes
material, not permission to recreate the old grant. Shipping a persistent
adapter requires integrity, retention, key rotation and non-rollback decisions.

Minimal custody contract is encrypted durable refresh material and an ephemeral
AT released by the owner only after confirmed refresh commit. Followers do not
receive another instance's AT or permission to retry. Optional future shared
AT requires explicit policy opt-in, authenticated encryption under a distinct
purpose and access boundary, and known expiry with no release at or beyond
expiry. Shared custody is not implemented or selectable in 05E-03A.

Lifecycle separates invalidate, explicit optional revoke, and retire. Local
disable is not logout or revocation, and an RFC 7009 acknowledgement is not
proof of propagation. A grant under consumption uncertainty is not a usable
source of credentials for a repeat request. A newly authorized cycle uses a
new GrantID. No exactly-once remote or cross-system atomicity is claimed.

## 05E-03B R1 reference

The PostgreSQL opt-in adapter now implements the local causal refresh owner.
The 03A state semantics above are unchanged. At the external application
boundary use the adapter's checked Refresh method, not the codec's trusted
composition hook by itself. See the [reference](../../adapters/postgresgrants/README.md).
