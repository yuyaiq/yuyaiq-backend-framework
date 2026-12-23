# Opt-in OAuth grant persistence (05E-03B)

This single-writer reference composes the existing GrantStore, BoundGrantCodec,
KeyProtector, lifecycle transitions, cryptoprotection, PostgreSQL pool and
tenant scope. Foundation does not import it. The portable custody package
does not import PostgreSQL or OpenBao. The consumer owns the provider, key
reference, vault policy, pool and external trust. No service or provider is
required by Foundation.

## Composition and policy

1. Provision a non-login migration owner and the group role
   `ybf_grant_writer`; use the migration owner to install the v1 schema.
   A separate runtime login inherits the group, not schema ownership.
2. Use `core/postgres.OpenConfigured` with a fixed secret reference or the
   existing dynamic `CredentialSource`. Use validated TLS for remote
   connections, bounded timeouts and a single authoritative writer. Close
   the pool before closing its credential source. The lab uses explicit
   private loopback and SCRAM. It does not certify dynamic credentials here.
3. Compose `custody.NewProtector` with the 004F Engine and explicit key
   reference. Choose trusted immutable client/policy revisions for the
   BoundGrantCodec. The port authenticates the full OAuth associated data
   (SHA-256 digest in a dedicated purpose/application domain) and rejects
   serialized plaintext over 64 KiB. This is a narrow 004F compatibility
   limit, not a redefinition of OAuth's 512 KiB envelope contract. No insecure
   fallback or alternate decryption. Provider rotation and retirement remain
   externally governed; this adapter exposes no runtime key administration.
4. Wire `postgresgrants.New(pool, codec, authorize, verify, timeout)` with
   context and resource authorization for the **exact key**. Application
   passes the preauthorized tenant/principal, not header parameters. Namespace,
   principal and numeric tenant are also protected by transaction-local RLS.
   SQL runtime roles and their GUC use are within the trusted boundary; a
   compromised runtime role or superuser is outside that boundary.
5. Select a **trusted independent** continuity source, or pass nil to deny
   recovered use. Positive evidence must cover the exact key, checkpoint,
   and ciphertext digest, and must be obtained independently of the backed-up
   state. If continuity is absent, mismatched, unavailable or cancelled,
   the store returns `ErrReauthorize` before decrypting. Same-store audit,
   an epoch in a restored row, version counters and valid AEAD cannot prove
   freshness. A consumer must reauthorize under a new GrantID if continuity
   cannot be established. Never make an always-allow verifier. This is not
   online token introspection, a distributed lease, a quorum or an SLA.
6. Register the existing bound capability by sealing it and inserting the
   resulting record with a unique MutationID. Do not mistake receipt of an
   acquisition response for a durable insert. Only expose eligible metadata
   after an admitted read. Use the reference's explicit `Store.Refresh` as the
   local owner, not the codec's trusted `RefreshAndCommit` hook as an app
   endpoint. The adapter admits the original exact state with the independent
   source, commits Prepared and DispatchArmed separately with the exact guard,
   then permits its live owner to perform one validated request. The original
   admission must remain valid at dispatch and at acceptance of provider output.
   The source must be able to attest that anchor across these in-process,
   bounded transitions; withdrawal, timeout or replacement fails closed.
   It is not a distributed writer fence.
   The successful response is consumed only by that attempt's closure; its
   successor ciphertext, local state and exact final MutationID receipt commit
   in the same CAS. An omitted refresh token on a complete valid response
   retains the prior value under the next authenticated generation. Empty,
   truncated or uncertain replies are not omission. Without a known usable
   access token the attempt fails closed. No access token is persisted or
   released without a confirmed commit and current local checkpoint check.
   No automatic refresh, takeover, retry, revoke or public token getter.
   A failed acknowledgement never permits another dispatch; inspect the
   authoritative receipt only. The consumer reserves distinct MutationIDs
   and does not reuse the adapter's internal `r1-<stage>-` namespace.
7. CAS checks the entire guard, then compares the exact prior bytes in the
   SQL predicate and atomically writes the new state plus receipt. Driver
   COMMIT uncertainty is never returned as success. Reconcile reads only,
   requires independent continuity, and returns uncertainty rather than
   confirming a missing or stale receipt. It does not retry an OAuth call.
   Application-managed independent evidence may lag a write; re-admission
   fails closed in that interval. It cannot be authenticated solely by this
   adapter. No assertion of cross-writer, cross-system, or failover atomicity.

Invalidation removes the live encrypted material; retirement respects the
existing deadline and retains a tombstone. Prior encrypted bytes may remain
in WAL, pages or backups, so this is not cryptographic deletion or evidence
of destruction. The reference does not purge receipts or tombstones. Set
retention, backups and key-destruction policy before production. Expose
only coarse outcomes; do not log rows, ciphertext, continuity targets,
credentials, query parameters or raw backend errors. The reference emits
no automatic audit event; a consumer may use Durable Audit for separate
sanitized business events, never as same-copy continuity evidence.

## Running the executable lab

Run `bash adapters/postgresgrants/lab.sh OUTSIDE_WORKTREE` with Go 1.27.5 and
PostgreSQL 18 utilities. For unpacked packages, set YBF_PG_SHARE and the
appropriate library path. The example is the test executable running a real
synthetic TLS code exchange, AEAD, PostgreSQL, interrupted acknowledgement,
read-only reconciliation, causal rotation/omission, and two consumer processes across a PostgreSQL
restart. The fixture attestation is explicitly seeded independently and
removed after the run. It does not qualify a production continuity source.
Checkout-local module replacements are for verification, not a private
distribution claim. Race timing and microbenchmarks are not capacity claims.

## 05E-03C: multiple consumers of one authoritative writer

Select this adapter explicitly. Each process uses its own bounded pool and
trusted authorization, codec and independent continuity wiring. The same
writer must serialize all state transitions for a grant. Do not route reads
used for admission or reconciliation to a stale replica. Exact-byte CAS and
the durable arm, not process locks or clock-based leases, decide ownership.

An explicitly authorized recovery operator may read the admitted checkpoint
and call `FenceInterrupted` with that exact guard and a new unique mutation ID.
It cancels only a still-Prepared attempt or puts an Armed attempt in
non-operational quarantine. Neither action calls OAuth. A conflicting guard
is rejected; there is no takeover from Armed or Quarantined. A lost write
acknowledgment is resolved only by `Reconcile` against a newly admitted exact
snapshot; a confirmed receipt proves the local write, not an OAuth outcome.
Where the application cannot independently admit the snapshot, deny access
and reauthorize. Do not wire this recovery command to an untrusted caller,
a timer, or the generic worker retry engine.

An in-flight external request cannot be recalled by local fencing, and an AT
already released to its owner cannot be recalled by local invalidation.
No remote exactly-once, production continuity, split-brain protection or HA
is claimed. The laboratory uses a separately seeded synthetic witness and
an isolated provider; neither is a production authority.
