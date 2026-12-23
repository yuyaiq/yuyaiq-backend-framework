# Valkey enterprise BFF store (opt-in)

Use one explicit, fixed TLS writer per profile and configure the existing
external continuity authority for the exact namespace, epoch, and endpoint
binding. Pass the store to the existing Enterprise BFF options; the optional
federated index requires a stable separate key. This module does not change
the PostgreSQL or memory profiles, move sessions between backends, or select
a replacement writer. Publish no tokens or secrets.

Provision using `Initialize` only for a **never-used** epoch authorized by
the authority. A missing realm otherwise fails closed; reprovisioning a lost
key within a serving epoch is unsafe. Configure no eviction, segregated keys
and credentials, a read-only replica, a non-regressing writer clock, and
independent writer fencing. The application needs EVAL and the operations
invoked by the two fixed scripts (INFO replication, STRLEN, GET, TIME, SET
for its own realm). Use a trusted restricted service identity and a separate
operator identity; the application must not be able to promote replicas.

The bounded reference profile stores a realm as a single record (8 MiB maximum,
10000 transaction/session entries at most, configured per store; 10000
federation markers per category). Mutation and invalidation use one atomic
compare-and-set with the server clock, a revision, and an unchanged input
snapshot held through external continuity verification. This is a
correctness-oriented reference, not a horizontal scalability recommendation.
Expired records are cleaned opportunistically, federation markers fail closed
rather than silently evicting, and conflicts and ambiguous writes are not
retried. Use a resource/capacity plan before deployments. The datastore must
remain trusted for integrity; session metadata and access custody are sealed
by the existing protectors. Authenticated contents do not prove freshness.

Replication, checking ROLE, persistence, or availability alone do not
establish continuity. A deployment must fence the predecessor, reconcile
possible outstanding writes and independently attest the successor's history.
Without that proof keep the epoch unaccredited; use a new, never-used epoch
and reauthenticate only under independently established continuity.
