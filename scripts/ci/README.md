# YBF private distribution checks

This initial CI validates the ratified pre-release source tree (442 files,
repository ID 1508241262) plus CI-only additions. It is intentionally specific
to v0.1.1-preview.1; changing the approved source or BOM requires a new reviewed
baseline, not suppressing the integrity check.

Run locally with Git, Python 3.13 and Go 1.27.5 on PATH:

```
python -B scripts/ci/test_controls.py
python -B scripts/ci/verify.py
```

CI uses the exact same entry points on Linux and Windows, without persisted
checkout credentials, shared Actions caches, secrets or write permissions.
This is short-test/build coverage, not provisioned integration, production
certification or proof of hosted runner execution. The existing unformatted
valkeybff file is permitted only at its exact approved blob identity.
The 18 module archives/checksums are checked against the simulation BOM;
private coordinates are served by a loopback-only resolver with terminal
404 on unknown private names, no direct VCS fallback, private SumDB exclusions
and public external SumDB verification. The public advisory archive is fetched
fresh as a whole and scanned offline; its actual modified time is reported.
The license inventory verifies upstream file identities, not legal clearance.
Raw logs remain temporary and are not uploaded by CI; stdout is limited to
control statuses and public advisory metadata. Local-only diagnostics can use
`--local-output` outside the checkout; never commit the output or caches.

Release is a separate disabled manual workflow. Three constant-false guards,
read-only permissions, no write implementation, and an unconditional failing
release gate prevent any tag or publish action even if a guard were removed.
The plan fixes the 17-library dependency order and exact version/ref/commit
identity. Future separately authorized implementation must revalidate the
canonical repository, permissions and public visibility, reconcile each exact
annotated tag and authenticated/anonymous Go checksum before proceeding, then
bind the CLI against actual public metadata and release it last in a separate
approved change. Simulated pins are not public evidence. Do not enable this
workflow by simply removing the guards.
