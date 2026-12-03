# Deployment and migration runbook

## Policy and key services

Configure an `agility.Controller` for each deployment scope. Pin the Ed25519 verification key in trusted deployment configuration, configure an explicit suite allowlist, and keep the signing key with the policy issuer. The issuer signs `PolicyDocument.SigningBytes()`. Deliver the document and detached signature together. Restrict distribution and rotation of signing trust to the deployment control plane. Use distinct scopes for separate environments or different reader and writer fleets.

Implement `agility.ManagedKeys` against the actual key service. Map signed key IDs to immutable key versions and verify that the service supports the suite named by the policy. Bind only the public or private operation requested by the controller. Set request deadlines and restrict service identities to the relevant handles. The provider can retain private key material, while the envelope SDK still receives the shared secret and processes plaintext in the application.

The controller validates policy scope, signer, time window, route count, suite allowlist, and key handles before activation. If the write key is also a read key, it checks the pair with an envelope round trip. When a checkpoint request fails, it suspends new operations until a valid policy can be confirmed. Once accepted, a snapshot is immutable. Refresh or drain stale replicas during rollout, since each replica applies its own policy and operations already admitted can finish on the previous snapshot. Use a trusted clock and short policy validity windows appropriate for the refresh interval.

Apply [the PostgreSQL schema](deploy/postgres-checkpoint.sql) and pass the application's `*sql.DB` to `agility.PostgresCheckpoint`. Configure durable commits and protect the checkpoint database from rollback or deletion. Use an application role with the required select, insert, and update privileges on the checkpoint table. Seed a new scope from the authoritative current signed policy. On restore, recover the highest committed generation and digest before serving requests. An exact document retry is accepted by the checkpoint for restart and ambiguous commit recovery. An older generation or a different document with the same generation is rejected. For an approved operational rollback, sign the intended routes in a higher generation.

The adapter uses one PostgreSQL statement with a conditional upsert. An update to a conflicting row is allowed only for a higher generation or an exact digest match at the existing generation. [PostgreSQL INSERT documentation](https://www.postgresql.org/docs/18/sql-insert.html)

## Rehearse the RSA cutover

1. Inventory direct RSA encryption callers, readers, key versions, and ciphertext stores. Record the RSA hash and label for each data class. Keep the legacy decrypt operation scoped to the migration worker and the legacy read path.
2. Add an authoritative format marker and revision to each stored record. Keep the record context stable across normal reads and migration, with the tenant, purpose, and record identity bound as needed. The marker and revision are trusted storage metadata. Raw RSA-OAEP does not establish sender identity, so limit migration to records whose original access and provenance controls you trust.
3. Provision the destination key and deploy readers for both formats. Verify the new policy generation on every relevant replica with `Controller.ActiveGeneration` before activating new envelope writes. Inject the signed controller's context-aware operations into the application.
4. Run `migrate.Rewrap` over a small eligible batch. Give the worker access to the destination reader so it can recover and compare the plaintext before committing the replacement. Its store adapter must atomically compare revisions and replace the format and ciphertext together. An already-migrated record is authenticated and left in place. Retry revision conflicts by reading the current record. Track counts for migrated, unchanged, conflicted, unreadable, and failed records without logging plaintext or keys.
5. Expand after confirming application reads, conflict recovery, restart behavior, and business-level record counts. Check backup restoration and any retention windows before removing legacy reads or key access. Keep historical SDK keys readable until their remaining envelopes are re-encrypted or retired. A policy change alone does not rewrite stored ciphertext.

Run the local checks from the module directory.

```sh
go test ./...
go vet ./...
go test ./agility -run '^$' -fuzz '^FuzzOpenEnvelope$' -fuzztime 10s -parallel 2
go test -race ./agility ./migrate
go run ./examples/rollout
```

The signed rotation test uses an in-memory checkpoint and local development keys. It exercises invalid signatures, ambiguous commit recovery, rollback rejection, retirement, and expiry. The legacy rehearsal uses real software RSA-OAEP and X-Wing with an in-memory record store. It exercises revision conflicts, retries, authenticated reads, and rejection of wrong record context.

The Go checkpoint adapter also passed a live test against PostgreSQL 18.7 in Docker. Concurrent writers preserved the highest generation and its digest. After restarting the container, the adapter rejected an older generation and a conflicting digest, accepted an exact replay, and advanced to a new generation.

An end-to-end rehearsal on PostgreSQL 18.7 used a synthetic RSA-OAEP record, a PostgreSQL-backed record store, and software ML-KEM-768 fixture keys. It verified that a revision conflict preserved the stored ciphertext, a retry completed the migration, and a second retry authenticated the envelope without rewriting it. Signed policies exercised reader-first rotation, rollback with a higher generation, and key retirement. After a `pg_dump` and `pg_restore` into a fresh database, a separate process recovered the record and rejected a stale policy generation.

## Production acceptance

The production decision requires independent cryptographic review of the envelope, key binding, failure behavior, and timing on the actual deployment platform. The X-Wing suite uses a pinned Internet-Draft. Enable it only with the approval and interoperability evidence required for that environment. [X-Wing status](https://datatracker.ietf.org/doc/draft-connolly-cfrg-xwing-kem/)

Target-environment acceptance also requires a live checkpoint test covering concurrent writers, restart and database restore, a managed-key integration test with non-exportable keys, and a staged rehearsal against the application's real callers and storage adapter. Capture replica policy acknowledgements and demonstrate revocation and rollback within the deployment's operational requirements. [NIST crypto agility guidance](https://csrc.nist.gov/pubs/cswp/39/upd1/considerations-for-achieving-crypto-agility/final)
