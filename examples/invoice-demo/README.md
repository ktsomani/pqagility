# A Go invoice service migration

[Passing GitHub Actions run](https://github.com/ktsomani/pqagility/actions/runs/47487837441) · [Verification job](https://github.com/ktsomani/pqagility/actions/runs/47487837441/job/145573504435)

This demonstration uses one synthetic invoice, a small Go HTTP service and PostgreSQL. It uses public fixture keys and pqagility’s experimental envelope.

## Scan

The CLI found both calls in the [legacy Go source](../legacy/crypto.go).

| Location | Finding |
| --- | --- |
| `examples/legacy/crypto.go:10` | `crypto/rsa.EncryptOAEP` |
| `examples/legacy/crypto.go:14` | `crypto/rsa.DecryptOAEP` |

## Proposed rewrite

The rewriter printed the following source. The workflow saved a copy in the demo’s generated package, compiled it, and called both functions through the invoice service.

```go
package legacy

import agility "github.com/ktsomani/pqagility/agility"

func Encrypt(client *agility.Client, payload []byte) ([]byte, error) {
	return client.Seal(payload, []byte("example.org/pqagility/demo/tenant-a/invoice-001"))
}

func Decrypt(client *agility.Client, payload []byte) ([]byte, error) {
	return client.Open(payload, []byte("example.org/pqagility/demo/tenant-a/invoice-001"))
}
```

## What passed

| Check | Observed result |
| --- | --- |
| Legacy service | HTTP wrote and read an RSA-OAEP invoice in PostgreSQL. |
| Rewrite and rewrap | The separate `Rewrap` worker verified the new ciphertext before replacing the row. The generated wrappers then read the migrated invoice and wrote a new envelope. |
| Rotation | Readers accepted both key IDs before writes switched. The invoice remained readable. |
| Rollback | A higher signed policy generation restored the initial write key, retained reads under the rotated key, and rejected the earlier policy. |
| Key retirement | The service read the updated invoice after retiring the initial key and rejected earlier ciphertext under that key. |
| Backup and restore | `pg_dump` and `pg_restore` restored the invoice and policy checkpoint into a fresh PostgreSQL database. A new process read the invoice over HTTP and rejected a stale policy. |

[Rollout and restore tests](rollout_test.go) · [Invoice HTTP handlers](service.go) · [Workflow definition](../../.github/workflows/invoice-demo.yml)
