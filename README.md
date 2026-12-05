# Semantic Crypto Migration & Agility Middleware

This Go prototype inventories RSA and ECDSA calls, proposes a migration for paired RSA-OAEP wrappers, and provides a policy-driven recipient-encryption SDK. It runs locally with Go 1.24+ and the standard library. PR scans also use Git.

## GitHub distribution

The [invoice migration demo](https://github.com/ktsomani/pqagility/actions/workflows/invoice-demo.yml) runs on GitHub Actions. Open a completed run to see the scan findings, generated source, and test results for rotation, rollback, and backup restore. The demo uses a synthetic invoice, software fixture keys, and the experimental pqagility envelope.

GitHub Actions tests on Linux and Windows using Go 1.27. Pushing a version tag such as `v0.1.0-alpha.1` also creates a draft GitHub release after CI passes, with CLI archives for Linux, macOS, and Windows and SHA-256 checksums. Publishing the draft is a separate release step.

Install from source with `go install github.com/ktsomani/pqagility/cmd/pqagility@latest`. A CLI downloaded from a release also needs a local Go toolchain for standard-library type information. Set `GOROOT` to the output of `go env GOROOT` before running a downloaded CLI. The scanner reports an error if it cannot resolve an RSA or ECDSA import.

## Try it

Run these commands from the module directory.

```sh
go test ./...
go run ./cmd/pqagility scan ./examples
go run ./cmd/pqagility rewrite --context example.com/billing/invoice/v1 ./examples/legacy/crypto.go
go run ./examples/rollout
```

The rewrite prints complete Go source to stdout. Review it before replacing the original file. The rollout example moves through three JSON policies and decrypts the messages written under every previously allowed policy.

To scan a PR checkout, check out the PR head and make the base ref and its history available locally. Pass the base ref and repository directory to the CLI.

```sh
pqagility scan --base origin/main .
```

This compares the commits at the merge base and HEAD, reads the committed versions of changed regular Go files, and returns JSON findings with repository-relative path, line, column, resolved symbol, operation, and guidance. Findings cover the full changed file. To build the CLI for use in another directory, run `go build -o pqagility.exe ./cmd/pqagility` on Windows or `go build -o pqagility ./cmd/pqagility` elsewhere. The CLI can run as a CI step on a PR checkout. Use a trusted build of the scanner when scanning untrusted changes.

## What the rewrite migrates

The planner matches a single standalone file containing two functions and three imports. Both wrappers must directly return Go's RSA-OAEP/SHA-256 calls with the default random reader, a nil label, and forwarded key and payload parameters. The planner checks bindings and function types, including import aliases, and preserves the package and function names. It rejects other shapes, comments, and build constraints. Generated wrappers use `*agility.Client` as their first argument and share the context supplied to the CLI.

The initial integration changes how callers obtain their encryption and decryption capability. Inject a configured client into both endpoints, provision the recipient key pair, and coordinate the new wire format with all readers and writers. Use a stable context unique to the data domain. Bind tenant, purpose, or record identity as context where the application requires that isolation.

For a local trial in a separate Go module, add the SDK as a local dependency from that application's module directory. Use the absolute path to this prototype.

```sh
go mod edit -require=github.com/ktsomani/pqagility@v0.0.0 "-replace=github.com/ktsomani/pqagility=/absolute/path/pqagility"
```

Raw RSA-OAEP ciphertext predates the SDK format. For stored data, route it through the existing reader using trusted format metadata and migrate it with a read-and-reseal job. Keep the historical reader until data and readers have cut over. For the SDK's own format, deploy readers with both key IDs first, activate the new write key second, and remove old read keys after data retention or re-encryption allows it. Each read selects one route by the version, suite, and key ID, with the suite and key ID authenticated by the envelope.

The scanner uses file-local type checking with Go toolchain packages and resolves direct calls when sufficient type information is available. Cross-file and indirect calls, interfaces, alternate packages, and non-Go projects can escape detection. ECDSA and RSA signing findings explain the manual migration of signers, verifiers, and signed formats.

## Runtime policy

The SDK binds a key to a suite and builds an immutable client snapshot. Construct and replace that snapshot when trusted policy changes. `write_key` selects the sole key for new ciphertext. `read_keys` admits current and older ciphertext by key ID, including older keys in the same suite. Writers can receive only public key material and readers only private key material. Use unique key IDs for distinct key versions.

| Policy stage | Suite | Key establishment |
| --- | --- | --- |
| Classical | `rsa-oaep-sha256-v1` | RSA-OAEP wraps a fresh 32-byte secret under a protocol-specific label |
| Hybrid | `xwing-draft11` | X-Wing combines ML-KEM-768 and X25519 |
| Pure PQC | `ml-kem-768` | FIPS 203 ML-KEM-768 encapsulates a 32-byte secret |
| Future suite | Versioned provider ID | A registered provider binds public and private operations behind the same SDK API |

The Go example reads policy from JSON. An application using the SDK handles distribution of authenticated policy and key material. `GenerateKey` generates example and development keys for the three built-in suites. Bring a separately implemented and reviewed provider to use HQC when an appropriate implementation is available. The same application-facing `Seal` and `Open` calls apply.

For a deployment that consumes signed policies, use `agility.Controller` with managed key handles and a durable generation checkpoint. For stored RSA-OAEP data, `migrate.Rewrap` authenticates already-migrated records and atomically replaces legacy ciphertext and its format. The [deployment and migration runbook](DEPLOYMENT.md) covers configuration, rollout, and verification.

## Envelope and review boundary

The prototype uses a project-specific binary format. The header is a four-byte magic/version, a single-byte length and suite ID, a single-byte length and key ID, and a two-byte big-endian length and encapsulation. HKDF-SHA-256 derives a 32-byte AEAD key from the shared secret, the header and context transcript, and a fixed domain label. AES-256-GCM authenticates the header and caller-provided context and appends its 16-byte tag to the ciphertext. Go's GCM API prepends a random 12-byte nonce. Plaintext is limited to 16 MiB, and the context to 64 KiB. Recipient encryption authenticates the envelope bytes and supplied context. Sender identity requires an application-level authentication mechanism.

Go provides RSA, ML-KEM, X25519, HKDF, and AES-GCM. The X-Wing adapter composes those primitives using the pinned draft construction and rejects low-order X25519 inputs using Go's ECDH behavior. Go documents that AES-GCM's constant-time behavior depends on hardware support. Functional tests do not establish end-to-end constant-time execution. The code and wire format require independent security and deployment review before production use.

NIST publishes ML-KEM as FIPS 203 and ML-DSA as FIPS 204. NIST lists HQC as an additional KEM and FN-DSA/FIPS 206 as a signature standard in development. These are separate policy decisions, and HQC's availability does not itself require replacing ML-KEM. [NIST PQC standardization](https://csrc.nist.gov/projects/post-quantum-cryptography/post-quantum-cryptography-standardization)

- Guidance for using KEMs to establish symmetric keys. [NIST SP 800-227](https://csrc.nist.gov/pubs/sp/800/227/final)
- Hybrid combiner and Appendix C test vector used in the SDK. [X-Wing draft revision 11](https://datatracker.ietf.org/doc/html/draft-connolly-cfrg-xwing-kem-11#appendix-C)
- Hardware conditions for constant-time AES and GHASH. [Go crypto/aes documentation](https://go.dev/src/crypto/aes/aes.go)
