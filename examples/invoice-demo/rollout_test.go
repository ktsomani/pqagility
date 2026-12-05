package invoice

import (
	"context"
	"crypto/ed25519"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"database/sql"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/ktsomani/pqagility/agility"
	generated "github.com/ktsomani/pqagility/examples/invoice-demo/generated"
	"github.com/ktsomani/pqagility/examples/legacy"
	"github.com/ktsomani/pqagility/migrate"
	_ "github.com/lib/pq"
)

const invoice = `{"id":"invoice-001","amount_cents":4200,"currency":"USD"}`

var (
	initialKey = agility.KeyRef{ID: "initial", Suite: agility.PostQuantum}
	rotatedKey = agility.KeyRef{ID: "rotated", Suite: agility.PostQuantum}
)

// Fixed test seeds let a fresh process reopen the restored database. These
// keys are public fixtures and protect only synthetic data.
type fixtureKeys struct{}

func demoKey(ref agility.KeyRef) (*mlkem.DecapsulationKey768, error) {
	if ref != initialKey && ref != rotatedKey {
		return nil, errors.New("unknown demo key")
	}
	seed := sha512.Sum512([]byte("public invoice demo fixture " + ref.ID))
	return mlkem.NewDecapsulationKey768(seed[:])
}

func (fixtureKeys) BindSeal(_ context.Context, ref agility.KeyRef) (agility.ManagedEncapsulator, error) {
	key, err := demoKey(ref)
	if err != nil {
		return nil, err
	}
	public := key.EncapsulationKey()
	return func(context.Context) ([]byte, []byte, error) {
		secret, capsule := public.Encapsulate()
		return secret, capsule, nil
	}, nil
}

func (fixtureKeys) BindOpen(_ context.Context, ref agility.KeyRef) (agility.ManagedDecapsulator, error) {
	key, err := demoKey(ref)
	if err != nil {
		return nil, err
	}
	return func(_ context.Context, capsule []byte) ([]byte, error) { return key.Decapsulate(capsule) }, nil
}

func openDemoDB(t *testing.T) (*sql.DB, context.Context) {
	t.Helper()
	dsn := os.Getenv("PQAGILITY_DEMO_DSN")
	if dsn == "" {
		t.Fatal("PQAGILITY_DEMO_DSN is required")
	}
	db, err := sql.Open("postgres", dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	t.Cleanup(cancel)
	if err := db.PingContext(ctx); err != nil {
		t.Fatal(err)
	}
	return db, ctx
}

func policyController(t *testing.T, db *sql.DB) (*agility.Controller, ed25519.PrivateKey) {
	t.Helper()
	seed := sha256.Sum256([]byte("public invoice demo policy signer"))
	signer := ed25519.NewKeyFromSeed(seed[:])
	c, err := agility.NewController(agility.ControllerConfig{
		Scope: "invoice-demo", Signer: signer.Public().(ed25519.PublicKey),
		AllowedSuites: []string{agility.PostQuantum}, Keys: fixtureKeys{},
		Checkpoint: agility.PostgresCheckpoint{DB: db},
	})
	if err != nil {
		t.Fatal(err)
	}
	return c, signer
}

func apply(ctx context.Context, c *agility.Controller, signer ed25519.PrivateKey, generation uint64, write agility.KeyRef, read ...agility.KeyRef) error {
	policy := agility.PolicyDocument{
		Scope: "invoice-demo", Generation: generation, NotBefore: 1, ExpiresAt: 4102444800,
		Write: &write, Read: read,
	}
	return c.Apply(ctx, policy, ed25519.Sign(signer, policy.SigningBytes()))
}

func controlledService(store records, c *agility.Controller) invoiceService {
	return invoiceService{
		store: store, writeFormat: migrate.EnvelopeV1,
		seal: func(ctx context.Context, msg []byte) ([]byte, error) {
			return c.SealContext(ctx, msg, []byte(invoiceContext))
		},
		open: func(ctx context.Context, r migrate.Record) ([]byte, error) {
			if r.Format != migrate.EnvelopeV1 {
				return nil, errors.New("expected envelope record")
			}
			return c.OpenContext(ctx, r.Ciphertext, r.AssociatedData)
		},
	}
}

func request(t *testing.T, ctx context.Context, service invoiceService, method, payload string, status int) string {
	t.Helper()
	server := httptest.NewServer(service.routes())
	defer server.Close()
	r, err := http.NewRequestWithContext(ctx, method, server.URL+"/invoice", strings.NewReader(payload))
	if err != nil {
		t.Fatal(err)
	}
	response, err := server.Client().Do(r)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	body, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatal(err)
	}
	if response.StatusCode != status {
		t.Fatalf("%s /invoice got HTTP %d, want %d: %s", method, response.StatusCode, status, body)
	}
	return string(body)
}

func requireInvoice(t *testing.T, ctx context.Context, service invoiceService) {
	t.Helper()
	if result := request(t, ctx, service, http.MethodGet, "", http.StatusOK); result != invoice {
		t.Fatal("invoice changed during rollout")
	}
}

func TestInvoiceRollout(t *testing.T) {
	db, ctx := openDemoDB(t)
	schema, err := os.ReadFile("../../deploy/postgres-checkpoint.sql")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, string(schema)); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, `CREATE TABLE invoices (
id text PRIMARY KEY, revision bigint NOT NULL, format text NOT NULL, ciphertext bytea NOT NULL)`); err != nil {
		t.Fatal(err)
	}
	store := records{db: db}
	c, signer := policyController(t, db)
	activate := func(t *testing.T, generation uint64, write agility.KeyRef, read ...agility.KeyRef) {
		t.Helper()
		if err := apply(ctx, c, signer, generation, write, read...); err != nil {
			t.Fatal(err)
		}
	}
	stored := func(t *testing.T) migrate.Record {
		t.Helper()
		row, err := store.Read(ctx, invoiceID)
		if err != nil {
			t.Fatal(err)
		}
		return row
	}
	private, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	initial, err := demoKey(initialKey)
	if err != nil {
		t.Fatal(err)
	}
	initialClient, err := agility.New(
		agility.Policy{WriteKey: initialKey.ID, ReadKeys: []string{initialKey.ID}},
		[]agility.Key{{ID: initialKey.ID, Suite: initialKey.Suite, Public: initial.EncapsulationKey().Bytes(), Private: initial.Bytes()}}, nil,
	)
	if err != nil {
		t.Fatal(err)
	}
	signedService := controlledService(store, c)
	var beforeRotation, fromRollback migrate.Record
	if !t.Run("LegacyHTTP", func(t *testing.T) {
		service := invoiceService{
			store: store, writeFormat: migrate.LegacyOAEP256,
			seal: func(_ context.Context, msg []byte) ([]byte, error) { return legacy.Encrypt(&private.PublicKey, msg) },
			open: func(_ context.Context, r migrate.Record) ([]byte, error) {
				return legacy.Decrypt(private, r.Ciphertext)
			},
		}
		request(t, ctx, service, http.MethodPut, invoice, http.StatusNoContent)
		requireInvoice(t, ctx, service)
	}) {
		return
	}
	if !t.Run("RewriteAndRewrap", func(t *testing.T) {
		activate(t, 1, initialKey, initialKey)
		changed, err := migrate.Rewrap(ctx, store, c, func(_ context.Context, ciphertext []byte) ([]byte, error) {
			return legacy.Decrypt(private, ciphertext)
		}, invoiceID)
		if err != nil || !changed || stored(t).Format != migrate.EnvelopeV1 {
			t.Fatalf("legacy conversion failed: %v", err)
		}
		rewritten := invoiceService{
			store: store, writeFormat: migrate.EnvelopeV1,
			seal: func(_ context.Context, msg []byte) ([]byte, error) { return generated.Encrypt(initialClient, msg) },
			open: func(_ context.Context, r migrate.Record) ([]byte, error) {
				return generated.Decrypt(initialClient, r.Ciphertext)
			},
		}
		requireInvoice(t, ctx, rewritten)
		request(t, ctx, rewritten, http.MethodPut, invoice, http.StatusNoContent)
		requireInvoice(t, ctx, signedService)
		beforeRotation = stored(t)
	}) {
		return
	}
	if !t.Run("RotateReadersFirst", func(t *testing.T) {
		activate(t, 2, initialKey, initialKey, rotatedKey)
		activate(t, 3, rotatedKey, initialKey, rotatedKey)
		requireInvoice(t, ctx, signedService)
		request(t, ctx, signedService, http.MethodPut, invoice, http.StatusNoContent)
		row := stored(t)
		if _, err := initialClient.Open(row.Ciphertext, row.AssociatedData); !errors.Is(err, agility.ErrOpen) {
			t.Fatalf("rotation did not change the write key: %v", err)
		}
		requireInvoice(t, ctx, signedService)
	}) {
		return
	}
	if !t.Run("SignedRollback", func(t *testing.T) {
		activate(t, 4, initialKey, initialKey, rotatedKey)
		requireInvoice(t, ctx, signedService)
		request(t, ctx, signedService, http.MethodPut, invoice, http.StatusNoContent)
		fromRollback = stored(t)
		if got, err := initialClient.Open(fromRollback.Ciphertext, fromRollback.AssociatedData); err != nil || string(got) != invoice {
			t.Fatalf("rollback did not restore the initial writer: %v", err)
		}
		if err := apply(ctx, c, signer, 3, rotatedKey, initialKey, rotatedKey); !errors.Is(err, agility.ErrPolicyRollback) {
			t.Fatalf("accepted a stale write policy: %v", err)
		}
	}) {
		return
	}
	t.Run("RetireOldKey", func(t *testing.T) {
		activate(t, 5, rotatedKey, initialKey, rotatedKey)
		request(t, ctx, signedService, http.MethodPut, invoice, http.StatusNoContent)
		activate(t, 6, rotatedKey, rotatedKey)
		for _, row := range []migrate.Record{beforeRotation, fromRollback} {
			if _, err := c.OpenContext(ctx, row.Ciphertext, row.AssociatedData); !errors.Is(err, agility.ErrOpen) {
				t.Fatalf("retired key decrypted an old envelope: %v", err)
			}
		}
		requireInvoice(t, ctx, signedService)
	})
}

func TestInvoiceRestore(t *testing.T) {
	db, ctx := openDemoDB(t)
	c, signer := policyController(t, db)
	if err := apply(ctx, c, signer, 5, rotatedKey, initialKey, rotatedKey); !errors.Is(err, agility.ErrPolicyRollback) {
		t.Fatalf("restored checkpoint accepted an older generation: %v", err)
	}
	if err := apply(ctx, c, signer, 6, rotatedKey, rotatedKey); err != nil {
		t.Fatal(err)
	}
	requireInvoice(t, ctx, controlledService(records{db: db}, c))
	t.Log("A fresh process opened the restored invoice and enforced generation 6.")
}
