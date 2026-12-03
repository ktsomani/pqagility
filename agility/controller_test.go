package agility

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"testing"
	"time"
)

type testManagedKeys map[KeyRef]Key

func (k testManagedKeys) BindSeal(_ context.Context, ref KeyRef) (ManagedEncapsulator, error) {
	if key, ok := k[ref]; ok {
		seal, err := builtinProviders()[ref.Suite].BindPublic(bytes.Clone(key.Public))
		if err == nil {
			return func(context.Context) ([]byte, []byte, error) { return seal() }, nil
		}
	}
	return nil, errors.New("unknown test write key")
}

func (k testManagedKeys) BindOpen(_ context.Context, ref KeyRef) (ManagedDecapsulator, error) {
	if key, ok := k[ref]; ok {
		open, err := builtinProviders()[ref.Suite].BindPrivate(bytes.Clone(key.Private))
		if err == nil {
			return func(_ context.Context, capsule []byte) ([]byte, error) { return open(capsule) }, nil
		}
	}
	return nil, errors.New("unknown test read key")
}

type testCheckpoint struct {
	generation          uint64
	digest              [32]byte
	loseAcknowledgement bool
}

func (s *testCheckpoint) Accept(_ context.Context, _ string, generation uint64, digest [32]byte) error {
	if generation < s.generation || (generation == s.generation && digest != s.digest) {
		return ErrPolicyRollback
	}
	s.generation, s.digest = generation, digest
	if s.loseAcknowledgement {
		return errors.New("simulated connection loss after commit")
	}
	return nil
}

func TestSignedRotationRecoveryAndRevocation(t *testing.T) {
	ctx := context.Background()
	before := time.Unix(10000, 0)
	keyA := KeyRef{ID: "hybrid-1", Suite: Hybrid}
	keyB := KeyRef{ID: "pqc-1", Suite: PostQuantum}
	keys := testManagedKeys{}
	for _, ref := range []KeyRef{keyA, keyB} {
		var err error
		keys[ref], err = GenerateKey(ref.ID, ref.Suite)
		if err != nil {
			t.Fatal(err)
		}
	}
	pub, signer, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	checkpoint := &testCheckpoint{}
	config := ControllerConfig{"billing", pub, []string{Hybrid, PostQuantum}, keys, checkpoint}
	create := func() *Controller {
		c, err := NewController(config)
		if err != nil {
			t.Fatal(err)
		}
		c.now = func() time.Time { return before }
		return c
	}
	controller := create()
	first := PolicyDocument{"billing", 1, 9990, 10100, &keyA, []KeyRef{keyA}}
	second := PolicyDocument{"billing", 2, 9990, 10100, &keyB, []KeyRef{keyA, keyB}}
	third := PolicyDocument{"billing", 3, 9990, 10100, &keyB, []KeyRef{keyB}}
	sign := func(p PolicyDocument) []byte { return ed25519.Sign(signer, p.SigningBytes()) }
	apply := func(p PolicyDocument) {
		t.Helper()
		if err := controller.Apply(ctx, p, sign(p)); err != nil {
			t.Fatal(err)
		}
	}
	aad := []byte("tenant/test/id/1")
	if _, err := controller.SealContext(ctx, nil, aad); !errors.Is(err, ErrPolicyUnavailable) {
		t.Fatal("unconfigured controller accepted writes", err)
	}
	if err := controller.Apply(ctx, first, sign(second)); err == nil || checkpoint.generation != 0 {
		t.Fatal("modified policy was accepted", err)
	}
	apply(first)
	old, err := controller.SealContext(ctx, []byte("old payload"), aad)
	if err != nil {
		t.Fatal(err)
	}
	checkpoint.loseAcknowledgement = true
	if err := controller.Apply(ctx, second, sign(second)); err == nil || checkpoint.generation != 2 {
		t.Fatal("expected ambiguous commit", err)
	}
	if _, err := controller.SealContext(ctx, nil, aad); !errors.Is(err, ErrPolicyUnavailable) {
		t.Fatal("controller kept writing under an ambiguous checkpoint", err)
	}
	checkpoint.loseAcknowledgement = false
	controller = create()
	if err := controller.Apply(ctx, first, sign(first)); !errors.Is(err, ErrPolicyRollback) {
		t.Fatal("restart accepted an earlier generation", err)
	}
	conflict := second
	conflict.ExpiresAt++
	if err := controller.Apply(ctx, conflict, sign(conflict)); !errors.Is(err, ErrPolicyRollback) {
		t.Fatal("restart accepted a conflicting generation", err)
	}
	apply(second)
	if generation, err := controller.ActiveGeneration(); err != nil || generation != second.Generation {
		t.Fatal("replica did not acknowledge the live policy generation", generation, err)
	}
	if got, err := controller.OpenContext(ctx, old, aad); err != nil || string(got) != "old payload" {
		t.Fatal("allowed historical envelope failed after policy rotation", err)
	}
	newCiphertext, err := controller.SealContext(ctx, []byte("fresh"), aad)
	if err != nil {
		t.Fatal(err)
	}
	_, suite, id, _, _, _ := parseEnvelope(newCiphertext)
	if suite != keyB.Suite || id != keyB.ID {
		t.Fatalf("new writer used %s/%s", suite, id)
	}
	apply(third)
	if _, err := controller.OpenContext(ctx, old, aad); !errors.Is(err, ErrOpen) {
		t.Fatal("retired key remained usable", err)
	}
	if _, err := controller.OpenContext(ctx, newCiphertext, aad); err != nil {
		t.Fatal(err)
	}
	before = time.Unix(third.ExpiresAt, 0)
	if _, err := controller.ActiveGeneration(); !errors.Is(err, ErrPolicyUnavailable) {
		t.Fatal("expired generation remained ready", err)
	}
	if _, err := controller.OpenContext(ctx, newCiphertext, aad); !errors.Is(err, ErrPolicyUnavailable) {
		t.Fatal("expired policy remained usable", err)
	}
}
