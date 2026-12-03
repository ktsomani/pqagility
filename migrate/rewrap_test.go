package migrate

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"errors"
	"testing"

	"github.com/ktsomani/pqagility/agility"
)

type testRecordStore struct {
	record   Record
	conflict bool
	saves    int
}

func (s *testRecordStore) Read(_ context.Context, _ string) (Record, error) {
	return s.record, nil
}

func (s *testRecordStore) CompareAndSwap(_ context.Context, _, revision string, format RecordFormat, data []byte) (bool, error) {
	if s.conflict || s.record.Revision != revision {
		return false, nil
	}
	s.saves++
	s.record.Revision = "migrated"
	s.record.Format = format
	s.record.Ciphertext = bytes.Clone(data)
	return true, nil
}

func TestLegacyRewrapRehearsal(t *testing.T) {
	ctx := context.Background()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	payload := []byte("legacy invoice payload")
	legacy, err := rsa.EncryptOAEP(sha256.New(), rand.Reader, &key.PublicKey, payload, nil)
	if err != nil {
		t.Fatal(err)
	}
	newKey, err := agility.GenerateKey("hybrid-1", agility.Hybrid)
	if err != nil {
		t.Fatal(err)
	}
	client, err := agility.New(agility.Policy{WriteKey: newKey.ID, ReadKeys: []string{newKey.ID}}, []agility.Key{newKey}, nil)
	if err != nil {
		t.Fatal(err)
	}
	initial := Record{"original", LegacyOAEP256, legacy, []byte("billing/tenant-a/record-1")}
	store := &testRecordStore{record: initial, conflict: true}
	calls := 0
	opener := func(_ context.Context, ciphertext []byte) ([]byte, error) {
		calls++
		return rsa.DecryptOAEP(sha256.New(), rand.Reader, key, ciphertext, nil)
	}
	if changed, err := Rewrap(ctx, store, client, opener, "record-1"); changed || !errors.Is(err, ErrRecordChanged) || store.saves != 0 {
		t.Fatal("failed to preserve a conflicting record", err)
	}
	store.conflict = false
	if changed, err := Rewrap(ctx, store, client, opener, "record-1"); !changed || err != nil || store.saves != 1 {
		t.Fatal("legacy rewrap failed", err)
	}
	if got, err := client.Open(store.record.Ciphertext, initial.AssociatedData); err != nil || !bytes.Equal(got, payload) {
		t.Fatal("migrated ciphertext failed application read", err)
	}
	if _, err := client.Open(store.record.Ciphertext, []byte("billing/tenant-b/record-1")); !errors.Is(err, agility.ErrOpen) {
		t.Fatal("new envelope was readable in the wrong tenant", err)
	}
	if changed, err := Rewrap(ctx, store, client, opener, "record-1"); changed || err != nil || calls != 2 || store.saves != 1 {
		t.Fatal("retry was not idempotent", err)
	}
	store.record.Ciphertext = legacy
	if changed, err := Rewrap(ctx, store, client, opener, "record-1"); changed || !errors.Is(err, agility.ErrOpen) || calls != 2 {
		t.Fatal("envelope read failure fell back to legacy RSA", err)
	}
}

type wrongPlaintextClient struct{ EnvelopeClient }

func (wrongPlaintextClient) OpenContext(context.Context, []byte, []byte) ([]byte, error) {
	return []byte("wrong plaintext"), nil
}

func TestRewrapPreservesLegacyWhenDestinationVerificationFails(t *testing.T) {
	key, err := agility.GenerateKey("destination", agility.PostQuantum)
	if err != nil {
		t.Fatal(err)
	}
	writer, err := agility.New(agility.Policy{WriteKey: key.ID}, []agility.Key{key}, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name   string
		client EnvelopeClient
	}{
		{"destination cannot open", writer},
		{"destination returns different plaintext", wrongPlaintextClient{writer}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			initial := Record{"original", LegacyOAEP256, []byte("legacy ciphertext"), []byte("record-1")}
			store := &testRecordStore{record: initial}
			opener := func(context.Context, []byte) ([]byte, error) { return []byte("original plaintext"), nil }
			changed, err := Rewrap(context.Background(), store, tc.client, opener, "record-1")
			if changed || err == nil || store.saves != 0 || store.record.Format != LegacyOAEP256 ||
				!bytes.Equal(store.record.Ciphertext, initial.Ciphertext) {
				t.Fatalf("wrote an unverified replacement: changed=%v saves=%d err=%v", changed, store.saves, err)
			}
		})
	}
}
