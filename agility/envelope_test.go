package agility

import (
	"bytes"
	"errors"
	"testing"
)

func TestPolicyRollout(t *testing.T) {
	suites := []string{Classical, Hybrid, PostQuantum, "extension-test-v1"}
	providers := map[string]Provider{"extension-test-v1": mlkem768{}}
	var keys []Key
	var ciphertexts [][]byte
	var allowed []string
	message := bytes.Repeat([]byte("example payload"), 1024)
	context := []byte("example.com/a")
	for _, suite := range suites {
		generator := suite
		if suite == "extension-test-v1" {
			generator = PostQuantum
		}
		key, err := GenerateKey(suite, generator)
		if err != nil {
			t.Fatal(err)
		}
		key.Suite = suite
		keys = append(keys, key)
		allowed = append(allowed, key.ID)
		client, err := New(Policy{WriteKey: key.ID, ReadKeys: allowed}, keys, providers)
		if err != nil {
			t.Fatal(err)
		}
		sealed, err := client.Seal(message, context)
		if err != nil {
			t.Fatal(err)
		}
		_, actual, id, _, _, ok := parseEnvelope(sealed)
		if !ok || actual != suite || id != key.ID {
			t.Fatalf("write policy selected the wrong route for %s", suite)
		}
		ciphertexts = append(ciphertexts, sealed)
		for _, item := range ciphertexts {
			got, err := client.Open(item, context)
			if err != nil || !bytes.Equal(got, message) {
				t.Fatalf("%s could not read an allowed envelope: %v", suite, err)
			}
		}
	}
	retired, err := New(Policy{ReadKeys: allowed[1:]}, keys, providers)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := retired.Open(ciphertexts[0], context); !errors.Is(err, ErrOpen) {
		t.Fatalf("accepted removed key: %v", err)
	}
	if _, err := retired.Seal(message, context); err == nil {
		t.Fatal("decrypt-only client wrote ciphertext")
	}
}

func TestEnvelopeAuthenticatesRouteAndContext(t *testing.T) {
	key, err := GenerateKey("tenant-a", Hybrid)
	if err != nil {
		t.Fatal(err)
	}
	other := key
	other.ID = "tenant-b"
	client, err := New(Policy{WriteKey: key.ID, ReadKeys: []string{key.ID, other.ID}}, []Key{key, other}, nil)
	if err != nil {
		t.Fatal(err)
	}
	context := []byte("invoices")
	sealed, err := client.Seal(nil, context)
	if err != nil {
		t.Fatal(err)
	}
	if plain, err := client.Open(sealed, context); err != nil || len(plain) != 0 {
		t.Fatalf("empty message: %v", err)
	}
	header, _, _, capsule, _, _ := parseEnvelope(sealed)
	for _, tc := range []struct {
		name   string
		offset int
	}{
		{"version", len(magic) - 1}, {"suite", len(magic) + 1},
		{"key id", len(magic) + 1 + len(key.Suite) + 1 + len(key.ID) - 1},
		{"ml-kem capsule", len(header) - len(capsule)}, {"x25519 capsule", len(header) - 1},
		{"nonce", len(header)}, {"authentication tag", len(sealed) - 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tampered := bytes.Clone(sealed)
			tampered[tc.offset] ^= 3
			if out, err := client.Open(tampered, context); out != nil || !errors.Is(err, ErrOpen) {
				t.Fatalf("accepted tampered envelope: %v", err)
			}
		})
	}
	for size := range sealed {
		if _, err := client.Open(sealed[:size], context); !errors.Is(err, ErrOpen) {
			t.Fatalf("accepted truncated envelope of size %d", size)
		}
	}
	if _, err := client.Open(sealed, []byte("different-context")); !errors.Is(err, ErrOpen) {
		t.Fatalf("accepted wrong context: %v", err)
	}
}

func TestPolicyRejectsInvalidRoutes(t *testing.T) {
	key, err := GenerateKey("active", PostQuantum)
	if err != nil {
		t.Fatal(err)
	}
	malformed := key
	malformed.Public = []byte{1}
	tests := []struct {
		policy Policy
		keys   []Key
	}{
		{Policy{}, []Key{key}},
		{Policy{WriteKey: "missing"}, []Key{key}},
		{Policy{ReadKeys: []string{key.ID, key.ID}}, []Key{key}},
		{Policy{WriteKey: key.ID}, []Key{key, key}},
		{Policy{WriteKey: key.ID}, []Key{malformed}},
		{Policy{WriteKey: "hqc"}, []Key{{ID: "hqc", Suite: "hqc"}}},
	}
	for _, tc := range tests {
		if _, err := New(tc.policy, tc.keys, nil); err == nil {
			t.Fatalf("accepted invalid policy %+v", tc.policy)
		}
	}
}

func TestNewRejectsMismatchedWriteReadPair(t *testing.T) {
	key, err := GenerateKey("current", PostQuantum)
	if err != nil {
		t.Fatal(err)
	}
	unrelated, err := GenerateKey("unrelated", PostQuantum)
	if err != nil {
		t.Fatal(err)
	}
	key.Private = unrelated.Private
	policy := Policy{WriteKey: key.ID, ReadKeys: []string{key.ID}}
	if client, err := New(policy, []Key{key}, nil); err == nil || client != nil {
		t.Fatal("accepted an unrelated public and private key under the same route")
	}
}

func FuzzOpenEnvelope(f *testing.F) {
	key, err := GenerateKey("fuzz-key", PostQuantum)
	if err != nil {
		f.Fatal(err)
	}
	client, err := New(Policy{WriteKey: key.ID, ReadKeys: []string{key.ID}}, []Key{key}, nil)
	if err != nil {
		f.Fatal(err)
	}
	aad := []byte("fuzz-record")
	envelope, err := client.Seal([]byte("known message"), aad)
	if err != nil {
		f.Fatal(err)
	}
	f.Add(envelope)
	f.Add(envelope[:len(envelope)-1])
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, input []byte) {
		plaintext, err := client.Open(input, aad)
		if err != nil && plaintext != nil {
			t.Fatal("failed decryption returned plaintext")
		}
	})
}
