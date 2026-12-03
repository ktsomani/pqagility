package agility

import (
	"bytes"
	"context"
	"errors"
	"fmt"
)

// Encapsulator creates a fresh secret and its encapsulation.
type Encapsulator func() (shared, capsule []byte, err error)

// Decapsulator recovers a secret from a read-only encapsulation.
type Decapsulator func(capsule []byte) (shared []byte, err error)

// Provider supplies a versioned suite and validates keys during binding.
// Bound operations must be safe for concurrent use. Shared secrets must be
// fresh, owned 32-byte slices that the client may erase.
type Provider interface {
	BindPublic(public []byte) (Encapsulator, error)
	BindPrivate(private []byte) (Decapsulator, error)
}

// Key binds a key ID to one suite. A writer needs Public and a reader needs
// Private. Populate each from authenticated key provisioning.
type Key struct {
	ID      string
	Suite   string
	Public  []byte
	Private []byte
}

// Policy names one key for new writes and explicitly allows keys for reads.
// An empty write key creates a decrypt-only client.
type Policy struct {
	WriteKey string   `json:"write_key"`
	ReadKeys []string `json:"read_keys"`
}

// Client is a policy and key snapshot safe for concurrent operations.
// To rotate, construct a new Client and replace the application's snapshot.
type Client struct {
	writeID    string
	writeSuite string
	seal       ManagedEncapsulator
	read       map[string]readRoute
}

type readRoute struct {
	suite string
	open  ManagedDecapsulator
}

// New validates policy routes. Additional providers can implement future suites
// without changing the application-facing encryption API.
func New(policy Policy, keys []Key, extra map[string]Provider) (*Client, error) {
	c := &Client{writeID: policy.WriteKey, read: make(map[string]readRoute)}
	providers := builtinProviders()
	for name, provider := range extra {
		if !validToken(name) || provider == nil || providers[name] != nil {
			return nil, fmt.Errorf("invalid or duplicate suite %q", name)
		}
		providers[name] = provider
	}
	keyring := make(map[string]Key)
	for _, key := range keys {
		if !validToken(key.ID) || providers[key.Suite] == nil || keyring[key.ID].ID != "" {
			return nil, fmt.Errorf("invalid key ID, duplicate key, or unsupported suite for %q", key.ID)
		}
		keyring[key.ID] = key
	}
	if c.writeID != "" {
		key := keyring[c.writeID]
		if len(key.Public) == 0 {
			return nil, fmt.Errorf("write key %q requires a public key", c.writeID)
		}
		seal, err := providers[key.Suite].BindPublic(bytes.Clone(key.Public))
		if err != nil || seal == nil {
			return nil, fmt.Errorf("invalid public key for %q", key.ID)
		}
		c.writeSuite = key.Suite
		c.seal = func(context.Context) ([]byte, []byte, error) { return seal() }
	}
	for _, id := range policy.ReadKeys {
		key := keyring[id]
		if c.read[id].open != nil || len(key.Private) == 0 {
			return nil, fmt.Errorf("duplicate read key or missing private key for %q", id)
		}
		open, err := providers[key.Suite].BindPrivate(bytes.Clone(key.Private))
		if err != nil || open == nil {
			return nil, fmt.Errorf("invalid private key for %q", key.ID)
		}
		c.read[id] = readRoute{suite: key.Suite, open: func(_ context.Context, capsule []byte) ([]byte, error) {
			return open(capsule)
		}}
	}
	if c.seal == nil && len(c.read) == 0 {
		return nil, errors.New("policy has no encryption or decryption routes")
	}
	if err := c.verifyWriteReadPair(context.Background()); err != nil {
		return nil, err
	}
	return c, nil
}

func (c *Client) verifyWriteReadPair(ctx context.Context) error {
	if c.seal == nil || c.read[c.writeID].open == nil {
		return nil
	}
	aad := []byte("pqagility/policy-key-check/v1")
	probe, err := c.SealContext(ctx, nil, aad)
	if err != nil {
		return fmt.Errorf("write key %q failed the readiness check", c.writeID)
	}
	plaintext, err := c.OpenContext(ctx, probe, aad)
	defer clear(plaintext)
	if err != nil || len(plaintext) != 0 {
		return fmt.Errorf("could not verify the key pair for %q", c.writeID)
	}
	return nil
}

func validToken(token string) bool {
	if len(token) == 0 || len(token) > maxToken {
		return false
	}
	for _, ch := range token {
		if !(ch >= 'a' && ch <= 'z' || ch >= '0' && ch <= '9' || ch == '-' || ch == '_') {
			return false
		}
	}
	return true
}
