package agility

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"time"
)

const MaxReadRoutes = 128

var (
	ErrPolicyUnavailable = errors.New("no currently valid policy")
	ErrPolicyRollback    = errors.New("stale or conflicting policy generation")
)

// KeyRef identifies an immutable key version in a managed key service.
type KeyRef struct {
	ID    string `json:"id"`
	Suite string `json:"suite"`
}

type ManagedEncapsulator func(context.Context) (shared, capsule []byte, err error)
type ManagedDecapsulator func(context.Context, []byte) (shared []byte, err error)

// ManagedKeys binds cryptographic operations by key version. Adapters must
// verify the handle's suite, enforce access control, and honor cancellation.
// Bound operations must support concurrent use, treat capsules as read-only,
// and return fresh, owned 32-byte secrets. Private keys can stay in the service.
type ManagedKeys interface {
	BindSeal(context.Context, KeyRef) (ManagedEncapsulator, error)
	BindOpen(context.Context, KeyRef) (ManagedDecapsulator, error)
}

// PolicyDocument routes encryption for one deployment scope. Times are Unix
// seconds, with an inclusive start and an exclusive expiry.
type PolicyDocument struct {
	Scope      string   `json:"scope"`
	Generation uint64   `json:"generation"`
	NotBefore  int64    `json:"not_before"`
	ExpiresAt  int64    `json:"expires_at"`
	Write      *KeyRef  `json:"write,omitempty"`
	Read       []KeyRef `json:"read"`
}

// SigningBytes defines the v1 policy signature input. Sign these bytes with the
// deployment's Ed25519 policy key. Read route order is part of the signature.
func (p PolicyDocument) SigningBytes() []byte {
	payload, err := json.Marshal(p)
	if err != nil {
		panic(err) // PolicyDocument has only JSON-native fields.
	}
	return append([]byte("pqagility/policy/v1\x00"), payload...)
}

// PolicyCheckpoint records the highest accepted generation and its digest per
// scope. Accept must atomically and durably record newer generations, permit
// an exact replay for restart recovery, and reject older generations or a
// different digest at the same generation. A failed call prevents publication.
type PolicyCheckpoint interface {
	Accept(ctx context.Context, scope string, generation uint64, digest [32]byte) error
}

type ControllerConfig struct {
	Scope         string
	Signer        ed25519.PublicKey
	AllowedSuites []string
	Keys          ManagedKeys
	Checkpoint    PolicyCheckpoint
}

// Controller atomically replaces active routing after authenticating policy,
// binding its key handles and committing the generation checkpoint.
type Controller struct {
	scope      string
	signer     ed25519.PublicKey
	allowed    map[string]bool
	keys       ManagedKeys
	checkpoint PolicyCheckpoint
	now        func() time.Time
	update     sync.Mutex
	active     atomic.Pointer[activePolicy]
}

type activePolicy struct {
	generation uint64
	notBefore  int64
	expiresAt  int64
	client     *Client
}

func NewController(config ControllerConfig) (*Controller, error) {
	if !validToken(config.Scope) || len(config.Signer) != ed25519.PublicKeySize ||
		config.Keys == nil || config.Checkpoint == nil || len(config.AllowedSuites) == 0 {
		return nil, errors.New("controller requires a scope, trusted signer, suite allowlist, managed keys, and checkpoint")
	}
	allowed := make(map[string]bool)
	for _, suite := range config.AllowedSuites {
		if !validToken(suite) || allowed[suite] {
			return nil, fmt.Errorf("invalid or duplicate allowed suite %q", suite)
		}
		allowed[suite] = true
	}
	return &Controller{
		scope: config.Scope, signer: append(ed25519.PublicKey(nil), config.Signer...), allowed: allowed,
		keys: config.Keys, checkpoint: config.Checkpoint, now: time.Now,
	}, nil
}

// Apply verifies and activates a policy. A checkpoint error suspends new
// operations because acceptance may be ambiguous. Operations already started
// retain their snapshot.
func (c *Controller) Apply(ctx context.Context, document PolicyDocument, signature []byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	c.update.Lock()
	defer c.update.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	if document.Scope != c.scope || document.Generation == 0 || len(document.Read) > MaxReadRoutes ||
		(document.Write == nil && len(document.Read) == 0) || !c.validAt(document.NotBefore, document.ExpiresAt) {
		return errors.New("invalid policy scope, validity window, generation, or route count")
	}
	current := c.active.Load()
	if current != nil && (document.Generation < current.generation ||
		(document.Generation == current.generation && current.client != nil)) {
		return ErrPolicyRollback
	}
	seen := make(map[string]bool)
	for _, ref := range document.Read {
		if !c.validRef(ref) || seen[ref.ID] || (document.Write != nil && ref.ID == document.Write.ID && ref.Suite != document.Write.Suite) {
			return errors.New("invalid or conflicting read route")
		}
		seen[ref.ID] = true
	}
	if document.Write != nil && !c.validRef(*document.Write) {
		return errors.New("invalid write route")
	}
	signed := document.SigningBytes()
	if !ed25519.Verify(c.signer, signed, signature) {
		return errors.New("invalid policy signature")
	}
	client, err := c.bind(ctx, document)
	if err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if !c.validAt(document.NotBefore, document.ExpiresAt) {
		return ErrPolicyUnavailable
	}
	if err := c.checkpoint.Accept(ctx, c.scope, document.Generation, sha256.Sum256(signed)); err != nil {
		if current != nil {
			c.active.Store(&activePolicy{generation: current.generation})
		}
		return fmt.Errorf("commit policy checkpoint: %w", err)
	}
	// Once durable acceptance succeeds, publish its snapshot even if the call's
	// context was canceled during the commit. Requests recheck policy expiry.
	c.active.Store(&activePolicy{document.Generation, document.NotBefore, document.ExpiresAt, client})
	return nil
}

func (c *Controller) bind(ctx context.Context, document PolicyDocument) (*Client, error) {
	client := &Client{read: make(map[string]readRoute)}
	if document.Write != nil {
		ref := *document.Write
		seal, err := c.keys.BindSeal(ctx, ref)
		if err != nil || seal == nil {
			return nil, fmt.Errorf("could not bind write key %q", ref.ID)
		}
		client.writeID, client.writeSuite, client.seal = ref.ID, ref.Suite, seal
	}
	for _, ref := range document.Read {
		open, err := c.keys.BindOpen(ctx, ref)
		if err != nil || open == nil {
			return nil, fmt.Errorf("could not bind read key %q", ref.ID)
		}
		client.read[ref.ID] = readRoute{suite: ref.Suite, open: open}
	}
	if client.seal != nil && client.read[client.writeID].open != nil {
		aad := []byte("pqagility/policy-key-check/v1")
		probe, err := client.SealContext(ctx, nil, aad)
		if err != nil {
			return nil, fmt.Errorf("write key %q failed the readiness check", client.writeID)
		}
		plaintext, err := client.OpenContext(ctx, probe, aad)
		defer clear(plaintext)
		if err != nil || len(plaintext) != 0 {
			return nil, fmt.Errorf("could not verify the key pair for %q", client.writeID)
		}
	}
	return client, nil
}

func (c *Controller) validRef(ref KeyRef) bool {
	return validToken(ref.ID) && c.allowed[ref.Suite]
}

func (c *Controller) validAt(start, expiry int64) bool {
	now := c.now().Unix()
	return start <= now && now < expiry
}

func (c *Controller) current() (*activePolicy, error) {
	policy := c.active.Load()
	if policy == nil || policy.client == nil || !c.validAt(policy.notBefore, policy.expiresAt) {
		return nil, ErrPolicyUnavailable
	}
	return policy, nil
}

// ActiveGeneration reports the live generation for readiness and rollout
// acknowledgements. It fails when requests would be rejected for policy state.
func (c *Controller) ActiveGeneration() (uint64, error) {
	policy, err := c.current()
	if err != nil {
		return 0, err
	}
	return policy.generation, nil
}

func (c *Controller) SealContext(ctx context.Context, plaintext, associatedData []byte) ([]byte, error) {
	policy, err := c.current()
	if err != nil {
		return nil, err
	}
	return policy.client.SealContext(ctx, plaintext, associatedData)
}

func (c *Controller) OpenContext(ctx context.Context, envelope, associatedData []byte) ([]byte, error) {
	policy, err := c.current()
	if err != nil {
		return nil, err
	}
	return policy.client.OpenContext(ctx, envelope, associatedData)
}
