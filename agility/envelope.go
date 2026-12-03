// Package agility provides policy-selected recipient encryption for versioned envelopes.
package agility

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
)

const (
	magic       = "PQE\x01"
	MaxPayload  = 16 << 20
	MaxContext  = 64 << 10
	maxToken    = 64
	maxCapsule  = 65535
	gcmOverhead = 12 + 16 // NewGCMWithRandomNonce prepends a 96-bit nonce.
	maxHeader   = len(magic) + 1 + maxToken + 1 + maxToken + 2 + maxCapsule
)

// ErrOpen covers malformed envelopes, rejected routes, and authentication failures.
var ErrOpen = errors.New("cannot open envelope")

// Seal encrypts to the policy's active recipient key. Context is authenticated
// and must be supplied identically by the opener.
func (c *Client) Seal(plaintext, associatedData []byte) ([]byte, error) {
	return c.SealContext(context.Background(), plaintext, associatedData)
}

// SealContext passes cancellation and deadlines to the bound key operation.
func (c *Client) SealContext(ctx context.Context, plaintext, associatedData []byte) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if len(plaintext) > MaxPayload || len(associatedData) > MaxContext {
		return nil, errors.New("message or context exceeds envelope limits")
	}
	if c.seal == nil {
		return nil, errors.New("no active encryption key")
	}
	shared, capsule, err := c.seal(ctx)
	defer clear(shared)
	if canceled := ctx.Err(); canceled != nil {
		return nil, canceled
	}
	if err != nil {
		return nil, fmt.Errorf("encapsulate %s: %w", c.writeSuite, err)
	}
	if len(capsule) == 0 || len(capsule) > maxCapsule {
		return nil, errors.New("invalid encapsulation size")
	}
	header := append([]byte(magic), byte(len(c.writeSuite)))
	header = append(header, c.writeSuite...)
	header = append(header, byte(len(c.writeID)))
	header = append(header, c.writeID...)
	header = binary.BigEndian.AppendUint16(header, uint16(len(capsule)))
	header = append(header, capsule...)
	aad := withContext(header, associatedData)
	aead, err := envelopeAEAD(shared, aad)
	if err != nil {
		return nil, err
	}
	return aead.Seal(header, nil, plaintext, aad), nil
}

// Open selects a decryption key through the policy's explicit read allowlist.
func (c *Client) Open(envelope, associatedData []byte) ([]byte, error) {
	return c.OpenContext(context.Background(), envelope, associatedData)
}

// OpenContext passes cancellation and deadlines to the bound key operation.
func (c *Client) OpenContext(ctx context.Context, envelope, associatedData []byte) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if len(associatedData) > MaxContext || len(envelope) > MaxPayload+maxHeader+gcmOverhead {
		return nil, ErrOpen
	}
	header, suite, id, capsule, ciphertext, ok := parseEnvelope(envelope)
	route := c.read[id]
	if !ok || route.suite != suite || route.open == nil {
		return nil, ErrOpen
	}
	shared, err := route.open(ctx, capsule)
	defer clear(shared)
	if canceled := ctx.Err(); canceled != nil {
		return nil, canceled
	}
	if err != nil {
		return nil, ErrOpen
	}
	aad := withContext(header, associatedData)
	aead, err := envelopeAEAD(shared, aad)
	if err != nil {
		return nil, ErrOpen
	}
	plaintext, err := aead.Open(nil, nil, ciphertext, aad)
	if err != nil {
		return nil, ErrOpen
	}
	return plaintext, nil
}

func parseEnvelope(data []byte) (header []byte, suite, id string, capsule, ciphertext []byte, ok bool) {
	rest, found := bytes.CutPrefix(data, []byte(magic))
	if !found {
		return
	}
	suite, rest = takeToken(rest)
	id, rest = takeToken(rest)
	if suite == "" || id == "" || len(rest) < 2 {
		return
	}
	size := int(binary.BigEndian.Uint16(rest))
	rest = rest[2:]
	payloadSize := len(rest) - size - gcmOverhead
	if size == 0 || payloadSize < 0 || payloadSize > MaxPayload {
		return
	}
	capsule, ciphertext = rest[:size], rest[size:]
	return data[:len(data)-len(ciphertext)], suite, id, capsule, ciphertext, true
}

func takeToken(data []byte) (string, []byte) {
	if len(data) < 1 || int(data[0]) > len(data)-1 {
		return "", nil
	}
	end := 1 + int(data[0])
	token := string(data[1:end])
	if !validToken(token) {
		return "", nil
	}
	return token, data[end:]
}

func withContext(header, context []byte) []byte {
	aad := make([]byte, 0, len(header)+4+len(context))
	aad = append(aad, header...)
	aad = binary.BigEndian.AppendUint32(aad, uint32(len(context)))
	return append(aad, context...)
}

func envelopeAEAD(shared, aad []byte) (cipher.AEAD, error) {
	if len(shared) != 32 {
		return nil, errors.New("invalid shared key size")
	}
	transcript := sha256.Sum256(aad)
	key, err := hkdf.Key(sha256.New, shared, transcript[:], "pqagility/v1/aes-256-gcm", 32)
	if err != nil {
		return nil, err
	}
	defer clear(key)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCMWithRandomNonce(block)
}
