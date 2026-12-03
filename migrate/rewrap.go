package migrate

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"

	"github.com/ktsomani/pqagility/agility"
)

type RecordFormat string

const (
	LegacyOAEP256 RecordFormat = "legacy-rsa-oaep-sha256"
	EnvelopeV1    RecordFormat = "pqagility-envelope-v1"
)

var ErrRecordChanged = errors.New("record changed during migration")

// Record contains trusted storage metadata. AssociatedData must be stable
// across migration and regular reads, and should bind the record identity.
type Record struct {
	Revision       string
	Format         RecordFormat
	Ciphertext     []byte
	AssociatedData []byte
}

// RecordStore must replace the format and ciphertext atomically only if the
// revision is unchanged. A revision must change on every mutation, including
// metadata changes and deletion/recreation. Reads return independent snapshots.
type RecordStore interface {
	Read(ctx context.Context, id string) (Record, error)
	CompareAndSwap(ctx context.Context, id, revision string, format RecordFormat, ciphertext []byte) (bool, error)
}

// EnvelopeClient supplies the destination writer and reader. OpenContext
// returns an owned plaintext buffer that the migration worker can erase.
type EnvelopeClient interface {
	SealContext(ctx context.Context, plaintext, associatedData []byte) ([]byte, error)
	OpenContext(ctx context.Context, ciphertext, associatedData []byte) ([]byte, error)
}

// LegacyOpener decrypts with the existing managed RSA key and its configured
// OAEP label. It returns an owned plaintext buffer that Rewrap erases.
type LegacyOpener func(ctx context.Context, ciphertext []byte) ([]byte, error)

// Rewrap migrates one record. The client must open the destination envelope
// before it can replace the legacy ciphertext. Already migrated records are
// authenticated before returning unchanged. Conflicts can be retried.
func Rewrap(ctx context.Context, store RecordStore, client EnvelopeClient, openLegacy LegacyOpener, id string) (changed bool, err error) {
	if store == nil || client == nil || id == "" {
		return false, errors.New("record store, envelope client, and record identity are required")
	}
	if err := ctx.Err(); err != nil {
		return false, err
	}
	record, err := store.Read(ctx, id)
	if err != nil {
		return false, err
	}
	if record.Revision == "" || len(record.AssociatedData) == 0 || len(record.AssociatedData) > agility.MaxContext {
		return false, errors.New("record requires a revision and bounded associated data")
	}
	switch record.Format {
	case EnvelopeV1:
		plaintext, err := client.OpenContext(ctx, record.Ciphertext, record.AssociatedData)
		clear(plaintext)
		return false, err
	case LegacyOAEP256:
		if openLegacy == nil || len(record.Ciphertext) == 0 || len(record.Ciphertext) > 65535 {
			return false, errors.New("invalid legacy ciphertext or missing legacy opener")
		}
	default:
		return false, errors.New("unrecognized record format")
	}
	plaintext, err := openLegacy(ctx, record.Ciphertext)
	defer clear(plaintext)
	if err != nil {
		if canceled := ctx.Err(); canceled != nil {
			return false, canceled
		}
		return false, agility.ErrOpen
	}
	replacement, err := client.SealContext(ctx, plaintext, record.AssociatedData)
	if err != nil {
		return false, err
	}
	verified, err := client.OpenContext(ctx, replacement, record.AssociatedData)
	defer clear(verified)
	if err != nil {
		return false, fmt.Errorf("verify replacement envelope: %w", err)
	}
	if subtle.ConstantTimeCompare(plaintext, verified) != 1 {
		return false, errors.New("replacement envelope did not recover the original plaintext")
	}
	if err := ctx.Err(); err != nil {
		return false, err
	}
	swapped, err := store.CompareAndSwap(ctx, id, record.Revision, EnvelopeV1, replacement)
	if err != nil {
		return false, err
	}
	if !swapped {
		return false, ErrRecordChanged
	}
	return true, nil
}
