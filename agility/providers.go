package agility

import (
	"crypto/ecdh"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha3"
	"crypto/x509"
	"errors"
	"fmt"
)

const (
	Classical   = "rsa-oaep-sha256-v1"
	Hybrid      = "xwing-draft11"
	PostQuantum = "ml-kem-768"
)

func builtinProviders() map[string]Provider {
	return map[string]Provider{Classical: rsaOAEP{}, Hybrid: xwing{}, PostQuantum: mlkem768{}}
}

// GenerateKey creates a recipient key for one built-in suite.
func GenerateKey(id, suite string) (Key, error) {
	if !validToken(id) {
		return Key{}, errors.New("invalid key ID")
	}
	key := Key{ID: id, Suite: suite}
	switch suite {
	case Classical:
		private, err := rsa.GenerateKey(rand.Reader, 3072)
		if err != nil {
			return Key{}, err
		}
		key.Public = x509.MarshalPKCS1PublicKey(&private.PublicKey)
		key.Private = x509.MarshalPKCS1PrivateKey(private)
	case Hybrid:
		key.Private = make([]byte, 32)
		rand.Read(key.Private)
		pq, classical, err := expandXWing(key.Private)
		if err != nil {
			clear(key.Private)
			return Key{}, err
		}
		key.Public = append(pq.EncapsulationKey().Bytes(), classical.PublicKey().Bytes()...)
	case PostQuantum:
		private, err := mlkem.GenerateKey768()
		if err != nil {
			return Key{}, err
		}
		key.Public, key.Private = private.EncapsulationKey().Bytes(), private.Bytes()
	default:
		return Key{}, fmt.Errorf("no built-in key generator for %q", suite)
	}
	return key, nil
}

type rsaOAEP struct{}

const classicalLabel = "pqagility/v1/rsa-oaep-sha256"

func (rsaOAEP) BindPublic(public []byte) (Encapsulator, error) {
	key, err := x509.ParsePKCS1PublicKey(public)
	if err != nil || key.N.BitLen() < 2048 {
		return nil, errors.New("invalid RSA public key")
	}
	return func() ([]byte, []byte, error) {
		shared := make([]byte, 32)
		rand.Read(shared)
		capsule, err := rsa.EncryptOAEP(sha256.New(), rand.Reader, key, shared, []byte(classicalLabel))
		return shared, capsule, err
	}, nil
}

func (rsaOAEP) BindPrivate(private []byte) (Decapsulator, error) {
	defer clear(private)
	key, err := x509.ParsePKCS1PrivateKey(private)
	if err != nil || key.N.BitLen() < 2048 {
		return nil, errors.New("invalid RSA private key")
	}
	return func(capsule []byte) ([]byte, error) {
		if len(capsule) != key.Size() {
			return nil, errors.New("invalid RSA encapsulation")
		}
		return rsa.DecryptOAEP(sha256.New(), rand.Reader, key, capsule, []byte(classicalLabel))
	}, nil
}

type mlkem768 struct{}

func (mlkem768) BindPublic(public []byte) (Encapsulator, error) {
	key, err := mlkem.NewEncapsulationKey768(public)
	if err != nil {
		return nil, err
	}
	return func() ([]byte, []byte, error) {
		shared, capsule := key.Encapsulate()
		return shared, capsule, nil
	}, nil
}

func (mlkem768) BindPrivate(private []byte) (Decapsulator, error) {
	defer clear(private)
	key, err := mlkem.NewDecapsulationKey768(private)
	if err != nil {
		return nil, err
	}
	return key.Decapsulate, nil
}

// X-Wing follows draft-connolly-cfrg-xwing-kem-11 using Go primitives.
// Go's X25519 rejects low-order inputs that produce an all-zero shared value.
type xwing struct{}

const (
	mlkemPublicSize  = 1184
	mlkemCapsuleSize = 1088
	x25519Size       = 32
)

func expandXWing(seed []byte) (*mlkem.DecapsulationKey768, *ecdh.PrivateKey, error) {
	if len(seed) != 32 {
		return nil, nil, errors.New("invalid X-Wing key seed")
	}
	expanded := sha3.SumSHAKE256(seed, 96)
	defer clear(expanded)
	pq, err := mlkem.NewDecapsulationKey768(expanded[:64])
	if err != nil {
		return nil, nil, err
	}
	classical, err := ecdh.X25519().NewPrivateKey(expanded[64:])
	return pq, classical, err
}

func (xwing) BindPublic(public []byte) (Encapsulator, error) {
	if len(public) != mlkemPublicSize+x25519Size {
		return nil, errors.New("invalid X-Wing public key")
	}
	recipient, err := ecdh.X25519().NewPublicKey(public[mlkemPublicSize:])
	if err != nil {
		return nil, err
	}
	pqKey, err := mlkem.NewEncapsulationKey768(public[:mlkemPublicSize])
	if err != nil {
		return nil, err
	}
	return func() ([]byte, []byte, error) {
		sender, err := ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			return nil, nil, err
		}
		classical, err := sender.ECDH(recipient)
		defer clear(classical)
		if err != nil {
			return nil, nil, err
		}
		pq, capsule := pqKey.Encapsulate()
		defer clear(pq)
		ephemeral := sender.PublicKey().Bytes()
		return combineXWing(pq, classical, ephemeral, recipient.Bytes()), append(capsule, ephemeral...), nil
	}, nil
}

func (xwing) BindPrivate(private []byte) (Decapsulator, error) {
	defer clear(private)
	pqKey, recipient, err := expandXWing(private)
	if err != nil {
		return nil, err
	}
	return func(capsule []byte) ([]byte, error) {
		if len(capsule) != mlkemCapsuleSize+x25519Size {
			return nil, errors.New("invalid X-Wing encapsulation")
		}
		ephemeral := capsule[mlkemCapsuleSize:]
		sender, err := ecdh.X25519().NewPublicKey(ephemeral)
		if err != nil {
			return nil, err
		}
		classical, err := recipient.ECDH(sender)
		defer clear(classical)
		if err != nil {
			return nil, err
		}
		pq, err := pqKey.Decapsulate(capsule[:mlkemCapsuleSize])
		defer clear(pq)
		if err != nil {
			return nil, err
		}
		return combineXWing(pq, classical, ephemeral, recipient.PublicKey().Bytes()), nil
	}, nil
}

func combineXWing(pq, classical, ephemeral, recipient []byte) []byte {
	hash := sha3.New256()
	hash.Write(pq)
	hash.Write(classical)
	hash.Write(ephemeral)
	hash.Write(recipient)
	hash.Write([]byte{0x5c, 0x2e, 0x2f, 0x2f, 0x5e, 0x5c})
	return hash.Sum(nil)
}
