package signatures

import (
	ec "crypto/ecdsa"
	"crypto/rand"
)

func Sign(key *ec.PrivateKey, digest []byte) ([]byte, error) {
	return ec.SignASN1(rand.Reader, key, digest)
}
