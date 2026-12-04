// Package sealer wraps a data key for a recipient.
package sealer

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha256"
	"errors"
)

// Sealed is the ephemeral public key (capsule), the AES-GCM nonce and the sealed data key.
type Sealed struct{ Capsule, Nonce, SealedKey []byte }

// RecipientKeys makes the recipient's key pair.
func RecipientKeys() (*ecdh.PrivateKey, error) {
	return ecdh.X25519().GenerateKey(rand.Reader)
}

// Seal wraps dataKey for the recipient with an ephemeral key exchange and AES-256-GCM.
func Seal(recipient *ecdh.PublicKey, dataKey []byte) (*Sealed, error) {
	eph, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	shared, err := eph.ECDH(recipient)
	if err != nil {
		return nil, err
	}
	aead, err := gcm(shared)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	return &Sealed{eph.PublicKey().Bytes(), nonce, aead.Seal(nil, nonce, dataKey, nil)}, nil
}

// Open unwraps the data key with the recipient's private key.
func Open(recipient *ecdh.PrivateKey, sealed *Sealed) ([]byte, error) {
	capsule, err := ecdh.X25519().NewPublicKey(sealed.Capsule)
	if err != nil {
		return nil, err
	}
	shared, err := recipient.ECDH(capsule)
	if err != nil {
		return nil, err
	}
	aead, err := gcm(shared)
	if err != nil {
		return nil, err
	}
	if len(sealed.Nonce) != aead.NonceSize() {
		return nil, errors.New("sealer: bad nonce length")
	}
	return aead.Open(nil, sealed.Nonce, sealed.SealedKey, nil)
}

func gcm(shared []byte) (cipher.AEAD, error) {
	key := sha256.Sum256(shared)
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}
