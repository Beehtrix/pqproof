// Package sealer wraps a data key for a recipient.
package sealer

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/mlkem"
	"crypto/rand"
	"errors"
)

// Sealed is the ML-KEM ciphertext (capsule), the AES-GCM nonce and the sealed data key.
type Sealed struct{ Capsule, Nonce, SealedKey []byte }

// RecipientKeys makes the recipient's ML-KEM-768 key pair.
func RecipientKeys() (*mlkem.DecapsulationKey768, error) {
	return mlkem.GenerateKey768()
}

// Seal wraps dataKey for the recipient with ML-KEM-768 and AES-256-GCM.
func Seal(recipient *mlkem.EncapsulationKey768, dataKey []byte) (*Sealed, error) {
	shared, capsule := recipient.Encapsulate()
	aead, err := gcm(shared)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	return &Sealed{capsule, nonce, aead.Seal(nil, nonce, dataKey, nil)}, nil
}

// Open unwraps the data key with the recipient's decapsulation key.
func Open(recipient *mlkem.DecapsulationKey768, sealed *Sealed) ([]byte, error) {
	shared, err := recipient.Decapsulate(sealed.Capsule)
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
	block, err := aes.NewCipher(shared)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}
