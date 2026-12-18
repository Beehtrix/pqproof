package c
import "github.com/ethereum/go-ethereum/crypto"
func h(b []byte) []byte { /* crypto.Sign(b, nil) */ return crypto.Keccak256(b) }
