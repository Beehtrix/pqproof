package hash
import "github.com/ethereum/go-ethereum/crypto"
func h(b []byte) []byte { return crypto.Keccak256(b) }
