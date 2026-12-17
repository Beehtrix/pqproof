package b
import "github.com/ethereum/go-ethereum/crypto/blake2b"
func h(b []byte) { blake2b.Sum256(b) }
