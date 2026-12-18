package k
import "github.com/ethereum/go-ethereum/crypto"
func h(b []byte) []byte { var st crypto.KeccakState = crypto.NewKeccakState(); _ = st; return crypto.Keccak256(b) }
