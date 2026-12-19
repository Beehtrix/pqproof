package u
import "github.com/ethereum/go-ethereum/crypto"
func f(b []byte) { _ = crypto.Keccak256(b); u := "https://rpc.io"; _, _ = crypto.Sign(b, nil); _ = u }
