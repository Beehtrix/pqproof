package v
import "github.com/ethereum/go-ethereum/crypto"
func v(p, h, s []byte) bool { return crypto.VerifySignature(p, h, s) }
