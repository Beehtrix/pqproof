package a
import ethcrypto "github.com/ethereum/go-ethereum/crypto"
func h(b []byte) []byte { return ethcrypto.Keccak256(b) }
