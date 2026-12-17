package main
import (
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/btcsuite/btcd/btcec/v2/schnorr"
	"github.com/decred/dcrd/dcrec/secp256k1/v4"
)
func f() { sig, _ := crypto.Sign(h, k); _ = sig }
