package sys

import (
	"crypto/rand"

	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/i18n"
)

//xops:opaque
//xops:failclosed
type CryptoEntropy struct {
	valid bool
}

func NewCryptoEntropy() *CryptoEntropy { return &CryptoEntropy{valid: true} }

func (e *CryptoEntropy) Read(p []byte) (int, error) {
	if e == nil || !e.valid {
		return 0, i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostNotInitialized, i18n.Str("component", "CryptoEntropy"))
	}
	return rand.Read(p)
}
