package secret

import (
	"crypto/hmac"
	"crypto/sha256"
)

func ComputeTag(key, msg []byte) []byte {
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write(msg)
	return mac.Sum(nil)
}
