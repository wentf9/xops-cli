package badhmac

import (
	"crypto/hmac" // want "core/domain/\\*\\* 禁止导入非白名单标准库 \"crypto/hmac\""
	"crypto/sha256"
)

func BadTag(key, msg []byte) []byte {
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write(msg)
	return mac.Sum(nil)
}
