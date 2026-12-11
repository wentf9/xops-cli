// Package secret 提供受限借用机密容器（SecretBox）、盲化核验器与凭据引用。
package secret

import (
	"errors"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
)

var ErrSecretInvalid = errors.New("secret: SecretBox is invalid or uninitialized")

var ErrSecretWiped = errors.New("secret: SecretBox has been wiped")

var ErrNilCallback = errors.New("secret: scoped callback must not be nil")

var ErrInvalidRef = domi18n.Sentinel(domi18n.KeySecretInvalidRef)

var ErrNilReceiver = errors.New("secret: unmarshal receiver must not be nil")

var ErrInvalidOTPAuth = errors.New("secret: invalid OTPAuth URI specification")

var ErrInvalidBase32 = errors.New("secret: invalid RFC 4648 Base32 seed")
