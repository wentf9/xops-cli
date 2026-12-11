// Package algebraic 提供纯领域代数原语（Option、Result）与序列化安全时长类型。
package algebraic

import (
	"errors"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
)

var ErrEmptySlice = errors.New("algebraic: NonEmpty requires at least one element")

var ErrInvalidDuration = domi18n.Sentinel(domi18n.KeyAlgebraicInvalidDuration)

var ErrDurationOverflow = errors.New("algebraic: Duration addition overflow")

var ErrNilReceiver = errors.New("algebraic: unmarshal receiver must not be nil")

var ErrNilCallback = errors.New("algebraic: callback must not be nil")
