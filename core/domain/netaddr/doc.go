// Package netaddr 提供规范网络主机、端点与 CIDR 前缀值对象。
package netaddr

import (
	"errors"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
)

const DefaultSSHPort uint16 = 22

var ErrInvalidHost = domi18n.Sentinel(domi18n.KeyNetaddrInvalidHost)

var ErrInvalidZone = domi18n.Sentinel(domi18n.KeyNetaddrInvalidZone)

var ErrInvalidPort = domi18n.Sentinel(domi18n.KeyNetaddrInvalidPort)

var ErrInvalidHostPort = domi18n.Sentinel(domi18n.KeyNetaddrInvalidHostPort)

var ErrInvalidEndpoint = domi18n.Sentinel(domi18n.KeyNetaddrInvalidEndpoint)

var ErrInvalidPrefix = domi18n.Sentinel(domi18n.KeyNetaddrInvalidPrefix)

var ErrNilReceiver = errors.New("netaddr: unmarshal receiver must not be nil")
