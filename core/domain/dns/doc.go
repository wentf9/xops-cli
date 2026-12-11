// Package dns 定义统一目标解析模型与解析溯源规则。
package dns

import (
	"errors"
	"time"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
)

var (
	ErrInvalidServer = domi18n.Sentinel(domi18n.KeyDNSInvalidServer)
	ErrInvalidRoute  = domi18n.Sentinel(domi18n.KeyDNSInvalidRoute)
	ErrInvalidConfig = domi18n.Sentinel(domi18n.KeyDNSInvalidConfig)
	ErrInvalidTrace  = domi18n.Sentinel(domi18n.KeyDNSInvalidTrace)
	ErrNilReceiver   = errors.New("dns: unmarshal receiver must not be nil")
)

const (
	DefaultPortUDPOrTCP uint16 = 53
	DefaultPortDoT      uint16 = 853
	DefaultPortDoH      uint16 = 443
	DefaultDoHPath             = "/dns-query"

	DefaultQueryTimeout = 3 * time.Second
	MaxQueryTimeout     = 30 * time.Second
	MinQueryTimeout     = 100 * time.Millisecond

	MaxConfiguredServers = 16
	MaxConfiguredRoutes  = 128
	MaxRouteDomains      = 64
	MaxSearchDomains     = 16
	MaxTraceSteps        = 64
)

func DefaultQueryTimeoutDuration() algebraic.Duration {
	return algebraic.FromStdDuration(DefaultQueryTimeout)
}
