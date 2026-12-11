// Package session 实现远端命令执行、交互式 Shell、提权、端口转发与多路复用控制用例服务。
package session

import (
	"github.com/wentf9/xops-cli/core/internal/pool"
	"github.com/wentf9/xops-cli/core/internal/usecase/session/internal/sessapi"
	"github.com/wentf9/xops-cli/core/internal/usecase/session/internal/sessplan"
)

var (
	ErrNilContext               = sessplan.ErrNilContext
	ErrInvalidConfig            = sessplan.ErrInvalidConfig
	ErrServiceNotInitialized    = sessplan.ErrServiceNotInitialized
	ErrInvalidRequest           = sessplan.ErrInvalidRequest
	ErrInvalidRequestTTY        = sessplan.ErrInvalidRequestTTY
	ErrPortUnavailable          = sessplan.ErrPortUnavailable
	ErrInvalidProbeResult       = sessplan.ErrInvalidProbeResult
	ErrEscalationScopeChanged   = sessplan.ErrEscalationScopeChanged
	ErrPTYClosed                = sessplan.ErrPTYClosed
	ErrControlMasterDisabled    = sessplan.ErrControlMasterDisabled
	ErrMuxMasterUnavailable     = sessplan.ErrMuxMasterUnavailable
	ErrMuxPersistExpired        = sessplan.ErrMuxPersistExpired
	ErrEscapeDisconnected       = sessplan.ErrEscapeDisconnected
	ErrHandleNotFound           = pool.ErrHandleNotFound
	ErrHandleRevoked            = pool.ErrHandleRevoked
	ErrHandleGenerationMismatch = pool.ErrHandleGenerationMismatch
	ErrHandleBindingMismatch    = pool.ErrHandleBindingMismatch
)

type RequestTTYMode = sessapi.RequestTTYMode

const (
	RequestTTYUnset = sessapi.RequestTTYUnset
	RequestTTYAuto  = sessapi.RequestTTYAuto
	RequestTTYYes   = sessapi.RequestTTYYes
	RequestTTYNo    = sessapi.RequestTTYNo
	RequestTTYForce = sessapi.RequestTTYForce
)

func ParseRequestTTYMode(raw string) (RequestTTYMode, error) {
	return sessapi.ParseRequestTTYMode(raw)
}
