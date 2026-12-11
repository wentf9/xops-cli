// Package agent 实现离线凭据库 DEK 本地内存会话缓存代理协议、服务端与客户端。
package agent

import (
	"context"
	"io"
	"time"

	"github.com/wentf9/xops-cli/internal/i18n"
)

const (
	ProtocolMagic        = "XOPSVA01"
	ProtocolVersion      = uint16(1)
	MaxFrameBytes        = 4096
	DefaultSweepInterval = 10 * time.Second
	DefaultStartupGrace  = 5 * time.Second
	DefaultIOTimeout     = 5 * time.Second
)

var (
	ErrProtocol = i18n.Sentinel(i18n.KeyHostVaultAgentProtocol)
)

type Dialer interface {
	Dial(ctx context.Context) (io.ReadWriteCloser, error)
	EnsureStarted(ctx context.Context) error
}

type deadlineConn interface {
	SetDeadline(t time.Time) error
}

func applyDeadline(ctx context.Context, rw io.ReadWriteCloser, timeout time.Duration) {
	dc, ok := rw.(deadlineConn)
	if !ok {
		return
	}
	var dl time.Time
	if timeout > 0 {
		dl = time.Now().Add(timeout)
	}
	if ctx != nil {
		if ctxDL, hasDL := ctx.Deadline(); hasDL {
			if dl.IsZero() || ctxDL.Before(dl) {
				dl = ctxDL
			}
		}
	}
	if !dl.IsZero() {
		_ = dc.SetDeadline(dl)
	}
}
