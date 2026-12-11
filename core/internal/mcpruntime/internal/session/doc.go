// Package session 实现 MCP 全双工会话核与 elicitation/create 审批器。
package session

import (
	"context"
	"errors"
	"time"
)

const (
	DefaultMaxQueuedApprovals   = 8
	MaxAllowedQueuedApprovals   = 32
	DefaultSSEKeepaliveInterval = 15 * time.Second
	MinSSEKeepaliveInterval     = 1 * time.Second
	MaxSSEKeepaliveInterval     = 5 * time.Minute
)

var (
	ErrSessionClosed         = errors.New("Mcp-Session-Id session does not exist or is closed")
	ErrSessionNotInitialized = errors.New("component is not initialized")
	ErrClientCancelled       = errors.New("operation canceled")
)

type FrameSink interface {
	CanPushServerRequest() bool
	SendFrame(ctx context.Context, canonicalJSON []byte) error
	SendKeepalive(ctx context.Context) error
}
