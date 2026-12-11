// Package priv 实现基于随机提示与就绪帧协议的远端提权命令与提权流适配器。
package priv

import (
	"time"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/ports"
)

const (
	defaultHandshakeTimeout = 30 * time.Second
	maxDiagBufferBytes      = 4096
	copyChunkBytes          = 32 * 1024
	nonceRawBytes           = 16
	maxPromptSignals        = 4
)

type Config struct {
	Entropy          ports.Entropy
	Clock            ports.Clock
	HandshakeTimeout time.Duration
}

//xops:opaque
//xops:failclosed
type Escalator struct {
	entropy          ports.Entropy
	clock            ports.Clock
	handshakeTimeout time.Duration
	valid            bool
}

func NewEscalator(cfg Config) (*Escalator, error) {
	if cfg.HandshakeTimeout < 0 {
		return nil, domi18n.EF(ports.ErrInvalidArgument, domi18n.KeyCommonFieldNegative, domi18n.Str("field", "HandshakeTimeout"))
	}
	hsTimeout := cfg.HandshakeTimeout
	if hsTimeout == 0 {
		hsTimeout = defaultHandshakeTimeout
	}
	return &Escalator{
		entropy:          cfg.Entropy,
		clock:            cfg.Clock,
		handshakeTimeout: hsTimeout,
		valid:            true,
	}, nil
}
