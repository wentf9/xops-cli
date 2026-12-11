// Package probe 实现规范化两阶段远端 Shell 启动方言与解释器探测适配器。
package probe

import (
	"strings"
	"time"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/ports"
)

const (
	defaultCommandTimeout        = 5 * time.Second
	defaultMaxOutputBytes uint64 = 16 << 10
	maxAllowedOutputBytes uint64 = 1 << 20
	maxFrameValueBytes           = 1024
)

var ErrProbeFailed = domi18n.Sentinel(domi18n.KeyProbeFailed)

type Config struct {
	CommandTimeout    time.Duration
	MaxOutputBytes    uint64
	ServerVersionHint string
	Stage1Only        bool
}

//xops:opaque
//xops:failclosed
type Prober struct {
	commandTimeout time.Duration
	maxOutputBytes uint64
	preferWindows  bool
	stage1Only     bool
	valid          bool
}

func NewProber(cfg Config) (*Prober, error) {
	if cfg.CommandTimeout < 0 {
		return nil, domi18n.EF(ports.ErrInvalidArgument, domi18n.KeyCommonFieldNegative, domi18n.Str("field", "CommandTimeout"))
	}
	if cfg.MaxOutputBytes > maxAllowedOutputBytes {
		return nil, domi18n.EF(
			ports.ErrInvalidArgument,
			domi18n.KeyCommonFieldMaxExceeded,
			domi18n.Str("field", "MaxOutputBytes"),
			domi18n.Uint64("value", cfg.MaxOutputBytes),
			domi18n.Uint64("max", maxAllowedOutputBytes),
		)
	}
	timeout := cfg.CommandTimeout
	if timeout == 0 {
		timeout = defaultCommandTimeout
	}
	maxOut := cfg.MaxOutputBytes
	if maxOut == 0 {
		maxOut = defaultMaxOutputBytes
	}
	preferWin := strings.Contains(cfg.ServerVersionHint, "OpenSSH_for_Windows") ||
		strings.Contains(cfg.ServerVersionHint, "Microsoft:Windows")
	return &Prober{
		commandTimeout: timeout,
		maxOutputBytes: maxOut,
		preferWindows:  preferWin,
		stage1Only:     cfg.Stage1Only,
		valid:          true,
	}, nil
}
