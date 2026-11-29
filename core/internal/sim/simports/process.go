package simports

import (
	"context"
	"io"
	"net"

	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/internal/sim/memtree"
	"github.com/wentf9/xops-cli/core/ports"
)

// ProcessHandler 定义 ProcessPort 的可编程命令处理回调。
type ProcessHandler func(ctx context.Context, spec ports.ProcessSpec, stdin []byte) (ports.ProcessResult, error)

// ProcessPort 是零 os/exec 的纯内存子进程与 stdio 管道仿真器，实现 ports.ProcessPort。
//
//xops:opaque
//xops:failclosed
type ProcessPort struct {
	simBase
	handlers map[string]ProcessHandler
}

// NewProcessPort 创建纯内存子进程仿真器（"fail"/"false" 返回退出码 1，其余默认回显 stdin）。
func NewProcessPort() *ProcessPort {
	return &ProcessPort{simBase: newSimBase(), handlers: make(map[string]ProcessHandler)}
}

// RegisterCommand 注册或注销指定命令名的自定义处理回调。
func (p *ProcessPort) RegisterCommand(cmd string, fn ProcessHandler) {
	if cmd != "" {
		p.withLock(func() {
			if fn == nil {
				delete(p.handlers, cmd)
			} else {
				p.handlers[cmd] = fn
			}
		})
	}
}

func (p *ProcessPort) Run(ctx context.Context, spec ports.ProcessSpec, stdin io.Reader) (out ports.ProcessResult, err error) {
	if err = p.check(ctx, "proc.run", spec.IsValid()); err != nil {
		return out, err
	}
	var inBytes []byte
	if stdin != nil {
		if inBytes, err = io.ReadAll(stdin); err != nil {
			return out, err
		}
	}
	if h := withLockRet(&p.simBase, nil, func() ProcessHandler { return p.handlers[spec.Command()] }); h != nil {
		return h(ctx, spec, inBytes)
	}
	if spec.Command() == "fail" || spec.Command() == "false" {
		return ports.NewProcessResult(ports.ProcessResultSpec{ExitStatus: execution.NewExitCode(1), Stderr: []byte("simulated non-zero exit")})
	}
	trunc := uint64(len(inBytes)) > spec.MaxOutputBytes()
	if trunc {
		inBytes = inBytes[:spec.MaxOutputBytes()]
	}
	return ports.NewProcessResult(ports.ProcessResultSpec{ExitStatus: execution.NewExitCode(0), Stdout: inBytes, Truncated: trunc})
}

func (p *ProcessPort) DialStdio(ctx context.Context, spec ports.ProcessSpec) (net.Conn, error) {
	if err := p.check(ctx, "proc.dialstdio", spec.IsValid()); err != nil {
		return nil, err
	}
	return memtree.NewEchoConn(spec.Command()), nil
}
