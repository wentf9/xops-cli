package simports

import (
	"context"
	"io"
	"net"

	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/internal/sim/memtree"
	"github.com/wentf9/xops-cli/core/ports"
)

type ProcessHandler func(ctx context.Context, spec ports.ProcessSpec, stdin []byte) (ports.ProcessResult, error)

//xops:opaque
//xops:failclosed
type ProcessPort struct {
	simBase
	handlers map[string]ProcessHandler
}

func NewProcessPort() *ProcessPort {
	return &ProcessPort{simBase: newSimBase(), handlers: make(map[string]ProcessHandler)}
}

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

func (p *ProcessPort) RunInteractive(ctx context.Context, spec ports.ProcessSpec, ioCfg ports.InteractiveProcessIO) (execution.ExitStatus, error) {
	if err := p.check(ctx, "proc.run_interactive", spec.IsValid()); err != nil {
		return nil, err
	}
	normIO := ioCfg.Normalized()
	inBytes, err := readOptionalStdin(normIO.Stdin)
	if err != nil {
		return nil, err
	}
	if h := withLockRet(&p.simBase, nil, func() ProcessHandler { return p.handlers[spec.Command()] }); h != nil {
		return runInteractiveHandler(ctx, h, spec, inBytes, normIO)
	}
	return runInteractiveDefault(spec.Command(), inBytes, normIO)
}

func readOptionalStdin(r io.Reader) ([]byte, error) {
	if r == nil {
		return nil, nil
	}
	return io.ReadAll(r)
}

func writeOptionalBytes(w io.Writer, data []byte) error {
	if w == nil || len(data) == 0 {
		return nil
	}
	_, err := w.Write(data)
	return err
}

func runInteractiveHandler(ctx context.Context, h ProcessHandler, spec ports.ProcessSpec, inBytes []byte, ioCfg ports.InteractiveProcessIO) (execution.ExitStatus, error) {
	res, err := h(ctx, spec, inBytes)
	if err != nil {
		return nil, err
	}
	if err := writeOptionalBytes(ioCfg.Stdout, res.Stdout()); err != nil {
		return nil, err
	}
	if err := writeOptionalBytes(ioCfg.Stderr, res.Stderr()); err != nil {
		return nil, err
	}
	return res.ExitStatus(), nil
}

func runInteractiveDefault(cmd string, inBytes []byte, ioCfg ports.InteractiveProcessIO) (execution.ExitStatus, error) {
	if cmd == "fail" || cmd == "false" {
		_ = writeOptionalBytes(ioCfg.Stderr, []byte("simulated non-zero exit"))
		return execution.NewExitCode(1), nil
	}
	if err := writeOptionalBytes(ioCfg.Stdout, inBytes); err != nil {
		return nil, err
	}
	return execution.NewExitCode(0), nil
}

func (p *ProcessPort) DialStdio(ctx context.Context, spec ports.ProcessSpec) (net.Conn, error) {
	if err := p.check(ctx, "proc.dialstdio", spec.IsValid()); err != nil {
		return nil, err
	}
	return memtree.NewEchoConn(spec.Command()), nil
}
