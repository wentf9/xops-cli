package sys

import (
	"bytes"
	"context"
	"errors"
	"io"
	"maps"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/i18n"
)

const processWaitDelay = time.Second

var _ ports.ProcessPort = (*SystemProcess)(nil)

//xops:opaque
//xops:failclosed
type SystemProcess struct {
	valid bool
}

func NewSystemProcess() *SystemProcess { return &SystemProcess{valid: true} }

func (p *SystemProcess) LookPath(file string) (string, error) {
	if p == nil || !p.valid {
		return "", i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostNotInitialized, i18n.Str("component", "SystemProcess"))
	}
	if !isBareExecutableName(file) {
		return "", i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostInvalidField, i18n.Str("field", "file"))
	}
	resolved, err := exec.LookPath(file)
	if err != nil {
		if errors.Is(err, exec.ErrDot) {
			return "", domi18n.WrapSentinel(ports.ErrInvalidArgument, err)
		}
		if errors.Is(err, exec.ErrNotFound) {
			return "", domi18n.WrapSentinel(ports.ErrNotFound, err)
		}
		return "", err
	}
	return verifyResolvedAbsoluteExecutable(resolved)
}

func isBareExecutableName(file string) bool {
	if file == "" || file == "." || file == ".." || strings.ContainsAny(file, `/\:`) {
		return false
	}
	for _, ch := range file {
		if ch <= 0x20 || ch == 0x7f || unicode.IsSpace(ch) {
			return false
		}
	}
	return true
}

func verifyResolvedAbsoluteExecutable(resolved string) (string, error) {
	cleaned := filepath.Clean(resolved)
	if !filepath.IsAbs(cleaned) {
		return "", i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostInvalidField, i18n.Str("field", "executable"))
	}
	lp, err := pathalg.ParseLocalSourcePath(cleaned)
	if err != nil || !lp.IsAbs() {
		return "", i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostInvalidField, i18n.Str("field", "executable"))
	}
	return cleaned, nil
}

func (p *SystemProcess) Run(ctx context.Context, spec ports.ProcessSpec, stdin io.Reader) (ports.ProcessResult, error) {
	if err := p.checkArgs(ctx, spec); err != nil {
		return algebraic.Zero[ports.ProcessResult](), err
	}
	runCtx, cancel := applyProcessTimeout(ctx, spec)
	defer cancel()

	cmd := buildRunCmd(runCtx, spec)
	var stdoutBuf, stderrBuf limitedBuffer
	stdoutBuf.limit, stderrBuf.limit = spec.MaxOutputBytes(), spec.MaxOutputBytes()
	cmd.Stdin, cmd.Stdout, cmd.Stderr = stdin, &stdoutBuf, &stderrBuf

	if err := cmd.Start(); err != nil {
		return algebraic.Zero[ports.ProcessResult](), err
	}
	cleanup := attachRunCleanup(cmd)
	stopCancel := context.AfterFunc(runCtx, cleanup)
	defer stopCancel()
	defer cleanup()

	waitErr := cmd.Wait()
	return finalizeProcessResult(runCtx, cmd.ProcessState, waitErr, &stdoutBuf, &stderrBuf)
}

// RunInteractive 保持 nil 流为 nil 以由 os/exec 直连 os.DevNull（避免多余管道、拷贝协程与孙进程继承 fd 触发 WaitDelay），不经 limitedBuffer 截断。
func (p *SystemProcess) RunInteractive(
	ctx context.Context,
	spec ports.ProcessSpec,
	ioCfg ports.InteractiveProcessIO,
) (execution.ExitStatus, error) {
	if err := p.checkArgs(ctx, spec); err != nil {
		return nil, err
	}
	runCtx, cancel := applyProcessTimeout(ctx, spec)
	defer cancel()

	normIO := ioCfg.Normalized()
	cmd := exec.CommandContext(runCtx, spec.Command(), spec.Args()...)
	applyBaseCmdSpec(cmd, spec)
	configureInteractiveCmdPlatform(cmd, normIO)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = normIO.Stdin, normIO.Stdout, normIO.Stderr

	if err := cmd.Start(); err != nil {
		return nil, err
	}
	cleanup := attachRunCleanup(cmd)
	stopCancel := context.AfterFunc(runCtx, cleanup)
	defer stopCancel()
	defer cleanup()

	waitErr := cmd.Wait()
	return finalizeExitStatus(runCtx, cmd.ProcessState, waitErr)
}

func (p *SystemProcess) DialStdio(ctx context.Context, spec ports.ProcessSpec) (net.Conn, error) {
	if err := p.checkArgs(ctx, spec); err != nil {
		return nil, err
	}
	cmd := buildDialCmd(spec)
	stdinPipe, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	stdoutPipe, err := cmd.StdoutPipe()
	if err != nil {
		_ = stdinPipe.Close()
		return nil, err
	}
	cmd.Stderr = io.Discard
	if err := cmd.Start(); err != nil {
		_ = errors.Join(stdinPipe.Close(), stdoutPipe.Close())
		return nil, err
	}
	cleanup := attachDialCleanup(cmd)
	return &processStdioConn{
		cmd:     cmd,
		stdin:   stdinPipe,
		stdout:  stdoutPipe,
		cleanup: cleanup,
		addr:    processAddr(spec.Command()),
	}, nil
}

func (p *SystemProcess) checkArgs(ctx context.Context, spec ports.ProcessSpec) error {
	if p == nil || !p.valid {
		return i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostNotInitialized, i18n.Str("component", "SystemProcess"))
	}
	if ctx == nil {
		return ports.ErrNilContext
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if !spec.IsValid() {
		return i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostInvalidField, i18n.Str("field", "ProcessSpec"))
	}
	return nil
}

func applyProcessTimeout(ctx context.Context, spec ports.ProcessSpec) (context.Context, context.CancelFunc) {
	if to, ok := spec.Timeout().Get(); ok {
		return context.WithTimeout(ctx, to.Std())
	}
	return ctx, func() {}
}

func buildRunCmd(ctx context.Context, spec ports.ProcessSpec) *exec.Cmd {
	cmd := exec.CommandContext(ctx, spec.Command(), spec.Args()...)
	applyCommonCmdSpec(cmd, spec, true)
	return cmd
}

func buildDialCmd(spec ports.ProcessSpec) *exec.Cmd {
	cmd := exec.Command(spec.Command(), spec.Args()...)
	applyCommonCmdSpec(cmd, spec, false)
	return cmd
}

func applyCommonCmdSpec(cmd *exec.Cmd, spec ports.ProcessSpec, bindCancel bool) {
	applyBaseCmdSpec(cmd, spec)
	configureCmdPlatform(cmd, bindCancel)
}

func applyBaseCmdSpec(cmd *exec.Cmd, spec ports.ProcessSpec) {
	cmd.WaitDelay = processWaitDelay
	if wd, ok := spec.WorkDir().Get(); ok {
		cmd.Dir = wd.String()
	}
	if extra := spec.Env(); len(extra) > 0 {
		cmd.Env = mergeProcessEnv(os.Environ(), extra)
	}
}

// mergeProcessEnv 保留 base 顺序及 Windows 驱动器工作目录项（=C:=...），将 overrides 追加在末尾以匹配 Go os/exec.dedupEnvCase 的末次覆盖及 Windows 大小写不敏感去重规则。
func mergeProcessEnv(base []string, overrides map[string]string) []string {
	out := slices.Clone(base)
	for _, k := range slices.Sorted(maps.Keys(overrides)) {
		out = append(out, k+"="+overrides[k])
	}
	return out
}

func finalizeProcessResult(runCtx context.Context, ps *os.ProcessState, waitErr error, outBuf, errBuf *limitedBuffer) (ports.ProcessResult, error) {
	st, err := finalizeExitStatus(runCtx, ps, waitErr)
	if err != nil {
		return algebraic.Zero[ports.ProcessResult](), err
	}
	return ports.NewProcessResult(ports.ProcessResultSpec{
		ExitStatus: st,
		Stdout:     outBuf.Bytes(),
		Stderr:     errBuf.Bytes(),
		Truncated:  outBuf.truncated || errBuf.truncated,
	})
}

func finalizeExitStatus(runCtx context.Context, ps *os.ProcessState, waitErr error) (execution.ExitStatus, error) {
	if waitErr == nil {
		return execution.NewExitCode(0), nil
	}
	if ctxErr := runCtx.Err(); ctxErr != nil {
		return nil, ctxErr
	}
	if exitErr, ok := errors.AsType[*exec.ExitError](waitErr); ok {
		return exitStatusFromState(exitErr.ProcessState)
	}
	if ps != nil {
		if st, sErr := exitStatusFromState(ps); sErr == nil {
			return st, nil
		}
	}
	return nil, waitErr
}

// limitedBuffer 超限后静默丢弃字节并标记 truncated 而非返回写错，防止反向 EPIPE 误杀子进程。
type limitedBuffer struct {
	mu        sync.Mutex
	buf       bytes.Buffer
	limit     uint64
	truncated bool
}

func (b *limitedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	cur := uint64(b.buf.Len())
	if cur >= b.limit {
		if len(p) > 0 {
			b.truncated = true
		}
		return len(p), nil
	}
	avail := b.limit - cur
	if uint64(len(p)) > avail {
		_, _ = b.buf.Write(p[:avail])
		b.truncated = true
		return len(p), nil
	}
	_, _ = b.buf.Write(p)
	return len(p), nil
}

func (b *limitedBuffer) Bytes() []byte {
	b.mu.Lock()
	defer b.mu.Unlock()
	return bytes.Clone(b.buf.Bytes())
}

type processAddr string

func (a processAddr) Network() string { return "stdio" }
func (a processAddr) String() string  { return string(a) }

type readDeadlineSetter interface {
	SetReadDeadline(time.Time) error
}

type writeDeadlineSetter interface {
	SetWriteDeadline(time.Time) error
}

type processStdioConn struct {
	cmd       *exec.Cmd
	stdin     io.WriteCloser
	stdout    io.ReadCloser
	cleanup   func()
	addr      processAddr
	closeOnce sync.Once
	closeErr  error
}

func (c *processStdioConn) Read(b []byte) (int, error)  { return c.stdout.Read(b) }
func (c *processStdioConn) Write(b []byte) (int, error) { return c.stdin.Write(b) }
func (c *processStdioConn) LocalAddr() net.Addr         { return c.addr }
func (c *processStdioConn) RemoteAddr() net.Addr        { return c.addr }

func (c *processStdioConn) Close() error {
	c.closeOnce.Do(func() {
		inErr := c.stdin.Close()
		outErr := c.stdout.Close()
		if c.cleanup != nil {
			c.cleanup()
		}
		if c.cmd.Process != nil {
			_ = c.cmd.Process.Kill()
		}
		_ = c.cmd.Wait()
		c.closeErr = errors.Join(ignoreAlreadyClosed(inErr), ignoreAlreadyClosed(outErr))
	})
	return c.closeErr
}

func ignoreAlreadyClosed(err error) error {
	if err == nil || errors.Is(err, os.ErrClosed) {
		return nil
	}
	return err
}

func (c *processStdioConn) SetDeadline(t time.Time) error {
	return errors.Join(c.SetReadDeadline(t), c.SetWriteDeadline(t))
}

func (c *processStdioConn) SetReadDeadline(t time.Time) error {
	if ds, ok := c.stdout.(readDeadlineSetter); ok {
		return ds.SetReadDeadline(t)
	}
	return ports.ErrUnsupported
}

func (c *processStdioConn) SetWriteDeadline(t time.Time) error {
	if ds, ok := c.stdin.(writeDeadlineSetter); ok {
		return ds.SetWriteDeadline(t)
	}
	return ports.ErrUnsupported
}
