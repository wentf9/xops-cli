package sessrt

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"testing"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/ports"
)

// unsyncTermHandle 故意不对 Write 加互斥锁：若 Relay 期间发生任何并发 term.Write，
// go test -race 将立即捕获数据竞争（ADR-019 v2.2 S3-Q4a）。
type unsyncTermHandle struct {
	buf      bytes.Buffer
	inChunks [][]byte
	size     ports.TerminalSize
	resizeCh chan ports.TerminalSize
	onDoneIn func()
}

func (h *unsyncTermHandle) Read([]byte) (int, error)                { return 0, io.EOF }
func (h *unsyncTermHandle) Write(p []byte) (int, error)             { return h.buf.Write(p) }
func (h *unsyncTermHandle) Size() (ports.TerminalSize, error)       { return h.size, nil }
func (h *unsyncTermHandle) ResizeEvents() <-chan ports.TerminalSize { return h.resizeCh }

// Relay 在两个并发协程中同步驱动按键写入（触发 EscapeFilter onNotice/handleEscapeSuspend）与单写者远端输出拷贝，
// 若 relayOutputMux 未将所有通知串行收敛至 src，并发调用 h.Write 必在 -race 下报错。
func (h *unsyncTermHandle) Relay(ctx context.Context, dst io.Writer, src io.Reader, _ func(context.Context, ports.TerminalSize) error) error {
	return conc.RunWait(ctx, func(_ context.Context, n *conc.Nursery) error {
		if err := n.Go(func(context.Context) error {
			for _, c := range h.inChunks {
				if _, err := dst.Write(c); err != nil {
					return nil
				}
			}
			if h.onDoneIn != nil {
				h.onDoneIn()
			}
			return nil
		}); err != nil {
			return err
		}
		_, _ = io.Copy(h, src)
		return nil
	})
}

type raceTermPort struct {
	handle *unsyncTermHandle
}

func (p *raceTermPort) IsInteractive() bool               { return true }
func (p *raceTermPort) Size() (ports.TerminalSize, error) { return p.handle.size, nil }
func (p *raceTermPort) CanSuspendProcessGroup() (security.Verdict, error) {
	return security.VerdictDeny, nil // 触发 ~^Z 拒绝提示走 EnqueueNotice
}

//xops:syncclosure
//xops:borrowed
func (p *raceTermPort) WithRawTerminal(_ context.Context, fn func(term ports.TerminalHandle) error) error {
	return fn(p.handle)
}

//xops:syncclosure
func (p *raceTermPort) WrapCancelableStdin(_ context.Context, src io.Reader, fn func(stdin io.Reader) error) error {
	return fn(src)
}

type raceRemoteSession struct {
	inR, outR, errR *io.PipeReader
	inW, outW, errW *io.PipeWriter
	closeOnce       sync.Once
}

func newRaceRemoteSession() *raceRemoteSession {
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	errR, errW := io.Pipe()
	return &raceRemoteSession{inR: inR, inW: inW, outR: outR, outW: outW, errR: errR, errW: errW}
}

func (s *raceRemoteSession) StdinPipe() (io.WriteCloser, error)                  { return s.inW, nil }
func (s *raceRemoteSession) StdoutPipe() (io.Reader, error)                      { return s.outR, nil }
func (s *raceRemoteSession) StderrPipe() (io.Reader, error)                      { return s.errR, nil }
func (s *raceRemoteSession) ResizePTY(context.Context, ports.TerminalSize) error { return nil }
func (s *raceRemoteSession) Signal(context.Context, string) error                { return nil }
func (s *raceRemoteSession) Start(context.Context, execution.CommandPlan, ports.ExecStreams) error {
	return nil
}
func (s *raceRemoteSession) StartShell(context.Context, ports.ExecStreams) error { return nil }
func (s *raceRemoteSession) Wait(context.Context) (execution.ExecutionOutcome, error) {
	return execution.NewOutcomeCompleted(execution.NewExitCode(0), false)
}
func (s *raceRemoteSession) Close() error {
	s.closeOnce.Do(func() {
		_ = s.inR.Close()
		_ = s.inW.Close()
		_ = s.outR.Close()
		_ = s.outW.Close()
		_ = s.errR.Close()
		_ = s.errW.Close()
	})
	return nil
}

// TestRelayOutputMux_ConcurrentRemoteOutputAndEscapeNoticesNoRace 在 go test -race 下验证 ADR-019 v2.2 S3-Q4a：
//   - 高并发泵入远端 stdout/stderr 与密集 EscapeFilter 提示（~?、~#、~^Z 拒绝、~. 断连）期间，
//     无锁 unsyncTermHandle.Write 严格由 term.Relay 单写者独占调用，零数据竞争、零死锁、零 goroutine 泄漏；
//   - Relay 返回后残留提示经 DrainNotices 同步补写，输出完整包含远端负载与本地转义提示。
func TestRelayOutputMux_ConcurrentRemoteOutputAndEscapeNoticesNoRace(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	sz, _ := ports.NewTerminalSize(80, 24)
	sess := newRaceRemoteSession()
	defer func() { _ = sess.Close() }()

	inDone := make(chan struct{})
	inChunks := make([][]byte, 0, 12)
	for range 4 {
		inChunks = append(inChunks, []byte("\r~?"), []byte("\r~#"), []byte("\r~\x1a"))
	}
	termHandle := &unsyncTermHandle{
		inChunks: inChunks,
		size:     sz,
		resizeCh: make(chan ports.TerminalSize),
		onDoneIn: func() { close(inDone) },
	}
	termPort := &raceTermPort{handle: termHandle}

	var gotOut execution.ExecutionOutcome
	var runErr error
	if err := conc.RunWait(ctx, func(wCtx context.Context, n *conc.Nursery) error {
		if err := n.Go(func(context.Context) error {
			_, _ = io.Copy(io.Discard, sess.inR)
			return nil
		}); err != nil {
			return err
		}
		if err := n.Go(func(context.Context) error {
			for i := range 32 {
				_, _ = fmt.Fprintf(sess.outW, "remote-out-%02d\n", i)
				_, _ = fmt.Fprintf(sess.errW, "remote-err-%02d\n", i)
			}
			<-inDone
			_ = sess.outW.Close()
			_ = sess.errW.Close()
			return nil
		}); err != nil {
			return err
		}
		gotOut, runErr = RunRawTerminalSession(wCtx, nil, sess, termPort, sess.StartShell, RawSessionConfig{
			TermName:       "xterm-256color",
			WantPTY:        true,
			EscapeChar:     option.DefaultEscapeCharSpec(),
			EscapeHelpText: "HELP-BANNER",
			HostLabel:      "race-host",
		})
		_ = sess.Close()
		return nil
	}); err != nil {
		t.Fatalf("RunWait: %v", err)
	}
	if runErr != nil || gotOut.Kind() != execution.OutcomeKindCompleted {
		t.Fatalf("RunRawTerminalSession 失败: out=%v err=%v", gotOut, runErr)
	}
	captured := termHandle.buf.String()
	for _, want := range []string{"remote-out-00", "remote-err-31", "HELP-BANNER", "suspend"} {
		if !strings.Contains(captured, want) {
			t.Fatalf("单写者终端输出缺失 %q，captured len=%d", want, len(captured))
		}
	}
}

// TestRelayOutputMux_DrainNoticesAfterAbort 验证中止后 DrainNotices 无损刷出未消费本地提示。
func TestRelayOutputMux_DrainNoticesAfterAbort(t *testing.T) {
	defer goleak.VerifyNone(t)
	m := newRelayOutputMux()
	m.EnqueueNotice("notice-A|")
	m.EnqueueNotice("notice-B|")
	m.Abort()
	var small [4]byte
	n, err := m.Read(small[:])
	if err != nil || string(small[:n]) != "noti" {
		t.Fatalf("Read 首片失配: n=%d got=%q err=%v", n, string(small[:n]), err)
	}
	rem := string(m.DrainNotices())
	if rem != "ce-A|notice-B|" {
		t.Fatalf("DrainNotices 残片失配: got=%q", rem)
	}
	if _, err := m.WriteRemote(context.Background(), []byte("ignored")); !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("Abort 后 WriteRemote 期望 io.ErrClosedPipe，实际=%v", err)
	}
	// 验证 EnqueueNotice 队列满时不阻塞。
	for range 32 {
		m.EnqueueNotice("burst")
	}
	_ = m.DrainNotices()
	var buf [8]byte
	if _, err := m.Read(buf[:]); !errors.Is(err, io.EOF) {
		t.Fatalf("排空并中止后 Read 期望 io.EOF，实际=%v", err)
	}
}
