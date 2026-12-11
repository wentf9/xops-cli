package complete_test

import (
	"context"
	"errors"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/internal/entry/sftpshell/internal/complete"
	"github.com/wentf9/xops-cli/internal/entry/sftpshell/internal/sftpparse"
	"github.com/wentf9/xops-cli/internal/i18n"
)

func TestCompleter_WindowsBackslashSymmetryAndNewDomains(t *testing.T) {
	defer goleak.VerifyNone(t)

	var seenLocalDirs []string
	var seenRemoteDirs []string
	c := complete.New(complete.Config{
		Commands: []string{"put", "get", "lll", "lshell", "ls"},
		ListLocal: func(_ context.Context, dir string) ([]complete.Entry, error) {
			seenLocalDirs = append(seenLocalDirs, dir)
			return mockLocalEntriesForDir(dir), nil
		},
		ListRemote: func(_ context.Context, dir string) ([]complete.Entry, error) {
			seenRemoteDirs = append(seenRemoteDirs, dir)
			if dir == "/tmp" {
				return []complete.Entry{{Name: "remote.txt"}}, nil
			}
			return []complete.Entry{{Name: "foo*bar.txt"}}, nil
		},
	})
	ctx := context.Background()

	assertWindowsPathCompletionCases(t, ctx, c)
	assertEscapeRoundTripAndNewDomains(t, ctx, c, seenLocalDirs, seenRemoteDirs)
}

func mockLocalEntriesForDir(dir string) []complete.Entry {
	switch dir {
	case "C:/Users":
		return []complete.Entry{{Name: "foo.txt"}}
	case "C:/":
		return []complete.Entry{{Name: "Users", IsDir: true}}
	case "C:/Program Files":
		return []complete.Entry{{Name: "app.exe"}}
	default:
		return []complete.Entry{{Name: "local.log"}}
	}
}

func assertWindowsPathCompletionCases(t *testing.T, ctx context.Context, c *complete.Completer) {
	t.Helper()
	r1 := c.Complete(ctx, []rune(`put C:\Users\f`), len(`put C:\Users\f`))
	if !r1.SingleExact || r1.Replacement != "C:/Users/foo.txt" || !r1.AppendSpace {
		t.Fatalf("Windows 无引号路径补全异常: %+v", r1)
	}
	r2 := c.Complete(ctx, []rune(`lll C:\`), len(`lll C:\`))
	if !r2.SingleExact || r2.Replacement != "C:/Users/" || r2.AppendSpace {
		t.Fatalf("lll Windows 盘符根补全异常: %+v", r2)
	}
	line := `put "C:\Program Files\" /tmp/r`
	r3 := c.Complete(ctx, []rune(line), len(line))
	if !r3.SingleExact || r3.Replacement != "/tmp/remote.txt" {
		t.Fatalf("双引号尾部反斜杠后第二参数补全异常: %+v", r3)
	}
	lineQ := `put "C:\Program Files\a`
	r4 := c.Complete(ctx, []rune(lineQ), len(lineQ))
	if !r4.SingleExact || r4.Replacement != `"C:/Program Files/app.exe"` {
		t.Fatalf("双引号 Windows 路径补全异常: %+v", r4)
	}
	rGlob := c.Complete(ctx, []rune(`ls foo\*b`), len(`ls foo\*b`))
	if !rGlob.SingleExact || rGlob.Replacement != `foo\*bar.txt` {
		t.Fatalf("Glob 元字符转义补全异常: %+v", rGlob)
	}
}

func assertEscapeRoundTripAndNewDomains(
	t *testing.T,
	ctx context.Context,
	c *complete.Completer,
	seenLocalDirs, seenRemoteDirs []string,
) {
	t.Helper()
	errSyntax := i18n.Sentinel(i18n.KeySFTPSyntax)
	samples := []string{
		`C:\Users\foo`,
		`C:\`,
		`foo bar`,
		`foo*bar?baz[1]`,
		`#hash`,
		`a'b"c`,
		`\\server\share`,
	}
	for _, sample := range samples {
		esc := complete.EscapeUnquoted(sample)
		toks, err := sftpparse.ParseLine(esc, errSyntax)
		if err != nil || !slices.Equal(toks, []string{sample}) {
			t.Fatalf("EscapeUnquoted/ParseLine 往返不对称: sample=%q esc=%q toks=%#v err=%v", sample, esc, toks, err)
		}
	}
	if rLshell := c.Complete(ctx, []rune("lshell a"), len("lshell a")); len(rLshell.Candidates) != 0 {
		t.Fatalf("lshell 不应返回路径候选: %+v", rLshell)
	}
	if !slices.Contains(seenLocalDirs, "C:/") || !slices.Contains(seenRemoteDirs, "/tmp") {
		t.Fatalf("目录列举域分布异常: local=%v remote=%v", seenLocalDirs, seenRemoteDirs)
	}
}

func TestWorker_AsyncCancelLatestWinsTimeoutAndError(t *testing.T) {
	defer goleak.VerifyNone(t)

	t.Run("loading_ready_and_empty", runWorkerLoadingReadyEmptyTest)
	t.Run("new_request_cancels_inflight_and_drops_stale", runWorkerCancelLatestWinsTest)
	t.Run("timeout_and_error_surface_status_error", runWorkerTimeoutAndErrorTest)
}

func runWorkerLoadingReadyEmptyTest(t *testing.T) {
	gate := make(chan struct{})
	started := make(chan struct{})
	c := complete.New(complete.Config{
		Commands: []string{"ls", "ll"},
		ListRemote: func(ctx context.Context, _ string) ([]complete.Entry, error) {
			close(started)
			select {
			case <-gate:
				return []complete.Entry{{Name: "alpha.txt"}, {Name: "archive", IsDir: true}}, nil
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		},
	})
	w := complete.NewWorker(c, time.Second)
	err := conc.RunScoped(context.Background(), func(_ context.Context, n *conc.Nursery) error {
		if err := n.Go(w.Run); err != nil {
			return err
		}
		assertWorkerLoadingAndReady(t, w, started, gate)
		id2 := w.Request(complete.WorkerRequest{Runes: []rune("ls zzz"), Cursor: 6})
		if final := waitWorkerFinal(t, w.Results(), id2); final.Status != complete.StatusEmpty {
			t.Fatalf("期望 StatusEmpty，实际=%+v", final)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("RunScoped 失败: %v", err)
	}
}

func assertWorkerLoadingAndReady(t *testing.T, w *complete.Worker, started <-chan struct{}, gate chan struct{}) {
	t.Helper()
	id := w.Request(complete.WorkerRequest{Runes: []rune("ls a"), Cursor: 4})
	<-started
	first := waitWorkerMsg(t, w.Results())
	if first.ReqID != id || first.Status != complete.StatusLoading {
		t.Fatalf("期望 StatusLoading(id=%d)，实际=%+v", id, first)
	}
	close(gate)
	second := waitWorkerMsg(t, w.Results())
	if second.ReqID != id || second.Status != complete.StatusReady || len(second.Result.Items) != 2 {
		t.Fatalf("期望 StatusReady(2 items)，实际=%+v", second)
	}
}

func runWorkerCancelLatestWinsTest(t *testing.T) {
	var canceledFirst atomic.Bool
	firstStarted := make(chan struct{})
	var once sync.Once
	c := complete.New(complete.Config{
		Commands: []string{"ls"},
		ListRemote: func(ctx context.Context, dir string) ([]complete.Entry, error) {
			if dir != "slow" {
				return []complete.Entry{{Name: "fast.txt"}}, nil
			}
			once.Do(func() { close(firstStarted) })
			<-ctx.Done()
			canceledFirst.Store(true)
			return nil, ctx.Err()
		},
	})
	w := complete.NewWorker(c, time.Second)
	err := conc.RunScoped(context.Background(), func(_ context.Context, n *conc.Nursery) error {
		if err := n.Go(w.Run); err != nil {
			return err
		}
		assertLatestRequestSupersedesInFlight(t, w, firstStarted, &canceledFirst)
		return nil
	})
	if err != nil {
		t.Fatalf("RunScoped 失败: %v", err)
	}
}

func assertLatestRequestSupersedesInFlight(
	t *testing.T,
	w *complete.Worker,
	firstStarted <-chan struct{},
	canceledFirst *atomic.Bool,
) {
	t.Helper()
	id1 := w.Request(complete.WorkerRequest{Runes: []rune("ls slow/a"), Cursor: 9})
	<-firstStarted
	id2 := w.Request(complete.WorkerRequest{Runes: []rune("ls fast/f"), Cursor: 9})
	if id2 <= id1 {
		t.Fatalf("ReqID 必须单调递增: id1=%d id2=%d", id1, id2)
	}
	final := waitWorkerFinal(t, w.Results(), id2)
	if final.Status != complete.StatusReady || !final.Result.SingleExact || final.Result.Replacement != "fast/fast.txt" {
		t.Fatalf("期望收到最新请求结果，实际=%+v", final)
	}
	if !canceledFirst.Load() {
		t.Fatal("新请求必须立即取消在途旧请求")
	}
}

func runWorkerTimeoutAndErrorTest(t *testing.T) {
	wantErr := errors.New("permission denied")
	c := complete.New(complete.Config{
		Commands: []string{"ls"},
		ListRemote: func(ctx context.Context, dir string) ([]complete.Entry, error) {
			if dir == "hang" {
				<-ctx.Done()
				return nil, ctx.Err()
			}
			return nil, wantErr
		},
	})
	w := complete.NewWorker(c, 30*time.Millisecond)
	err := conc.RunScoped(context.Background(), func(_ context.Context, n *conc.Nursery) error {
		if err := n.Go(w.Run); err != nil {
			return err
		}
		assertWorkerErrorAndTimeout(t, w, wantErr)
		return nil
	})
	if err != nil {
		t.Fatalf("RunScoped 失败: %v", err)
	}
}

func assertWorkerErrorAndTimeout(t *testing.T, w *complete.Worker, wantErr error) {
	t.Helper()
	idErr := w.Request(complete.WorkerRequest{Runes: []rune("ls fail/a"), Cursor: 9})
	resErr := waitWorkerFinal(t, w.Results(), idErr)
	if resErr.Status != complete.StatusError || !errors.Is(resErr.Err, wantErr) {
		t.Fatalf("期望 StatusError(wantErr)，实际=%+v", resErr)
	}
	idTimeout := w.Request(complete.WorkerRequest{Runes: []rune("ls hang/a"), Cursor: 9})
	resTO := waitWorkerFinal(t, w.Results(), idTimeout)
	if resTO.Status != complete.StatusError || !errors.Is(resTO.Err, context.DeadlineExceeded) {
		t.Fatalf("期望超时 StatusError(DeadlineExceeded)，实际=%+v", resTO)
	}
	w.Request(complete.WorkerRequest{Runes: []rune("ls hang/b"), Cursor: 9})
	w.CancelCurrent()
}

func waitWorkerMsg(t *testing.T, ch <-chan complete.WorkerResult) complete.WorkerResult {
	t.Helper()
	timer := time.NewTimer(2 * time.Second)
	defer timer.Stop()
	select {
	case msg := <-ch:
		return msg
	case <-timer.C:
		t.Fatal("等待 Worker 消息超时")
		return complete.WorkerResult{}
	}
}

func waitWorkerFinal(t *testing.T, ch <-chan complete.WorkerResult, wantID uint64) complete.WorkerResult {
	t.Helper()
	timer := time.NewTimer(2 * time.Second)
	defer timer.Stop()
	for {
		select {
		case msg := <-ch:
			if msg.ReqID != wantID || msg.Status == complete.StatusLoading {
				continue
			}
			return msg
		case <-timer.C:
			t.Fatalf("等待 Worker ReqID=%d 最终结果超时", wantID)
			return complete.WorkerResult{}
		}
	}
}
