package wizard_test

import (
	"bytes"
	"context"
	"errors"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/wentf9/xops-cli/core/conc"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/migrate/wizard"
	"go.uber.org/goleak"
)

type blockingContextReader struct {
	started chan struct{}
}

var _ ports.ContextReader = (*blockingContextReader)(nil)

func (r *blockingContextReader) Read([]byte) (int, error) {
	return 0, io.EOF
}

func (r *blockingContextReader) ReadContext(ctx context.Context, _ []byte) (int, error) {
	select {
	case r.started <- struct{}{}:
	default:
	}
	<-ctx.Done()
	return 0, ctx.Err()
}

type sliceContextReader struct {
	data []byte
	pos  int
}

var _ ports.ContextReader = (*sliceContextReader)(nil)

func (r *sliceContextReader) Read(p []byte) (int, error) {
	return r.ReadContext(context.Background(), p)
}

func (r *sliceContextReader) ReadContext(ctx context.Context, p []byte) (int, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	if r.pos >= len(r.data) {
		return 0, io.EOF
	}
	n := copy(p, r.data[r.pos:])
	r.pos += n
	return n, nil
}

func TestLinePrompter_ContextReaderPromptCancellation(t *testing.T) {
	defer goleak.VerifyNone(t)

	reader := &blockingContextReader{started: make(chan struct{}, 1)}
	var out bytes.Buffer
	p := wizard.NewLinePrompter(reader, &out, true)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	start := time.Now()
	var confirmErr error
	runErr := conc.RunWait(context.Background(), func(_ context.Context, n *conc.Nursery) error {
		if gErr := n.Go(func(context.Context) error {
			<-reader.started
			cancel()
			return nil
		}); gErr != nil {
			return gErr
		}
		_, confirmErr = p.Confirm(ctx, "Apply? [y/N]: ", false)
		return nil
	})
	if runErr != nil {
		t.Fatalf("RunWait 失败: %v", runErr)
	}
	if !errors.Is(confirmErr, context.Canceled) {
		t.Fatalf("取消阻塞 Confirm 期望 context.Canceled, got=%v", confirmErr)
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("取消响应过慢: %v", elapsed)
	}
	if !strings.HasSuffix(out.String(), "\n") {
		t.Fatalf("取消中断提示后应补齐换行: %q", out.String())
	}

	timeoutCtx, timeoutCancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer timeoutCancel()
	if _, err := p.InputLine(timeoutCtx, "Name: "); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("超时 InputLine 期望 context.DeadlineExceeded, got=%v", err)
	}
}

func TestLinePrompter_ContextReaderZeroReadaheadAndBounds(t *testing.T) {
	defer goleak.VerifyNone(t)

	src := &sliceContextReader{data: []byte("yes\r\nremaining-secret-line\n")}
	var out bytes.Buffer
	p := wizard.NewLinePrompter(src, &out, true)

	ok, err := p.Confirm(context.Background(), "Continue? ", false)
	if err != nil || !ok {
		t.Fatalf("Confirm = (%v, %v), want (true, nil)", ok, err)
	}
	rem := string(src.data[src.pos:])
	if rem != "remaining-secret-line\n" {
		t.Fatalf("ContextReader 发生了多余预读: 剩余=%q, 期望=%q", rem, "remaining-secret-line\\n")
	}

	overSrc := &sliceContextReader{data: []byte(strings.Repeat("a", 5000) + "\nok\n")}
	pOver := wizard.NewLinePrompter(overSrc, &bytes.Buffer{}, true)
	if _, err := pOver.InputLine(context.Background(), "> "); !errors.Is(err, domi18n.ErrInvalidParam) {
		t.Fatalf("超长行 InputLine 期望 ErrInvalidParam, got=%v", err)
	}
	if next, err := pOver.InputLine(context.Background(), "> "); err != nil || next != "ok" {
		t.Fatalf("超长行排空后下一行应读出 ok: got=(%q, %v)", next, err)
	}

	pEmpty := wizard.NewLinePrompter(&sliceContextReader{}, &bytes.Buffer{}, true)
	if _, err := pEmpty.InputLine(context.Background(), "> "); !errors.Is(err, wizard.ErrCanceled) {
		t.Fatalf("空 EOF 期望 ErrCanceled, got=%v", err)
	}
	pTail := wizard.NewLinePrompter(&sliceContextReader{data: []byte("tail-no-lf")}, &bytes.Buffer{}, true)
	if got, err := pTail.InputLine(context.Background(), "> "); err != nil || got != "tail-no-lf" {
		t.Fatalf("无换行尾部 = (%q, %v), want (tail-no-lf, nil)", got, err)
	}
}

func TestLinePrompter_EmptyEOFEmitsTrailingNewlineWhenPrompted(t *testing.T) {
	defer goleak.VerifyNone(t)

	for _, tc := range []struct {
		name   string
		in     io.Reader
		prompt string
		want   string
	}{
		{name: "context_reader_with_prompt", in: &sliceContextReader{}, prompt: "Choice: ", want: "Choice: \n"},
		{name: "plain_reader_with_prompt", in: strings.NewReader(""), prompt: "Choice: ", want: "Choice: \n"},
		{name: "context_reader_empty_prompt", in: &sliceContextReader{}, prompt: "", want: ""},
		{name: "plain_reader_empty_prompt", in: strings.NewReader(""), prompt: "", want: ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var out bytes.Buffer
			p := wizard.NewLinePrompter(tc.in, &out, true)
			if _, err := p.InputLine(context.Background(), tc.prompt); !errors.Is(err, wizard.ErrCanceled) {
				t.Fatalf("空 EOF 期望 ErrCanceled, got=%v", err)
			}
			if out.String() != tc.want {
				t.Fatalf("空 EOF 输出 = %q, want %q", out.String(), tc.want)
			}
		})
	}
}
