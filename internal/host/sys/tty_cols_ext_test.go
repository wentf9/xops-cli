package sys_test

import (
	"bytes"
	"io"
	"os"
	"testing"

	"github.com/wentf9/xops-cli/internal/host/sys"
)

func TestStreamTTYCols_FailClosedOnNonTTYAndNil(t *testing.T) {
	if cols, ok := sys.StreamTTYCols(nil); ok || cols != 0 {
		t.Fatalf("StreamTTYCols(nil) = (%d, %v), want (0, false)", cols, ok)
	}
	var nilFile *os.File
	if cols, ok := sys.StreamTTYCols(nilFile); ok || cols != 0 {
		t.Fatalf("StreamTTYCols((*os.File)(nil)) = (%d, %v), want (0, false)", cols, ok)
	}
	if cols, ok := sys.StreamTTYCols(&bytes.Buffer{}); ok || cols != 0 {
		t.Fatalf("StreamTTYCols(buffer) = (%d, %v), want (0, false)", cols, ok)
	}
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe 失败: %v", err)
	}
	defer func() {
		_ = r.Close()
		_ = w.Close()
	}()
	if cols, ok := sys.StreamTTYCols(w); ok || cols != 0 {
		t.Fatalf("StreamTTYCols(pipe) = (%d, %v), want (0, false)", cols, ok)
	}
	tmp, err := os.CreateTemp(t.TempDir(), "tty-cols-*")
	if err != nil {
		t.Fatalf("os.CreateTemp 失败: %v", err)
	}
	defer func() { _ = tmp.Close() }()
	if cols, ok := sys.StreamTTYCols(tmp); ok || cols != 0 {
		t.Fatalf("StreamTTYCols(regular file) = (%d, %v), want (0, false)", cols, ok)
	}

	sys.EnableStreamVTOutput(nil)
	sys.EnableStreamVTOutput(nilFile)
	sys.EnableStreamVTOutput(&bytes.Buffer{})
	sys.EnableStreamVTOutput(w)
	sys.EnableStreamVTOutput(tmp)
}

type testStreamWrapper struct {
	inner io.Writer
}

func (w *testStreamWrapper) Write(p []byte) (int, error) {
	if w.inner == nil {
		return len(p), nil
	}
	return w.inner.Write(p)
}

func (w *testStreamWrapper) Unwrap() io.Writer {
	return w.inner
}

func wrapStreamHops(base io.Writer, hops int) io.Writer {
	cur := base
	for range hops {
		cur = &testStreamWrapper{inner: cur}
	}
	return cur
}

func TestStreamTTYUnwrap_CyclesNilAndNonTTYFailClosed(t *testing.T) {
	cyc := &testStreamWrapper{}
	cyc.inner = cyc
	if sys.IsStreamTTY(cyc) {
		t.Fatal("自环包装器 IsStreamTTY 必须返回 false")
	}
	if cols, ok := sys.StreamTTYCols(cyc); ok || cols != 0 {
		t.Fatalf("自环包装器 StreamTTYCols = (%d, %v), want (0, false)", cols, ok)
	}
	sys.EnableStreamVTOutput(cyc)

	nilInner := &testStreamWrapper{inner: nil}
	if sys.IsStreamTTY(nilInner) {
		t.Fatal("nil 内层包装器 IsStreamTTY 必须返回 false")
	}
	if cols, ok := sys.StreamTTYCols(nilInner); ok || cols != 0 {
		t.Fatalf("nil 内层包装器 StreamTTYCols = (%d, %v), want (0, false)", cols, ok)
	}

	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe 失败: %v", err)
	}
	defer func() {
		_ = r.Close()
		_ = w.Close()
	}()
	wrappedPipe := wrapStreamHops(w, 2)
	if sys.IsStreamTTY(wrappedPipe) {
		t.Fatal("包装管道 IsStreamTTY 必须返回 false")
	}
	if cols, ok := sys.StreamTTYCols(wrappedPipe); ok || cols != 0 {
		t.Fatalf("包装管道 StreamTTYCols = (%d, %v), want (0, false)", cols, ok)
	}
}
