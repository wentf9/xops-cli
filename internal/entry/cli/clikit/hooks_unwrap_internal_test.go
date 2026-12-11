package clikit

import (
	"bytes"
	"io"
	"testing"
)

func TestRuntime_StreamTTYCols_SafeLockedWriterUnwrap(t *testing.T) {
	var raw bytes.Buffer
	var probed io.Writer
	var probeCalls int
	rt := &Runtime{
		Hooks: SubEntryHooks{
			StreamTTYCols: func(w io.Writer) (int, bool) {
				probeCalls++
				probed = w
				if w == &raw {
					return 120, true
				}
				return 0, false
			},
		},
	}

	assertStreamTTYColsRejected(t, rt, &probeCalls, (*lockedWriter)(nil), "typed-nil")
	assertStreamTTYColsRejected(t, rt, &probeCalls, &lockedWriter{w: nil}, "nil 内层")
	assertStreamTTYColsRejected(t, rt, &probeCalls, newLockedWriter((*lockedWriter)(nil)), "嵌套 typed-nil")

	assertStreamTTYColsUnwraps(t, rt, &raw, &probed, newLockedWriter(newLockedWriter(&raw)), "双层")
	var w8 io.Writer = &raw
	for range maxLockedWriterUnwrapHops {
		w8 = newLockedWriter(w8)
	}
	assertStreamTTYColsUnwraps(t, rt, &raw, &probed, w8, "8 层")

	assertStreamTTYColsRejected(t, rt, &probeCalls, newLockedWriter(w8), "9 层")
	cyc := &lockedWriter{}
	cyc.w = cyc
	assertStreamTTYColsRejected(t, rt, &probeCalls, cyc, "自环")
}

func assertStreamTTYColsRejected(t *testing.T, rt *Runtime, calls *int, w io.Writer, label string) {
	t.Helper()
	before := *calls
	if cols, ok := rt.StreamTTYCols(w); ok || cols != 0 || *calls != before {
		t.Fatalf("%s *lockedWriter 应失败关闭: cols=%d ok=%v calls=%d", label, cols, ok, *calls-before)
	}
}

func assertStreamTTYColsUnwraps(t *testing.T, rt *Runtime, raw io.Writer, probed *io.Writer, w io.Writer, label string) {
	t.Helper()
	*probed = nil
	if cols, ok := rt.StreamTTYCols(w); !ok || cols != 120 || *probed != raw {
		t.Fatalf("%s *lockedWriter 穿透失败: cols=%d ok=%v same=%v", label, cols, ok, *probed == raw)
	}
}
