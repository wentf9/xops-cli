package main

import (
	"bytes"
	"io"
	"testing"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/host/sys"
)

func TestResolveSFTPRawTermOut_MatrixAndIsOutputTTY(t *testing.T) {
	defer goleak.VerifyNone(t)

	var stdout, stderr bytes.Buffer

	cases := []struct {
		name         string
		stdoutTTY    bool
		stderrTTY    bool
		wantOut      io.Writer
		wantSuppress bool
	}{
		{name: "both_tty", stdoutTTY: true, stderrTTY: true, wantOut: &stdout, wantSuppress: false},
		{name: "stdout_only_tty", stdoutTTY: true, stderrTTY: false, wantOut: &stdout, wantSuppress: false},
		{name: "stderr_only_tty", stdoutTTY: false, stderrTTY: true, wantOut: &stderr, wantSuppress: false},
		{name: "neither_tty", stdoutTTY: false, stderrTTY: false, wantOut: io.Discard, wantSuppress: true},
	}

	for _, tc := range cases {
		gotOut, gotSuppress := resolveSFTPRawTermOut(&stdout, &stderr, tc.stdoutTTY, tc.stderrTTY)
		if gotOut != tc.wantOut || gotSuppress != tc.wantSuppress {
			t.Errorf("%s: got=(%T,%v), want=(%T,%v)", tc.name, gotOut, gotSuppress, tc.wantOut, tc.wantSuppress)
		}
	}

	gotNilOut, suppressNilOut := resolveSFTPRawTermOut(nil, nil, true, false)
	if gotNilOut != io.Discard || !suppressNilOut {
		t.Fatalf("nil stdout 回落异常: got=(%T,%v), want=(io.Discard,true)", gotNilOut, suppressNilOut)
	}
	gotNilErr, suppressNilErr := resolveSFTPRawTermOut(&stdout, nil, false, true)
	if gotNilErr != io.Discard || !suppressNilErr {
		t.Fatalf("nil stderr 回落异常: got=(%T,%v), want=(io.Discard,true)", gotNilErr, suppressNilErr)
	}

	var zero *sftpRawTerminalAdapter
	if zero.IsOutputTTY() {
		t.Fatal("nil sftpRawTerminalAdapter.IsOutputTTY 须返回 false")
	}
	interTerm, err := sys.NewStreamTerminal(sys.StreamTerminalSpec{
		In:          bytes.NewBufferString(""),
		Out:         &stdout,
		Interactive: true,
		SizeFn: func() (ports.TerminalSize, error) {
			return ports.NewTerminalSize(80, 24)
		},
	})
	if err != nil {
		t.Fatalf("NewStreamTerminal(interactive): %v", err)
	}
	if !newSFTPRawTerminalAdapter(interTerm, bytes.NewBufferString(""), &stdout).IsOutputTTY() {
		t.Fatal("交互式双端终端 IsOutputTTY 须返回 true")
	}
	nonInterTerm, err := sys.NewStreamTerminal(sys.StreamTerminalSpec{
		In:          bytes.NewBufferString(""),
		Out:         &stdout,
		Interactive: false,
	})
	if err != nil {
		t.Fatalf("NewStreamTerminal(non-interactive): %v", err)
	}
	if newSFTPRawTerminalAdapter(nonInterTerm, bytes.NewBufferString(""), &stdout).IsOutputTTY() {
		t.Fatal("非交互终端 IsOutputTTY 须返回 false")
	}
}
