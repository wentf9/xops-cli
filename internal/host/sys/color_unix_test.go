//go:build unix

package sys

import (
	"os"
	"testing"

	"github.com/wentf9/xops-cli/internal/termstyle"
)

func TestUnixColorConsoleOS_NilAndNonTTY(t *testing.T) {
	if got := probeStreamColorCapsOS(nil); got != (termstyle.StreamCaps{}) {
		t.Fatalf("probeStreamColorCapsOS(nil) = %+v, want zero", got)
	}

	outCaps, errCaps, restore := prepareConsoleStreamsOS(nil, nil)
	if outCaps != (termstyle.StreamCaps{}) || errCaps != (termstyle.StreamCaps{}) {
		t.Fatalf("prepareConsoleStreamsOS(nil, nil) = (%+v, %+v), want zero", outCaps, errCaps)
	}
	if restore == nil {
		t.Fatal("prepareConsoleStreamsOS 返回的 restore 不得为 nil")
	}
	restore()
	restore()

	rPipe, wPipe, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe 失败: %v", err)
	}
	defer func() {
		_ = rPipe.Close()
		_ = wPipe.Close()
	}()
	tmpFile, err := os.CreateTemp(t.TempDir(), "unix-color-*")
	if err != nil {
		t.Fatalf("os.CreateTemp 失败: %v", err)
	}
	defer func() { _ = tmpFile.Close() }()

	outCaps, errCaps, restore = prepareConsoleStreamsOS(wPipe, tmpFile)
	if outCaps != (termstyle.StreamCaps{}) || errCaps != (termstyle.StreamCaps{}) {
		t.Fatalf("prepareConsoleStreamsOS(pipe, file) = (%+v, %+v), want zero", outCaps, errCaps)
	}
	if restore == nil {
		t.Fatal("prepareConsoleStreamsOS 返回的 restore 不得为 nil")
	}
	restore()
}

func TestUnixColorConsole_ControllingTTYIfAvailable(t *testing.T) {
	tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		t.Skipf("当前环境无可用 /dev/tty（无头 CI 正常情况）: %v", err)
	}
	defer func() { _ = tty.Close() }()

	wantTTY := termstyle.StreamCaps{IsTTY: true, VTEnabled: true}
	if got := ProbeStreamColorCaps(tty); got != wantTTY {
		t.Fatalf("ProbeStreamColorCaps(/dev/tty) = %+v, want %+v", got, wantTTY)
	}
	if got := ProbeStreamColorCaps(wrapColorTestHops(tty, 8)); got != wantTTY {
		t.Fatalf("8 跳包装 /dev/tty = %+v, want %+v", got, wantTTY)
	}
	if got := ProbeStreamColorCaps(wrapColorTestHops(tty, 9)); got != (termstyle.StreamCaps{}) {
		t.Fatalf("9 跳包装 /dev/tty = %+v, want zero", got)
	}

	rPipe, wPipe, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe 失败: %v", err)
	}
	defer func() {
		_ = rPipe.Close()
		_ = wPipe.Close()
	}()

	caps, restore := PrepareConsoleColor(stubEnvPort{vars: map[string]string{"TERM": "xterm-256color"}}, tty, wPipe)
	if restore == nil {
		t.Fatal("restore 不得为 nil")
	}
	defer restore()
	if caps.Stdout != wantTTY || caps.Stderr != (termstyle.StreamCaps{}) {
		t.Fatalf("PrepareConsoleColor(/dev/tty, pipe) = stdout:%+v stderr:%+v, want stdout:%+v stderr:zero", caps.Stdout, caps.Stderr, wantTTY)
	}
}
