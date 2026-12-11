//go:build unix

package interact

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/wentf9/xops-cli/core/ports"
	"golang.org/x/sys/unix"
)

func TestBuildPromptTermiosUnix(t *testing.T) {
	rawLike := unix.Termios{
		Iflag: unix.IGNCR,
		Oflag: 0,
		Lflag: unix.ECHONL,
	}

	echoMode := buildPromptTermiosUnix(rawLike, false)
	if echoMode.Lflag&(unix.ICANON|unix.ISIG|unix.ECHO) != (unix.ICANON | unix.ISIG | unix.ECHO) {
		t.Fatalf("普通提示必须开启 ICANON|ISIG|ECHO: lflag=%#x", echoMode.Lflag)
	}
	if echoMode.Iflag&unix.ICRNL == 0 || echoMode.Iflag&unix.IGNCR != 0 {
		t.Fatalf("普通提示必须开启 ICRNL 且清除 IGNCR: iflag=%#x", echoMode.Iflag)
	}
	if echoMode.Oflag&(unix.OPOST|unix.ONLCR) != (unix.OPOST | unix.ONLCR) {
		t.Fatalf("普通提示必须同时开启 OPOST|ONLCR: oflag=%#x", echoMode.Oflag)
	}

	secretMode := buildPromptTermiosUnix(unix.Termios{Iflag: unix.IGNCR, Oflag: 0, Lflag: unix.ECHO | unix.ECHONL}, true)
	if secretMode.Lflag&(unix.ICANON|unix.ISIG) != (unix.ICANON | unix.ISIG) {
		t.Fatalf("无回显提示必须开启 ICANON|ISIG: lflag=%#x", secretMode.Lflag)
	}
	if secretMode.Iflag&unix.ICRNL == 0 || secretMode.Iflag&unix.IGNCR != 0 {
		t.Fatalf("无回显提示必须开启 ICRNL 且清除 IGNCR: iflag=%#x", secretMode.Iflag)
	}
	if secretMode.Oflag&(unix.OPOST|unix.ONLCR) != (unix.OPOST | unix.ONLCR) {
		t.Fatalf("无回显提示必须同时开启 OPOST|ONLCR: oflag=%#x", secretMode.Oflag)
	}
	if secretMode.Lflag&(unix.ECHO|unix.ECHONL) != 0 {
		t.Fatalf("无回显提示必须同时清除 ECHO 与 ECHONL: lflag=%#x", secretMode.Lflag)
	}
}

func TestBuildPromptOutputTermiosUnix(t *testing.T) {
	orig := unix.Termios{
		Iflag: unix.IGNCR,
		Oflag: 0,
		Lflag: unix.ECHONL,
	}
	outMode := buildPromptOutputTermiosUnix(orig)
	if outMode.Oflag&(unix.OPOST|unix.ONLCR) != (unix.OPOST | unix.ONLCR) {
		t.Fatalf("分离输出 TTY 必须开启 OPOST|ONLCR: oflag=%#x", outMode.Oflag)
	}
	if outMode.Iflag != orig.Iflag || outMode.Lflag != orig.Lflag {
		t.Fatalf("分离输出 TTY 仅应修改 Oflag，不应改动 Iflag/Lflag: got=(%#x,%#x) want=(%#x,%#x)",
			outMode.Iflag, outMode.Lflag, orig.Iflag, orig.Lflag)
	}

	alreadySet := unix.Termios{Oflag: unix.OPOST | unix.ONLCR}
	if buildPromptOutputTermiosUnix(alreadySet) != alreadySet {
		t.Fatal("已开启 OPOST|ONLCR 时应为无变更 no-op")
	}
}

func TestReadCancelableLineUnixFD_FixedCapAndZeroingOnErrorCancel(t *testing.T) {
	t.Run("preallocated_fixed_cap_no_realloc", verifyUnixFixedCapNoRealloc)
	t.Run("timeout_wipes_full_cap", verifyUnixTimeoutWipesFullCap)
	t.Run("overflow_and_empty_eof_wipe_full_cap", verifyUnixOverflowAndEOFWipe)
}

func openTestPipe(t *testing.T) (*os.File, *os.File) {
	t.Helper()
	rPipe, wPipe, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe 失败: %v", err)
	}
	t.Cleanup(func() {
		_ = rPipe.Close()
		_ = wPipe.Close()
	})
	return rPipe, wPipe
}

func verifyUnixFixedCapNoRealloc(t *testing.T) {
	rPipe, wPipe := openTestPipe(t)
	if _, err := io.WriteString(wPipe, "unix-secret-line\n"); err != nil {
		t.Fatalf("写入管道失败: %v", err)
	}
	got, err := readCancelableLineUnixFD(context.Background(), int(rPipe.Fd()), nil)
	if err != nil {
		t.Fatalf("readCancelableLineUnixFD 失败: %v", err)
	}
	if string(got) != "unix-secret-line" {
		t.Fatalf("读取结果 = %q, want %q", string(got), "unix-secret-line")
	}
	if cap(got) != maxPromptLineBytes {
		t.Fatalf("返回缓冲容量 = %d, want %d（零扩容预分配）", cap(got), maxPromptLineBytes)
	}
}

func verifyUnixTimeoutWipesFullCap(t *testing.T) {
	rPipe, wPipe := openTestPipe(t)
	if _, err := io.WriteString(wPipe, "partial-unix-secret"); err != nil {
		t.Fatalf("写入管道失败: %v", err)
	}
	backing := make([]byte, maxPromptLineBytes)
	backing[maxPromptLineBytes-1] = 0xAA
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	if _, err := readCancelableLineUnixFDBuf(ctx, int(rPipe.Fd()), nil, backing[:0]); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("超时读取期望 DeadlineExceeded, got=%v", err)
	}
	if !bytes.Equal(backing, make([]byte, maxPromptLineBytes)) {
		t.Fatal("超时取消后未彻底清零全容量底层缓冲")
	}
}

func verifyUnixOverflowAndEOFWipe(t *testing.T) {
	rPipe, wPipe := openTestPipe(t)
	payload := strings.Repeat("x", maxPromptLineBytes+8) + "\n"
	if _, err := io.WriteString(wPipe, payload); err != nil {
		t.Fatalf("写入超长数据失败: %v", err)
	}
	backing := make([]byte, maxPromptLineBytes)
	backing[maxPromptLineBytes-1] = 0x55
	if _, err := readCancelableLineUnixFDBuf(context.Background(), int(rPipe.Fd()), nil, backing[:0]); !errors.Is(err, ports.ErrLimitExceeded) {
		t.Fatalf("超长输入期望 ErrLimitExceeded, got=%v", err)
	}
	if !bytes.Equal(backing, make([]byte, maxPromptLineBytes)) {
		t.Fatal("超长拒绝后未彻底清零全容量底层缓冲")
	}

	_ = wPipe.Close()
	backing[0] = 0xCC
	backing[maxPromptLineBytes-1] = 0xDD
	if _, err := readCancelableLineUnixFDBuf(context.Background(), int(rPipe.Fd()), nil, backing[:0]); !errors.Is(err, ports.ErrInteractionCanceled) {
		t.Fatalf("空 EOF 期望 ErrInteractionCanceled, got=%v", err)
	}
	if !bytes.Equal(backing, make([]byte, maxPromptLineBytes)) {
		t.Fatal("空 EOF 后未彻底清零全容量底层缓冲")
	}
}
