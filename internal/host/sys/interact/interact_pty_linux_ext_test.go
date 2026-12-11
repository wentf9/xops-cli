//go:build linux

package interact_test

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/host/sys/interact"
	"go.uber.org/goleak"
	"golang.org/x/sys/unix"
)

func openLinuxInteractPTYPair(t *testing.T) (master, slave *os.File) {
	t.Helper()
	ptmx, err := os.OpenFile("/dev/ptmx", os.O_RDWR, 0)
	if err != nil {
		t.Skipf("当前环境无法打开 /dev/ptmx，跳过真实 PTY 交互测试: %v", err)
	}
	if err := unix.IoctlSetPointerInt(int(ptmx.Fd()), unix.TIOCSPTLCK, 0); err != nil {
		_ = ptmx.Close()
		t.Fatalf("解锁 Linux PTY 失败: %v", err)
	}
	ptsNum, err := unix.IoctlGetInt(int(ptmx.Fd()), unix.TIOCGPTN)
	if err != nil {
		_ = ptmx.Close()
		t.Fatalf("查询 Linux PTY 编号失败: %v", err)
	}
	pts, err := os.OpenFile(fmt.Sprintf("/dev/pts/%d", ptsNum), os.O_RDWR|unix.O_NOCTTY, 0)
	if err != nil {
		_ = ptmx.Close()
		t.Fatalf("打开 /dev/pts/%d 失败: %v", ptsNum, err)
	}
	t.Cleanup(func() {
		_ = pts.Close()
		_ = ptmx.Close()
	})
	return ptmx, pts
}

func TestLinuxRealPTY_ShowCursorRawRecoveryAndCancelNewline(t *testing.T) {
	defer goleak.VerifyNone(t)
	master, slave := openLinuxInteractPTYPair(t)

	rawMode := presetRawLikePTYTermios(t, slave)

	ui, err := interact.NewFileInteraction(slave, slave)
	if err != nil {
		t.Fatalf("NewFileInteraction 失败: %v", err)
	}
	assertLinuxPTYSecretPromptRecovery(t, master, slave, ui, rawMode)
	assertLinuxPTYConfirmTimeoutNewline(t, master, ui)
}

func presetRawLikePTYTermios(t *testing.T, slave *os.File) unix.Termios {
	t.Helper()
	orig, err := unix.IoctlGetTermios(int(slave.Fd()), unix.TCGETS)
	if err != nil {
		t.Fatalf("读取 PTY termios 失败: %v", err)
	}
	rawMode := *orig
	rawMode.Iflag &^= unix.ICRNL
	rawMode.Lflag &^= unix.ICANON | unix.ECHO | unix.ISIG
	rawMode.Lflag |= unix.ECHONL
	if err := unix.IoctlSetTermios(int(slave.Fd()), unix.TCSETS, &rawMode); err != nil {
		t.Fatalf("预设 raw termios 失败: %v", err)
	}
	return rawMode
}

func assertLinuxPTYSecretPromptRecovery(t *testing.T, master, slave *os.File, ui *interact.Interaction, rawMode unix.Termios) {
	t.Helper()
	if _, err := io.WriteString(master, "\x1b[Asecret42\x1b[D\r"); err != nil {
		t.Fatalf("写入 PTY master 失败: %v", err)
	}
	sReq, err := ports.NewSecretPromptRequest(ports.SecretPromptRequestSpec{Prompt: "Pass:"})
	if err != nil {
		t.Fatalf("NewSecretPromptRequest 失败: %v", err)
	}
	var matched bool
	if err := ui.PromptSecret(context.Background(), sReq, func(box *secret.SecretBox) error {
		return secret.WithBytes([]byte("secret42"), func(want *secret.SecretBox) error {
			matched = box.Equal(want)
			return nil
		})
	}); err != nil || !matched {
		t.Fatalf("真实 PTY PromptSecret 失败: err=%v matched=%v", err, matched)
	}
	after, err := unix.IoctlGetTermios(int(slave.Fd()), unix.TCGETS)
	if err != nil {
		t.Fatalf("读取恢复后 termios 失败: %v", err)
	}
	if after.Iflag != rawMode.Iflag || after.Lflag != rawMode.Lflag {
		t.Fatalf("PromptSecret 退出后未恢复原 termios: want=(%#x,%#x) got=(%#x,%#x)",
			rawMode.Iflag, rawMode.Lflag, after.Iflag, after.Lflag)
	}
	outSecret := readAvailablePTY(t, master)
	if !strings.Contains(outSecret, "\x1b[?25h") || !strings.Contains(outSecret, "Pass:") {
		t.Fatalf("真实 PTY 输出缺少显示光标序列或提示文本: %q", outSecret)
	}
	if strings.Contains(outSecret, "secret42") {
		t.Fatalf("无回显提示泄露了明文口令: %q", outSecret)
	}
}

func assertLinuxPTYConfirmTimeoutNewline(t *testing.T, master *os.File, ui *interact.Interaction) {
	t.Helper()
	cReq, err := ports.NewConfirmRequest(ports.ConfirmRequestSpec{Message: "Deploy?", Risk: security.RiskModerate})
	if err != nil {
		t.Fatalf("NewConfirmRequest 失败: %v", err)
	}
	timeoutCtx, cancel := context.WithTimeout(context.Background(), 80*time.Millisecond)
	defer cancel()
	if v, cErr := ui.Confirm(timeoutCtx, cReq); v != security.VerdictDeny || !errors.Is(cErr, context.DeadlineExceeded) {
		t.Fatalf("超时 Confirm 期望 (Deny, DeadlineExceeded), got=(%v, %v)", v, cErr)
	}
	outConfirm := readAvailablePTY(t, master)
	if !strings.Contains(outConfirm, "\x1b[?25h") || !strings.HasSuffix(outConfirm, "\n") {
		t.Fatalf("超时取消的非密文提示必须发射显示光标并补齐换行: %q", outConfirm)
	}
}

func readAvailablePTY(t *testing.T, master *os.File) string {
	t.Helper()
	fd := int(master.Fd())
	var out strings.Builder
	var buf [4096]byte
	timeoutMs := 200
	for out.Len() < 64*1024 {
		nready, err := pollReadableFD(fd, timeoutMs)
		if err != nil {
			t.Fatalf("轮询 PTY master 失败: %v", err)
		}
		if nready == 0 {
			break
		}
		n, rErr := unix.Read(fd, buf[:])
		if n > 0 {
			out.Write(buf[:n])
			timeoutMs = 20
		}
		if rErr != nil && !errors.Is(rErr, unix.EINTR) && !errors.Is(rErr, unix.EAGAIN) {
			t.Fatalf("读取 PTY master 失败: %v", rErr)
		}
	}
	return out.String()
}

func pollReadableFD(fd int, timeoutMs int) (int, error) {
	fds := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
	for {
		n, err := unix.Poll(fds, timeoutMs)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		return n, err
	}
}

func TestLinuxRealPTY_OPOSTONLCRNewlineBeforeRestore(t *testing.T) {
	defer goleak.VerifyNone(t)
	master, slave := openLinuxInteractPTYPair(t)

	rawMode := presetRawLikePTYTermios(t, slave)
	rawMode.Oflag &^= unix.OPOST | unix.ONLCR
	if err := unix.IoctlSetTermios(int(slave.Fd()), unix.TCSETS, &rawMode); err != nil {
		t.Fatalf("清除 PTY OPOST|ONLCR 失败: %v", err)
	}

	ui, err := interact.NewFileInteraction(slave, slave)
	if err != nil {
		t.Fatalf("NewFileInteraction 失败: %v", err)
	}

	assertPTYSecretCRLFBeforeRestore(t, master, slave, ui, rawMode.Oflag)
	assertPTYConfirmTimeoutCRLFBeforeRestore(t, master, slave, ui, rawMode.Oflag)
}

func assertPTYSecretCRLFBeforeRestore(t *testing.T, master, slave *os.File, ui *interact.Interaction, wantOflag uint32) {
	t.Helper()
	if _, err := io.WriteString(master, "p@ss\r"); err != nil {
		t.Fatalf("写入 PTY master 失败: %v", err)
	}
	sReq, err := ports.NewSecretPromptRequest(ports.SecretPromptRequestSpec{Prompt: "PIN:"})
	if err != nil {
		t.Fatalf("NewSecretPromptRequest 失败: %v", err)
	}
	if err := ui.PromptSecret(context.Background(), sReq, func(box *secret.SecretBox) error {
		return secret.WithBytes([]byte("p@ss"), func(want *secret.SecretBox) error {
			if !box.Equal(want) {
				t.Fatal("口令内容不匹配")
			}
			return nil
		})
	}); err != nil {
		t.Fatalf("PromptSecret 失败: %v", err)
	}
	assertPTYOflagAndCRLF(t, master, slave, wantOflag, "PromptSecret")
}

func assertPTYConfirmTimeoutCRLFBeforeRestore(t *testing.T, master, slave *os.File, ui *interact.Interaction, wantOflag uint32) {
	t.Helper()
	cReq, err := ports.NewConfirmRequest(ports.ConfirmRequestSpec{Message: "Apply?", Risk: security.RiskModerate})
	if err != nil {
		t.Fatalf("NewConfirmRequest 失败: %v", err)
	}
	timeoutCtx, cancel := context.WithTimeout(context.Background(), 80*time.Millisecond)
	defer cancel()
	if v, cErr := ui.Confirm(timeoutCtx, cReq); v != security.VerdictDeny || !errors.Is(cErr, context.DeadlineExceeded) {
		t.Fatalf("超时 Confirm 期望 (Deny, DeadlineExceeded), got=(%v, %v)", v, cErr)
	}
	assertPTYOflagAndCRLF(t, master, slave, wantOflag, "Confirm")
}

func assertPTYOflagAndCRLF(t *testing.T, master, slave *os.File, wantOflag uint32, label string) {
	t.Helper()
	after, err := unix.IoctlGetTermios(int(slave.Fd()), unix.TCGETS)
	if err != nil {
		t.Fatalf("读取 %s 恢复后 termios 失败: %v", label, err)
	}
	if after.Oflag != wantOflag {
		t.Fatalf("%s 退出后 Oflag 未恢复: want=%#x got=%#x", label, wantOflag, after.Oflag)
	}
	out := readAvailablePTY(t, master)
	if !strings.HasSuffix(out, "\r\n") {
		t.Fatalf("%s 补齐换行未在 OPOST|ONLCR 生效期间写出（期望 \\r\\n 结尾）: %q", label, out)
	}
}

func TestLinuxRealPTY_SplitInOutTTYPreparesOutputAndClearsIGNCR(t *testing.T) {
	defer goleak.VerifyNone(t)
	inMaster, inSlave := openLinuxInteractPTYPair(t)
	outMaster, outSlave := openLinuxInteractPTYPair(t)

	inRaw := presetRawLikePTYTermios(t, inSlave)
	inRaw.Iflag |= unix.IGNCR
	if err := unix.IoctlSetTermios(int(inSlave.Fd()), unix.TCSETS, &inRaw); err != nil {
		t.Fatalf("设置 inSlave IGNCR 失败: %v", err)
	}

	outRaw := presetRawLikePTYTermios(t, outSlave)
	outRaw.Oflag &^= unix.OPOST | unix.ONLCR
	if err := unix.IoctlSetTermios(int(outSlave.Fd()), unix.TCSETS, &outRaw); err != nil {
		t.Fatalf("清除 outSlave OPOST|ONLCR 失败: %v", err)
	}

	ui, err := interact.NewFileInteraction(inSlave, outSlave)
	if err != nil {
		t.Fatalf("NewFileInteraction(split PTY) 失败: %v", err)
	}
	out := runSplitPTYSecretPrompt(t, inMaster, outMaster, ui)

	inAfter, err := unix.IoctlGetTermios(int(inSlave.Fd()), unix.TCGETS)
	if err != nil {
		t.Fatalf("读取 inSlave 恢复后 termios 失败: %v", err)
	}
	if inAfter.Iflag != inRaw.Iflag || inAfter.Lflag != inRaw.Lflag {
		t.Fatalf("inSlave termios 未恢复: want=(%#x,%#x) got=(%#x,%#x)", inRaw.Iflag, inRaw.Lflag, inAfter.Iflag, inAfter.Lflag)
	}
	outAfter, err := unix.IoctlGetTermios(int(outSlave.Fd()), unix.TCGETS)
	if err != nil {
		t.Fatalf("读取 outSlave 恢复后 termios 失败: %v", err)
	}
	if outAfter.Oflag != outRaw.Oflag {
		t.Fatalf("outSlave Oflag 未恢复: want=%#x got=%#x", outRaw.Oflag, outAfter.Oflag)
	}
	if !strings.HasSuffix(out, "\r\n") {
		t.Fatalf("分离输出 TTY 补齐换行未在 OPOST|ONLCR 生效期间写出（期望 \\r\\n 结尾）: %q", out)
	}
}

func runSplitPTYSecretPrompt(t *testing.T, inMaster, outMaster *os.File, ui *interact.Interaction) string {
	t.Helper()
	sReq, err := ports.NewSecretPromptRequest(ports.SecretPromptRequestSpec{Prompt: "SplitPIN:"})
	if err != nil {
		t.Fatalf("NewSecretPromptRequest 失败: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	var (
		matched bool
		prompt  strings.Builder
	)
	err = conc.RunWait(ctx, func(_ context.Context, n *conc.Nursery) error {
		if gErr := n.Go(func(gCtx context.Context) error {
			return ui.PromptSecret(gCtx, sReq, func(box *secret.SecretBox) error {
				return secret.WithBytes([]byte("split-pass"), func(want *secret.SecretBox) error {
					matched = box.Equal(want)
					return nil
				})
			})
		}); gErr != nil {
			return gErr
		}
		for !strings.Contains(prompt.String(), "SplitPIN:") {
			chunk := readAvailablePTY(t, outMaster)
			if chunk == "" {
				return context.DeadlineExceeded
			}
			prompt.WriteString(chunk)
		}
		_, wErr := io.WriteString(inMaster, "split-pass\r")
		return wErr
	})
	if err != nil || !matched {
		t.Fatalf("分离 TTY PromptSecret 失败（IGNCR 须被清除）: err=%v matched=%v", err, matched)
	}
	prompt.WriteString(readAvailablePTY(t, outMaster))
	return prompt.String()
}
