//go:build unix

package osfs_test

import (
	"bytes"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/wentf9/xops-cli/core/osfs"
	"github.com/wentf9/xops-cli/core/ports"
	"go.uber.org/goleak"
	"golang.org/x/sys/unix"
)

const osfsFDProbeLimit = 512

func newSocketpairUnixConns(t *testing.T) (*net.UnixConn, *net.UnixConn) {
	t.Helper()
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM, 0)
	if err != nil {
		t.Fatalf("unix.Socketpair 失败: %v", err)
	}
	unix.CloseOnExec(fds[0])
	unix.CloseOnExec(fds[1])
	c1 := rawFDToUnixConn(t, fds[0], "socketpair-0")
	c2 := rawFDToUnixConn(t, fds[1], "socketpair-1")
	t.Cleanup(func() {
		_ = c1.Close()
		_ = c2.Close()
	})
	return c1, c2
}

func rawFDToUnixConn(t *testing.T, fd int, name string) *net.UnixConn {
	t.Helper()
	f := os.NewFile(uintptr(fd), name)
	if f == nil {
		_ = unix.Close(fd)
		t.Fatalf("os.NewFile(%d) 返回 nil", fd)
	}
	defer func() { _ = f.Close() }()
	c, err := net.FileConn(f)
	if err != nil {
		t.Fatalf("net.FileConn(%s) 失败: %v", name, err)
	}
	uc, ok := c.(*net.UnixConn)
	if !ok {
		_ = c.Close()
		t.Fatalf("net.FileConn(%s) 返回非 *net.UnixConn: %T", name, c)
	}
	return uc
}

func getFileFlags(t *testing.T, f *os.File, cmd int) int {
	t.Helper()
	raw, err := f.SyscallConn()
	if err != nil {
		t.Fatalf("SyscallConn 失败: %v", err)
	}
	var (
		flags int
		fcErr error
	)
	if err := raw.Control(func(fd uintptr) { flags, fcErr = unix.FcntlInt(fd, cmd, 0) }); err != nil {
		t.Fatalf("RawConn.Control 失败: %v", err)
	}
	if fcErr != nil {
		t.Fatalf("FcntlInt(%d) 失败: %v", cmd, fcErr)
	}
	return flags
}

func setFileNonBlock(t *testing.T, f *os.File, nonblock bool) {
	t.Helper()
	raw, err := f.SyscallConn()
	if err != nil {
		t.Fatalf("SyscallConn 失败: %v", err)
	}
	var nbErr error
	if err := raw.Control(func(fd uintptr) { nbErr = unix.SetNonblock(int(fd), nonblock) }); err != nil {
		t.Fatalf("RawConn.Control 失败: %v", err)
	}
	if nbErr != nil {
		t.Fatalf("SetNonblock(%v) 失败: %v", nonblock, nbErr)
	}
}

func borrowFileFD(t *testing.T, f *os.File) int {
	t.Helper()
	raw, err := f.SyscallConn()
	if err != nil {
		t.Fatalf("SyscallConn 失败: %v", err)
	}
	var got int
	if err := raw.Control(func(fd uintptr) { got = int(fd) }); err != nil {
		t.Fatalf("RawConn.Control 失败: %v", err)
	}
	return got
}

func snapshotOpenFDsUnix() map[int]bool {
	open := make(map[int]bool, 32)
	for fd := range osfsFDProbeLimit {
		if _, err := unix.FcntlInt(uintptr(fd), unix.F_GETFD, 0); err == nil {
			open[fd] = true
		}
	}
	return open
}

func diffOpenFDsUnix(before map[int]bool) []int {
	after := snapshotOpenFDsUnix()
	var leaked []int
	for fd := range after {
		if !before[fd] {
			leaked = append(leaked, fd)
		}
	}
	return leaked
}

func assertZeroFDLeakUnix(t *testing.T, before map[int]bool) {
	t.Helper()
	if leaked := diffOpenFDsUnix(before); len(leaked) > 0 {
		t.Fatalf("检测到未关闭泄漏 FD: %v", leaked)
	}
}

func assertOSFSRecvCorruptErr(t *testing.T, c *net.UnixConn, wantField string) {
	t.Helper()
	f, err := osfs.RecvUnixFD(c)
	if !errors.Is(err, ports.ErrCorruptData) || f != nil {
		t.Fatalf("RecvUnixFD(%s) = (%v, %v), 期望 ErrCorruptData", wantField, f, err)
	}
	if !strings.Contains(err.Error(), wantField) {
		t.Fatalf("RecvUnixFD 错误 %q 未包含期望字段 %q", err.Error(), wantField)
	}
}

func assertOSFSRecvCorrupt(t *testing.T, c *net.UnixConn, wantField string, before map[int]bool) {
	t.Helper()
	assertOSFSRecvCorruptErr(t, c, wantField)
	assertZeroFDLeakUnix(t, before)
}

func TestOpenNullDeviceUnix(t *testing.T) {
	f, err := osfs.OpenNullDevice()
	if err != nil {
		t.Fatalf("OpenNullDevice 失败: %v", err)
	}
	defer func() {
		if cErr := f.Close(); cErr != nil {
			t.Errorf("关闭空设备句柄失败: %v", cErr)
		}
	}()

	// 校验 S_IFCHR 字符设备与 FD_CLOEXEC 标志。
	raw, err := f.SyscallConn()
	if err != nil {
		t.Fatalf("空设备 SyscallConn 失败: %v", err)
	}
	var (
		st      unix.Stat_t
		statErr error
	)
	if err := raw.Control(func(fd uintptr) { statErr = unix.Fstat(int(fd), &st) }); err != nil {
		t.Fatalf("空设备 RawConn.Control 失败: %v", err)
	}
	if statErr != nil || st.Mode&unix.S_IFMT != unix.S_IFCHR {
		t.Fatalf("空设备 Fstat 异常: mode=0%o err=%v", st.Mode, statErr)
	}
	if fdFlags := getFileFlags(t, f, unix.F_GETFD); fdFlags&unix.FD_CLOEXEC == 0 {
		t.Fatalf("空设备句柄缺少 FD_CLOEXEC: flags=0x%x", fdFlags)
	}

	payload := []byte("discard-null-device-data")
	if n, wErr := f.Write(payload); wErr != nil || n != len(payload) {
		t.Fatalf("写入 /dev/null 失败: n=%d err=%v", n, wErr)
	}
	var buf [16]byte
	if n, rErr := f.Read(buf[:]); n != 0 || !errors.Is(rErr, io.EOF) {
		t.Fatalf("读取 /dev/null = (%d, %v), 期望 (0, io.EOF)", n, rErr)
	}
}

func TestUnixFDRoundTripAndCloexec(t *testing.T) {
	defer goleak.VerifyNone(t)
	c1, c2 := newSocketpairUnixConns(t)

	pr, pw, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe 失败: %v", err)
	}
	defer func() {
		_ = pr.Close()
		_ = pw.Close()
	}()

	if err := osfs.SendUnixFD(c1, pr); err != nil {
		t.Fatalf("SendUnixFD(pipe) 失败: %v", err)
	}
	got, err := osfs.RecvUnixFD(c2)
	if err != nil {
		t.Fatalf("RecvUnixFD(pipe) 失败: %v", err)
	}
	defer func() { _ = got.Close() }()

	if fdFlags := getFileFlags(t, got, unix.F_GETFD); fdFlags&unix.FD_CLOEXEC == 0 {
		t.Fatalf("RecvUnixFD 返回句柄缺少 FD_CLOEXEC: flags=0x%x", fdFlags)
	}
	want := []byte("osfs-scm-rights-pipe")
	if _, err := pw.Write(want); err != nil {
		t.Fatalf("写入管道失败: %v", err)
	}
	buf := make([]byte, len(want))
	if _, err := io.ReadFull(got, buf); err != nil || !bytes.Equal(buf, want) {
		t.Fatalf("经 RecvUnixFD 读管道失败: got=%q err=%v", string(buf), err)
	}

	verifyRegularFileFDRoundTrip(t, c1, c2)
}

func verifyRegularFileFDRoundTrip(t *testing.T, c1, c2 *net.UnixConn) {
	t.Helper()
	tmpPath := filepath.Join(t.TempDir(), "sample.txt")
	fileData := []byte("osfs-regular-file-fd")
	if err := os.WriteFile(tmpPath, fileData, 0o600); err != nil {
		t.Fatalf("WriteFile 失败: %v", err)
	}
	regF, err := os.Open(tmpPath)
	if err != nil {
		t.Fatalf("os.Open 失败: %v", err)
	}
	defer func() { _ = regF.Close() }()

	if err := osfs.SendUnixFD(c1, regF); err != nil {
		t.Fatalf("SendUnixFD(regular file) 失败: %v", err)
	}
	gotReg, err := osfs.RecvUnixFD(c2)
	if err != nil {
		t.Fatalf("RecvUnixFD(regular file) 失败: %v", err)
	}
	defer func() { _ = gotReg.Close() }()
	readBack, err := io.ReadAll(gotReg)
	if err != nil || !bytes.Equal(readBack, fileData) {
		t.Fatalf("经 RecvUnixFD 读取常规文件失败: got=%q err=%v", string(readBack), err)
	}
}

func TestUnixFDPreservesNonBlock(t *testing.T) {
	defer goleak.VerifyNone(t)
	c1, c2 := newSocketpairUnixConns(t)
	pr, pw, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe 失败: %v", err)
	}
	defer func() {
		_ = pr.Close()
		_ = pw.Close()
	}()

	setFileNonBlock(t, pr, true)
	if fl := getFileFlags(t, pr, unix.F_GETFL); fl&unix.O_NONBLOCK == 0 {
		t.Fatalf("前置 O_NONBLOCK 未生效: flags=0x%x", fl)
	}

	if err := osfs.SendUnixFD(c1, pr); err != nil {
		t.Fatalf("SendUnixFD(nonblock pipe) 失败: %v", err)
	}
	got, err := osfs.RecvUnixFD(c2)
	if err != nil {
		t.Fatalf("RecvUnixFD(nonblock pipe) 失败: %v", err)
	}
	_ = got.Close()

	if fl := getFileFlags(t, pr, unix.F_GETFL); fl&unix.O_NONBLOCK == 0 {
		t.Fatalf("SendUnixFD 意外清除了 O_NONBLOCK（疑似误调 f.Fd()）: flags=0x%x", fl)
	}
	if sz, tErr := osfs.TerminalSizeOfFD(pr); tErr == nil || sz.IsValid() {
		t.Fatalf("对非 TTY 管道调用 TerminalSizeOfFD 应失败: sz=%v err=%v", sz, tErr)
	}
	if fl := getFileFlags(t, pr, unix.F_GETFL); fl&unix.O_NONBLOCK == 0 {
		t.Fatalf("TerminalSizeOfFD 意外清除了 O_NONBLOCK（疑似误调 f.Fd()）: flags=0x%x", fl)
	}
}

func TestUnixFDNilAndClosedGuards(t *testing.T) {
	c1, _ := newSocketpairUnixConns(t)
	pr, pw, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe 失败: %v", err)
	}
	defer func() {
		_ = pr.Close()
		_ = pw.Close()
	}()

	if err := osfs.SendUnixFD(nil, pr); !errors.Is(err, ports.ErrInvalidArgument) {
		t.Fatalf("SendUnixFD(nil, pr) = %v, 期望 ErrInvalidArgument", err)
	}
	if err := osfs.SendUnixFD(c1, nil); !errors.Is(err, ports.ErrInvalidArgument) {
		t.Fatalf("SendUnixFD(c1, nil) = %v, 期望 ErrInvalidArgument", err)
	}
	if f, err := osfs.RecvUnixFD(nil); !errors.Is(err, ports.ErrInvalidArgument) || f != nil {
		t.Fatalf("RecvUnixFD(nil) = (%v, %v), 期望 ErrInvalidArgument", f, err)
	}
	if sz, err := osfs.TerminalSizeOfFD(nil); !errors.Is(err, ports.ErrInvalidArgument) || sz.IsValid() {
		t.Fatalf("TerminalSizeOfFD(nil) = (%v, %v), 期望 ErrInvalidArgument", sz, err)
	}

	closedR, closedW, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe 失败: %v", err)
	}
	_ = closedR.Close()
	_ = closedW.Close()
	if err := osfs.SendUnixFD(c1, closedR); err == nil {
		t.Fatal("SendUnixFD(closed) 应返回非空错误")
	}
	if sz, err := osfs.TerminalSizeOfFD(closedR); err == nil || sz.IsValid() {
		t.Fatalf("TerminalSizeOfFD(closed) = (%v, %v), 期望非空错误", sz, err)
	}
}

func repeatFD(fd, count int) []int {
	out := make([]int, count)
	for i := range out {
		out[i] = fd
	}
	return out
}

func assertCtruncFDLeakPolicyUnix(t *testing.T, before map[int]bool) {
	t.Helper()
	if runtime.GOOS == "darwin" {
		// Darwin/XNU unp_externalize 内核缺陷：当 SCM_RIGHTS 超过接收控制缓冲时，
		// XNU 先将全部 32 枚 FD 安装进进程 FD 表，随后置位 MSG_CTRUNC 并丢弃控制消息（oobn == 0）
		// 且未回收已安装 FD，用户态无从获取其编号；此处在测试清理阶段回收差集以保持后续测试隔离。
		for _, fd := range diffOpenFDsUnix(before) {
			_ = unix.Close(fd)
		}
		return
	}
	assertZeroFDLeakUnix(t, before)
}

func TestUnixFDMalformedFramesZeroLeak(t *testing.T) {
	defer goleak.VerifyNone(t)
	c1, c2 := newSocketpairUnixConns(t)
	pr, pw, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe 失败: %v", err)
	}
	defer func() {
		_ = pr.Close()
		_ = pw.Close()
	}()
	pipeFD := borrowFileFD(t, pr)

	t.Run("extra_fds_zero_leak", func(t *testing.T) {
		before := snapshotOpenFDsUnix()
		for _, count := range []int{2, 8} {
			if _, _, err := c1.WriteMsgUnix([]byte{0}, unix.UnixRights(repeatFD(pipeFD, count)...), nil); err != nil {
				t.Fatalf("WriteMsgUnix(%d FDs) 失败: %v", count, err)
			}
			assertOSFSRecvCorrupt(t, c2, "scm_rights_fds", before)
		}
	})
	t.Run("msg_ctrunc_zero_leak", func(t *testing.T) {
		before := snapshotOpenFDsUnix()
		if _, _, err := c1.WriteMsgUnix([]byte{0}, unix.UnixRights(repeatFD(pipeFD, 32)...), nil); err != nil {
			t.Fatalf("WriteMsgUnix(32 FDs) 失败: %v", err)
		}
		assertOSFSRecvCorruptErr(t, c2, "cmsg_flags")
		assertCtruncFDLeakPolicyUnix(t, before)
	})
	t.Run("zero_fds_and_bad_byte", func(t *testing.T) {
		before := snapshotOpenFDsUnix()
		if _, _, err := c1.WriteMsgUnix([]byte{0}, nil, nil); err != nil {
			t.Fatalf("WriteMsgUnix(0 FDs) 失败: %v", err)
		}
		assertOSFSRecvCorrupt(t, c2, "scm_rights_fds", before)
		if _, _, err := c1.WriteMsgUnix([]byte{0x7f}, unix.UnixRights(pipeFD), nil); err != nil {
			t.Fatalf("WriteMsgUnix(0x7f + 1 FD) 失败: %v", err)
		}
		assertOSFSRecvCorrupt(t, c2, "scm_rights_byte", before)
	})
}

func TestUnixFDDeadlineAndEOFZeroLeak(t *testing.T) {
	defer goleak.VerifyNone(t)
	s1, s2 := newSocketpairUnixConns(t)
	before := snapshotOpenFDsUnix()
	if err := s2.SetReadDeadline(time.Now().Add(25 * time.Millisecond)); err != nil {
		t.Fatalf("SetReadDeadline 失败: %v", err)
	}
	f, err := osfs.RecvUnixFD(s2)
	if f != nil || err == nil {
		t.Fatalf("RecvUnixFD(timeout) = (%v, %v), 期望超时错误", f, err)
	}
	if ne, ok := errors.AsType[net.Error](err); !ok || !ne.Timeout() {
		t.Fatalf("RecvUnixFD(timeout) 返回非超时错误: %v", err)
	}
	if err := s2.SetReadDeadline(time.Time{}); err != nil {
		t.Fatalf("清除 ReadDeadline 失败: %v", err)
	}
	if err := s1.Close(); err != nil {
		t.Fatalf("关闭对端失败: %v", err)
	}
	if f, err := osfs.RecvUnixFD(s2); !errors.Is(err, io.EOF) || f != nil {
		t.Fatalf("RecvUnixFD(EOF) = (%v, %v), 期望 io.EOF", f, err)
	}
	assertZeroFDLeakUnix(t, before)
}
