//go:build unix

package unixipc_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/core/osfs/internal/unixipc"
	"github.com/wentf9/xops-cli/core/ports"
	"go.uber.org/goleak"
	"golang.org/x/sys/unix"
)

const (
	fdLeakProbeLimit  = 512
	maxUnixSunPathLen = 103
)

// shortUnixSockPath 为本地 AF_UNIX 测试套接字生成不超过 BSD/macOS sun_path 上限（103B）的路径；
// 若 t.TempDir()+"/u" 超过上限，则直接经 unix.Mkdir 在 /tmp 下创建短目录并注册清理（全程零 os/filepath 导入）。
func shortUnixSockPath(t *testing.T) string {
	t.Helper()
	sockPath := t.TempDir() + "/u"
	if len(sockPath) <= maxUnixSunPathLen {
		return sockPath
	}
	var rnd [8]byte
	for range 8 {
		if _, err := rand.Read(rnd[:]); err != nil {
			t.Fatalf("crypto/rand.Read 失败: %v", err)
		}
		dir := "/tmp/uipc-" + hex.EncodeToString(rnd[:])
		err := unix.Mkdir(dir, 0o700)
		if errors.Is(err, unix.EEXIST) {
			continue
		}
		if err != nil {
			t.Fatalf("unix.Mkdir(%q) 失败: %v", dir, err)
		}
		sockPath = dir + "/u"
		t.Cleanup(func() {
			_ = unix.Unlink(sockPath)
			_ = unix.Rmdir(dir)
		})
		return sockPath
	}
	t.Fatal("无法在 /tmp 下分配不冲突的短 unixipc 测试目录")
	return ""
}

// newUnixConnPair 在短临时目录内建立一对已连接的本地 AF_UNIX SOCK_STREAM 连接（零 os 导入）。
func newUnixConnPair(t *testing.T) (*net.UnixConn, *net.UnixConn) {
	t.Helper()
	sockPath := shortUnixSockPath(t)
	addr := &net.UnixAddr{Net: "unix", Name: sockPath}
	ln, err := net.ListenUnix("unix", addr)
	if err != nil {
		t.Fatalf("ListenUnix(%q) 失败: %v", sockPath, err)
	}
	defer func() { _ = ln.Close() }()

	var cliConn, srvConn *net.UnixConn
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	err = conc.RunWait(ctx, func(_ context.Context, n *conc.Nursery) error {
		if err := n.Go(func(dCtx context.Context) error {
			var dialer net.Dialer
			conn, dErr := dialer.DialUnix(dCtx, "unix", nil, addr)
			cliConn = conn
			return dErr
		}); err != nil {
			return err
		}
		var aErr error
		srvConn, aErr = ln.AcceptUnix()
		return aErr
	})
	if err != nil {
		closeUnixConns(cliConn, srvConn)
		t.Fatalf("建立 AF_UNIX 环回连接对失败: %v", err)
	}
	t.Cleanup(func() { closeUnixConns(cliConn, srvConn) })
	return cliConn, srvConn
}

func closeUnixConns(conns ...*net.UnixConn) {
	for _, c := range conns {
		if c != nil {
			_ = c.Close()
		}
	}
}

func makeUnixPipe(t *testing.T) (int, int) {
	t.Helper()
	var fds [2]int
	if err := unix.Pipe(fds[:]); err != nil {
		t.Fatalf("unix.Pipe 失败: %v", err)
	}
	unix.CloseOnExec(fds[0])
	unix.CloseOnExec(fds[1])
	t.Cleanup(func() {
		unixipc.CloseFD(fds[0])
		unixipc.CloseFD(fds[1])
	})
	return fds[0], fds[1]
}

func snapshotOpenFDs() map[int]bool {
	open := make(map[int]bool, 32)
	for fd := range fdLeakProbeLimit {
		if _, err := unix.FcntlInt(uintptr(fd), unix.F_GETFD, 0); err == nil {
			open[fd] = true
		}
	}
	return open
}

func diffOpenFDs(before map[int]bool) []int {
	after := snapshotOpenFDs()
	var leaked []int
	for fd := range after {
		if !before[fd] {
			leaked = append(leaked, fd)
		}
	}
	return leaked
}

func assertNoFDLeak(t *testing.T, before map[int]bool) {
	t.Helper()
	if leaked := diffOpenFDs(before); len(leaked) > 0 {
		t.Fatalf("检测到未回收泄漏 FD: %v", leaked)
	}
}

func assertRecvCorruptErr(t *testing.T, srv *net.UnixConn, wantField string) {
	t.Helper()
	fd, err := unixipc.RecvFD(srv)
	if !errors.Is(err, ports.ErrCorruptData) || fd != -1 {
		t.Fatalf("RecvFD(%s) = (%d, %v), 期望 (-1, ErrCorruptData)", wantField, fd, err)
	}
	if !strings.Contains(err.Error(), wantField) {
		t.Fatalf("RecvFD 错误 %q 未包含期望字段 %q", err.Error(), wantField)
	}
}

func assertRecvCorrupt(t *testing.T, srv *net.UnixConn, wantField string, before map[int]bool) {
	t.Helper()
	assertRecvCorruptErr(t, srv, wantField)
	assertNoFDLeak(t, before)
}

func TestSCMSendRecvSingleFD(t *testing.T) {
	defer goleak.VerifyNone(t)
	cli, srv := newUnixConnPair(t)
	rFD, wFD := makeUnixPipe(t)

	if err := unixipc.SendFD(cli, rFD); err != nil {
		t.Fatalf("SendFD 失败: %v", err)
	}
	gotFD, err := unixipc.RecvFD(srv)
	if err != nil {
		t.Fatalf("RecvFD 失败: %v", err)
	}
	if gotFD < 0 || gotFD == rFD {
		t.Fatalf("RecvFD 返回非法或未复制 FD: got=%d sent=%d", gotFD, rFD)
	}
	assertFDCloexecAndPipeIO(t, gotFD, wFD, "hello-unixipc-scm")
	unixipc.CloseFD(gotFD)
	if _, err := unix.FcntlInt(uintptr(gotFD), unix.F_GETFD, 0); !errors.Is(err, unix.EBADF) {
		t.Fatalf("CloseFD 后 F_GETFD = %v, 期望 EBADF", err)
	}
	unixipc.CloseFD(-1)

	verifyConsecutiveThreeFDs(t, cli, srv)
}

func assertFDCloexecAndPipeIO(t *testing.T, gotFD, wFD int, msg string) {
	t.Helper()
	fdFlags, err := unix.FcntlInt(uintptr(gotFD), unix.F_GETFD, 0)
	if err != nil || fdFlags&unix.FD_CLOEXEC == 0 {
		unixipc.CloseFD(gotFD)
		t.Fatalf("接收 FD 缺少 FD_CLOEXEC: flags=0x%x err=%v", fdFlags, err)
	}
	if _, err := unix.Write(wFD, []byte(msg)); err != nil {
		unixipc.CloseFD(gotFD)
		t.Fatalf("写入管道失败: %v", err)
	}
	buf := make([]byte, len(msg))
	n, err := unix.Read(gotFD, buf)
	if err != nil || !bytes.Equal(buf[:n], []byte(msg)) {
		unixipc.CloseFD(gotFD)
		t.Fatalf("经接收 FD 读取管道失败: n=%d got=%q err=%v", n, string(buf[:n]), err)
	}
}

func verifyConsecutiveThreeFDs(t *testing.T, cli, srv *net.UnixConn) {
	t.Helper()
	// 模拟 OpenSSH PROTOCOL.mux NEW_SESSION 连续传递 3 枚独立 FD（stdin/stdout/stderr）。
	r1, w1 := makeUnixPipe(t)
	r2, w2 := makeUnixPipe(t)
	r3, w3 := makeUnixPipe(t)
	sent := [3]int{r1, r2, r3}
	writers := [3]int{w1, w2, w3}
	msgs := [3]string{"fd-0", "fd-1", "fd-2"}

	for _, fd := range sent {
		if err := unixipc.SendFD(cli, fd); err != nil {
			t.Fatalf("连续 SendFD 失败: %v", err)
		}
	}
	for i := range 3 {
		got, err := unixipc.RecvFD(srv)
		if err != nil {
			t.Fatalf("连续 RecvFD[%d] 失败: %v", i, err)
		}
		assertFDCloexecAndPipeIO(t, got, writers[i], msgs[i])
		unixipc.CloseFD(got)
	}
}

func repeatSCMFD(fd, count int) []int {
	out := make([]int, count)
	for i := range out {
		out[i] = fd
	}
	return out
}

func assertSCMCtruncFDLeakPolicy(t *testing.T, before map[int]bool) {
	t.Helper()
	if runtime.GOOS == "darwin" {
		// Darwin/XNU unp_externalize 内核缺陷：当 SCM_RIGHTS 超过接收控制缓冲时，
		// XNU 先将全部 32 枚 FD 安装进进程 FD 表，随后置位 MSG_CTRUNC 并丢弃控制消息（oobn == 0）
		// 且未回收已安装 FD，用户态无从获取其编号；此处经 unix.Close 回收差集保持测试环境洁净。
		for _, fd := range diffOpenFDs(before) {
			_ = unix.Close(fd)
		}
		return
	}
	assertNoFDLeak(t, before)
}

func TestSCMRecvRejectsExtraFDsAndCtrunc(t *testing.T) {
	defer goleak.VerifyNone(t)
	t.Run("extra_fds_zero_leak", func(t *testing.T) {
		cli, srv := newUnixConnPair(t)
		r1, _ := makeUnixPipe(t)
		r2, _ := makeUnixPipe(t)
		before := snapshotOpenFDs()
		if _, _, err := cli.WriteMsgUnix([]byte{0}, unix.UnixRights(r1, r2), nil); err != nil {
			t.Fatalf("WriteMsgUnix(2 FDs) 失败: %v", err)
		}
		assertRecvCorrupt(t, srv, "scm_rights_fds", before)

		// 发送达到 recvMaxRightsFDs（8 枚）但未触发 MSG_CTRUNC 的超限 FD 帧，全平台含 Darwin 均须零泄漏。
		if _, _, err := cli.WriteMsgUnix([]byte{0}, unix.UnixRights(repeatSCMFD(r1, 8)...), nil); err != nil {
			t.Fatalf("WriteMsgUnix(8 FDs) 失败: %v", err)
		}
		assertRecvCorrupt(t, srv, "scm_rights_fds", before)
	})
	t.Run("msg_ctrunc_zero_leak", func(t *testing.T) {
		cli, srv := newUnixConnPair(t)
		r1, _ := makeUnixPipe(t)
		before := snapshotOpenFDs()
		if _, _, err := cli.WriteMsgUnix([]byte{0}, unix.UnixRights(repeatSCMFD(r1, 32)...), nil); err != nil {
			t.Fatalf("WriteMsgUnix(32 FDs) 失败: %v", err)
		}
		assertRecvCorruptErr(t, srv, "cmsg_flags")
		assertSCMCtruncFDLeakPolicy(t, before)
	})
}

func TestSCMRecvRejectsZeroAndBadByte(t *testing.T) {
	defer goleak.VerifyNone(t)
	t.Run("zero_fds", func(t *testing.T) {
		cli, srv := newUnixConnPair(t)
		before := snapshotOpenFDs()
		if _, _, err := cli.WriteMsgUnix([]byte{0}, nil, nil); err != nil {
			t.Fatalf("WriteMsgUnix(0 FDs) 失败: %v", err)
		}
		assertRecvCorrupt(t, srv, "scm_rights_fds", before)
	})
	t.Run("nonzero_payload_zero_leak", func(t *testing.T) {
		cli, srv := newUnixConnPair(t)
		r1, _ := makeUnixPipe(t)
		before := snapshotOpenFDs()
		if _, _, err := cli.WriteMsgUnix([]byte{0x42}, unix.UnixRights(r1), nil); err != nil {
			t.Fatalf("WriteMsgUnix(0x42 + 1 FD) 失败: %v", err)
		}
		assertRecvCorrupt(t, srv, "scm_rights_byte", before)
	})
}

func TestSCMRecvRejectsEOFAndTimeout(t *testing.T) {
	defer goleak.VerifyNone(t)
	t.Run("eof", func(t *testing.T) {
		cli, srv := newUnixConnPair(t)
		before := snapshotOpenFDs()
		if err := cli.Close(); err != nil {
			t.Fatalf("关闭对端套接字失败: %v", err)
		}
		if fd, err := unixipc.RecvFD(srv); !errors.Is(err, io.EOF) || fd != -1 {
			t.Fatalf("RecvFD(EOF) = (%d, %v), 期望 (-1, io.EOF)", fd, err)
		}
		assertNoFDLeak(t, before)
	})
	t.Run("read_deadline_timeout", func(t *testing.T) {
		_, srv := newUnixConnPair(t)
		before := snapshotOpenFDs()
		if err := srv.SetReadDeadline(time.Now().Add(25 * time.Millisecond)); err != nil {
			t.Fatalf("SetReadDeadline 失败: %v", err)
		}
		fd, err := unixipc.RecvFD(srv)
		if fd != -1 || err == nil {
			t.Fatalf("RecvFD(timeout) = (%d, %v), 期望超时错误", fd, err)
		}
		if ne, ok := errors.AsType[net.Error](err); !ok || !ne.Timeout() {
			t.Fatalf("RecvFD(timeout) 返回非超时错误: %v", err)
		}
		assertNoFDLeak(t, before)
	})
}

func TestSCMGuardsAndTerminalSize(t *testing.T) {
	if !unixipc.Supported() {
		t.Fatal("Unix 平台 Supported() 必须为 true")
	}
	cli, _ := newUnixConnPair(t)
	if err := unixipc.SendFD(nil, 0); !errors.Is(err, ports.ErrInvalidArgument) {
		t.Fatalf("SendFD(nil, 0) = %v, 期望 ErrInvalidArgument", err)
	}
	if err := unixipc.SendFD(cli, -1); !errors.Is(err, ports.ErrInvalidArgument) {
		t.Fatalf("SendFD(cli, -1) = %v, 期望 ErrInvalidArgument", err)
	}
	if fd, err := unixipc.RecvFD(nil); !errors.Is(err, ports.ErrInvalidArgument) || fd != -1 {
		t.Fatalf("RecvFD(nil) = (%d, %v), 期望 (-1, ErrInvalidArgument)", fd, err)
	}
	if sz, err := unixipc.TerminalSize(-1); !errors.Is(err, ports.ErrInvalidArgument) || sz.IsValid() {
		t.Fatalf("TerminalSize(-1) = (%v, %v), 期望 ErrInvalidArgument", sz, err)
	}
	rFD, _ := makeUnixPipe(t)
	if sz, err := unixipc.TerminalSize(rFD); err == nil || sz.IsValid() {
		t.Fatalf("对非 TTY 管道调用 TerminalSize 应失败: sz=%v err=%v", sz, err)
	}
}
