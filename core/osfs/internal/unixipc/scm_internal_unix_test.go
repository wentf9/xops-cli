//go:build unix

package unixipc

import (
	"errors"
	"slices"
	"testing"

	"github.com/wentf9/xops-cli/core/ports"
	"golang.org/x/sys/unix"
)

// makeUncloexecPipe 创建未设置 FD_CLOEXEC 的 Unix 管道，用于白盒验证 parseAndCloexecRights 立即施加 FD_CLOEXEC。
func makeUncloexecPipe(t *testing.T) (int, int) {
	t.Helper()
	var fds [2]int
	if err := unix.Pipe(fds[:]); err != nil {
		t.Fatalf("unix.Pipe 失败: %v", err)
	}
	// 显式清除读端 FD_CLOEXEC，确保后续观测到的 FD_CLOEXEC 由 parseAndCloexecRights 施加。
	if _, err := unix.FcntlInt(uintptr(fds[0]), unix.F_SETFD, 0); err != nil {
		CloseFD(fds[0])
		CloseFD(fds[1])
		t.Fatalf("F_SETFD(0) 失败: %v", err)
	}
	unix.CloseOnExec(fds[1])
	t.Cleanup(func() {
		CloseFD(fds[0])
		CloseFD(fds[1])
	})
	return fds[0], fds[1]
}

func assertCloexecThenCloseAll(t *testing.T, gotFDs, wantFDs []int) {
	t.Helper()
	if !slices.Equal(gotFDs, wantFDs) {
		t.Fatalf("提取 FD 集合 = %v, 期望 %v", gotFDs, wantFDs)
	}
	for _, fd := range gotFDs {
		flags, err := unix.FcntlInt(uintptr(fd), unix.F_GETFD, 0)
		if err != nil || flags&unix.FD_CLOEXEC == 0 {
			t.Fatalf("FD %d 缺少 FD_CLOEXEC: flags=0x%x err=%v", fd, flags, err)
		}
	}
	closeAllFDs(gotFDs)
	for _, fd := range gotFDs {
		if _, err := unix.FcntlInt(uintptr(fd), unix.F_GETFD, 0); !errors.Is(err, unix.EBADF) {
			t.Fatalf("closeAllFDs 后 FD %d 仍未关闭: err=%v, 期望 EBADF", fd, err)
		}
	}
}

// TestParseAndCloexecRightsTrailingTruncatedCmsg 白盒验证有效 SCM_RIGHTS 后跟随各类截断/损坏尾随 cmsghdr 时，
// 已解析 FD 均立即施加 FD_CLOEXEC 并连同 ErrCorruptData 返回，确保 closeAllFDs 全量回收零泄漏。
func TestParseAndCloexecRightsTrailingTruncatedCmsg(t *testing.T) {
	t.Run("truncated_body_after_valid_rights", func(t *testing.T) {
		fd1, _ := makeUncloexecPipe(t)
		fd2, _ := makeUncloexecPipe(t)
		// 构造完整第一条 SCM_RIGHTS + 仅有头部但载荷被截断（h.Len > len(rem)）的第二条 cmsghdr。
		first := unix.UnixRights(fd1)
		secondTrunc := unix.UnixRights(fd2)[:unix.CmsgLen(0)]
		oob := append(first, secondTrunc...)

		gotFDs, err := parseAndCloexecRights(oob)
		if !errors.Is(err, ports.ErrCorruptData) {
			t.Fatalf("parseAndCloexecRights(truncated body) err = %v, 期望 ErrCorruptData", err)
		}
		assertCloexecThenCloseAll(t, gotFDs, []int{fd1})
	})

	t.Run("truncated_short_header_after_valid_rights", func(t *testing.T) {
		fd1, _ := makeUncloexecPipe(t)
		fd2, _ := makeUncloexecPipe(t)
		// 构造完整第一条 SCM_RIGHTS + 短于 CmsgLen(0) 的半截 cmsghdr 尾随字节。
		first := unix.UnixRights(fd1)
		shortTail := unix.UnixRights(fd2)[:4]
		oob := append(first, shortTail...)

		gotFDs, err := parseAndCloexecRights(oob)
		if !errors.Is(err, ports.ErrCorruptData) {
			t.Fatalf("parseAndCloexecRights(short header) err = %v, 期望 ErrCorruptData", err)
		}
		assertCloexecThenCloseAll(t, gotFDs, []int{fd1})
	})

	t.Run("zero_len_header_after_two_valid_rights", func(t *testing.T) {
		fd1, _ := makeUncloexecPipe(t)
		fd2, _ := makeUncloexecPipe(t)
		// 两条完整 SCM_RIGHTS 后紧跟 h.Len==0 (< SizeofCmsghdr) 的损坏控制消息头。
		oob := append(unix.UnixRights(fd1), unix.UnixRights(fd2)...)
		oob = append(oob, make([]byte, unix.CmsgSpace(unixFDWireBytes))...)

		gotFDs, err := parseAndCloexecRights(oob)
		if !errors.Is(err, ports.ErrCorruptData) {
			t.Fatalf("parseAndCloexecRights(zero header) err = %v, 期望 ErrCorruptData", err)
		}
		assertCloexecThenCloseAll(t, gotFDs, []int{fd1, fd2})
	})

	t.Run("unaligned_rights_payload_extracts_prefix_without_panic", func(t *testing.T) {
		fd1, _ := makeUncloexecPipe(t)
		fd2, _ := makeUncloexecPipe(t)
		hdr, rawData, _, err := unix.ParseOneSocketControlMessage(unix.UnixRights(fd1, fd2))
		if err != nil || len(rawData) < 5 {
			t.Fatalf("构造测试 SCM_RIGHTS 载荷失败: len=%d err=%v", len(rawData), err)
		}
		gotFDs, pErr := extractRightsFDs(hdr, rawData[:5])
		if !errors.Is(pErr, ports.ErrCorruptData) {
			t.Fatalf("extractRightsFDs(5B) err = %v, 期望 ErrCorruptData", pErr)
		}
		assertCloexecThenCloseAll(t, gotFDs, []int{fd1})
	})
}
