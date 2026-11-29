//go:build unix

package unixipc

import (
	"errors"
	"io"
	"net"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/ports"
	"golang.org/x/sys/unix"
)

const (
	// unixFDWireBytes 为 SCM_RIGHTS 控制消息中单枚 int32 文件描述符的线缆字节宽。
	unixFDWireBytes = 4
	// recvMaxRightsFDs 为单次 ReadMsgUnix 控制缓冲预留可完整解析的多余 FD 上限，
	// 既为 Darwin CmsgSpace 对齐与并发附属控制消息提供充足余量，又可完整解析并关闭对端夹带的多枚 FD；
	// 超出上限时内核置位 MSG_CTRUNC，同样先解析关闭全部已交付 FD 后报错。
	recvMaxRightsFDs = 8
)

// Supported 报告当前平台是否支持 Unix SCM_RIGHTS 单 FD 传递与 TIOCGWINSZ 查询原语。
func Supported() bool { return true }

// SendFD 经由已连接的本地 AF_UNIX 套接字执行单次 WriteMsgUnix，按 OpenSSH mm_send_fd 线缆格式
// 发送 1 字节 '\x00' 载荷与 1 枚文件描述符（SCM_RIGHTS），支持 EINTR 重试并遵守连接写截止时间。
func SendFD(conn *net.UnixConn, fd int) error {
	if conn == nil {
		return domi18n.EF(ports.ErrInvalidArgument, domi18n.KeyCommonFieldNil, domi18n.Str("field", "unix_conn"))
	}
	if fd < 0 {
		return domi18n.EF(ports.ErrInvalidArgument, domi18n.KeyCommonFieldNegative, domi18n.Str("field", "fd"))
	}
	payload := [1]byte{0}
	oob := unix.UnixRights(fd)
	for {
		n, oobn, err := conn.WriteMsgUnix(payload[:], oob, nil)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			return domi18n.Wrap(err, domi18n.KeyOSFSSyscallFailed, domi18n.Str("call", "WriteMsgUnix"))
		}
		if n != len(payload) {
			return domi18n.EF(ports.ErrCorruptData, domi18n.KeyCommonMismatch,
				domi18n.Str("field", "scm_rights_payload_len"), domi18n.Int("expected", len(payload)), domi18n.Int("actual", n))
		}
		if oobn != len(oob) {
			return domi18n.EF(ports.ErrCorruptData, domi18n.KeyCommonMismatch,
				domi18n.Str("field", "scm_rights_oob_len"), domi18n.Int("expected", len(oob)), domi18n.Int("actual", oobn))
		}
		return nil
	}
}

// RecvFD 经由已连接的本地 AF_UNIX 套接字执行单次 ReadMsgUnix，按 OpenSSH mm_receive_fd 线缆格式
// 接收精确 1 字节 '\x00' 载荷与精确 1 枚文件描述符，支持 EINTR 重试并遵守连接读截止时间。
// 对解析出的每一枚文件描述符均在任何错误、截断或载荷校验之前立即施加 FD_CLOEXEC；
// 遇 MSG_CTRUNC、EOF、非零载荷或收到数量不等于 1 的文件描述符时，全量关闭已交付 FD 确保零泄漏。
func RecvFD(conn *net.UnixConn) (int, error) {
	if conn == nil {
		return -1, domi18n.EF(ports.ErrInvalidArgument, domi18n.KeyCommonFieldNil, domi18n.Str("field", "unix_conn"))
	}
	var payload [1]byte
	// 叠加额外单 FD CmsgSpace 槽位，保证 Darwin CmsgSpace 填充与并发附属消息下的充足余量。
	oob := make([]byte, unix.CmsgSpace(recvMaxRightsFDs*unixFDWireBytes)+unix.CmsgSpace(unixFDWireBytes))
	n, oobn, flags, err := readMsgUnixRetryEINTR(conn, payload[:], oob)
	if oobn > len(oob) {
		oobn = len(oob)
	}
	// 在任何错误或边界判断前优先解析并立即施加 FD_CLOEXEC，防止异常分支遗留未关闭或可继承的内核 FD。
	fds, parseErr := parseAndCloexecRights(oob[:oobn])
	if err != nil {
		closeAllFDs(fds)
		return -1, domi18n.Wrap(err, domi18n.KeyOSFSSyscallFailed, domi18n.Str("call", "ReadMsgUnix"))
	}
	if err := validateRecvRightsResult(n, flags, payload[0], fds, parseErr); err != nil {
		closeAllFDs(fds)
		return -1, err
	}
	return fds[0], nil
}

// CloseFD 安全关闭有效非负文件描述符；fd < 0 时为空操作。
// 遵循 POSIX 语义单次调用 unix.Close，绝不对 close(2) 执行 EINTR 重试以免误关并发复用 FD。
func CloseFD(fd int) {
	if fd >= 0 {
		_ = unix.Close(fd)
	}
}

// TerminalSize 对指定 Unix 文件描述符执行 TIOCGWINSZ ioctl 查询并返回不可变 ports.TerminalSize。
func TerminalSize(fd int) (zero ports.TerminalSize, err error) {
	if fd < 0 {
		return zero, domi18n.EF(ports.ErrInvalidArgument, domi18n.KeyCommonFieldNegative, domi18n.Str("field", "fd"))
	}
	var ws *unix.Winsize
	for {
		ws, err = unix.IoctlGetWinsize(fd, unix.TIOCGWINSZ)
		if !errors.Is(err, unix.EINTR) {
			break
		}
	}
	if err != nil {
		return zero, domi18n.Wrap(err, domi18n.KeyOSFSSyscallFailed, domi18n.Str("call", "IoctlGetWinsize"))
	}
	if ws == nil {
		return zero, domi18n.EF(ports.ErrInvalidTTYSize, domi18n.KeyCommonFieldNil, domi18n.Str("field", "winsize"))
	}
	return ports.NewTerminalSize(ws.Col, ws.Row)
}

func readMsgUnixRetryEINTR(conn *net.UnixConn, payload, oob []byte) (int, int, int, error) {
	for {
		n, oobn, flags, _, err := conn.ReadMsgUnix(payload, oob)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		return n, oobn, flags, err
	}
}

// parseAndCloexecRights 按控制消息逐条迭代提取全部完整 SCM_RIGHTS 文件描述符，
// 并在解析每条消息后立即对每枚非负 FD 施加 FD_CLOEXEC；即使后续控制消息头部被截断、
// 长度非法或单条 SCM_RIGHTS 载荷不对齐，仍保留已提取的全部 FD 与首个解析错误供调用方全量回收。
func parseAndCloexecRights(oob []byte) ([]int, error) {
	if len(oob) == 0 {
		return nil, nil
	}
	var fds []int
	var firstErr error
	minHdr := unix.CmsgLen(0)
	for rem := oob; len(rem) > 0; {
		if len(rem) < minHdr {
			firstErr = firstParseErr(firstErr, wrapCmsgParseErr("ParseOneSocketControlMessage", unix.EINVAL))
			break
		}
		hdr, data, next, err := unix.ParseOneSocketControlMessage(rem)
		if err != nil {
			firstErr = firstParseErr(firstErr, wrapCmsgParseErr("ParseOneSocketControlMessage", err))
			break
		}
		if hdr.Level == unix.SOL_SOCKET && hdr.Type == unix.SCM_RIGHTS {
			parsed, pErr := extractRightsFDs(hdr, data)
			fds = append(fds, parsed...)
			firstErr = firstParseErr(firstErr, pErr)
		}
		rem = next
	}
	return fds, firstErr
}

// extractRightsFDs 从单条 SCM_RIGHTS 载荷提取全部完整 int32 文件描述符并立即施加 FD_CLOEXEC；
// 若载荷长度非 4 字节整数倍，先安全提取并标记完整前缀 FD 再报告 ErrCorruptData，避免 ParseUnixRights 越界 panic 或泄漏。
func extractRightsFDs(hdr unix.Cmsghdr, data []byte) ([]int, error) {
	aligned := len(data) - (len(data) % unixFDWireBytes)
	var parsed []int
	var parseErr error
	if aligned > 0 {
		cm := unix.SocketControlMessage{Header: hdr, Data: data[:aligned]}
		parsed, parseErr = unix.ParseUnixRights(&cm)
		for _, fd := range parsed {
			if fd >= 0 {
				unix.CloseOnExec(fd)
			}
		}
	}
	if parseErr != nil {
		return parsed, wrapCmsgParseErr("ParseUnixRights", parseErr)
	}
	if aligned != len(data) {
		return parsed, wrapCmsgParseErr("ParseUnixRights", unix.EINVAL)
	}
	return parsed, nil
}

func firstParseErr(cur, next error) error {
	if cur != nil {
		return cur
	}
	return next
}

func wrapCmsgParseErr(call string, err error) error {
	return domi18n.WrapS(ports.ErrCorruptData, err, domi18n.KeyOSFSSyscallFailed, domi18n.Str("call", call))
}

func validateRecvRightsResult(n, flags int, payloadByte byte, fds []int, parseErr error) error {
	if flags&unix.MSG_CTRUNC != 0 {
		return domi18n.EF(ports.ErrCorruptData, domi18n.KeyCommonMismatch,
			domi18n.Str("field", "cmsg_flags"), domi18n.Str("expected", "0"), domi18n.Uint64("actual", uint64(flags)))
	}
	if parseErr != nil {
		return parseErr
	}
	if n == 0 {
		return domi18n.Wrap(io.EOF, domi18n.KeyOSFSSyscallFailed, domi18n.Str("call", "ReadMsgUnix"))
	}
	if n != 1 {
		return domi18n.EF(ports.ErrCorruptData, domi18n.KeyCommonMismatch,
			domi18n.Str("field", "scm_rights_payload_len"), domi18n.Int("expected", 1), domi18n.Int("actual", n))
	}
	if payloadByte != 0 {
		return domi18n.EF(ports.ErrCorruptData, domi18n.KeyCommonMismatch,
			domi18n.Str("field", "scm_rights_byte"), domi18n.Int("expected", 0), domi18n.Int("actual", int(payloadByte)))
	}
	if len(fds) != 1 || fds[0] < 0 {
		return domi18n.EF(ports.ErrCorruptData, domi18n.KeyCommonMismatch,
			domi18n.Str("field", "scm_rights_fds"), domi18n.Int("expected", 1), domi18n.Int("actual", len(fds)))
	}
	return nil
}

func closeAllFDs(fds []int) {
	for _, fd := range fds {
		CloseFD(fd)
	}
}
