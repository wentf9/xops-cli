//go:build unix

package unixipc

import (
	"cmp"
	"errors"
	"fmt"
	"io"
	"net"

	"golang.org/x/sys/unix"

	"github.com/wentf9/xops-cli/core/ports"
)

const (
	unixFDWireBytes = 4
	// Sized for Darwin CmsgSpace alignment and closing extra peer-injected FDs even when kernel sets MSG_CTRUNC.
	recvMaxRightsFDs = 8
)

func Supported() bool { return true }

func SendFD(conn *net.UnixConn, fd int) error {
	if conn == nil {
		return fmt.Errorf("%w: unix_conn must not be nil", ports.ErrInvalidArgument)
	}
	if fd < 0 {
		return fmt.Errorf("%w: fd cannot be negative", ports.ErrInvalidArgument)
	}
	payload := [1]byte{0}
	oob := unix.UnixRights(fd)
	for {
		n, oobn, err := conn.WriteMsgUnix(payload[:], oob, nil)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			return fmt.Errorf("OS call WriteMsgUnix failed: %w", err)
		}
		if n != len(payload) {
			return fmt.Errorf("%w: scm_rights_payload_len mismatch: expected %d, got %d", ports.ErrCorruptData, len(payload), n)
		}
		if oobn != len(oob) {
			return fmt.Errorf("%w: scm_rights_oob_len mismatch: expected %d, got %d", ports.ErrCorruptData, len(oob), oobn)
		}
		return nil
	}
}

func RecvFD(conn *net.UnixConn) (int, error) {
	if conn == nil {
		return -1, fmt.Errorf("%w: unix_conn must not be nil", ports.ErrInvalidArgument)
	}
	var payload [1]byte
	// Extra single-FD CmsgSpace slot accommodates Darwin padding and concurrent ancillary messages.
	oob := make([]byte, unix.CmsgSpace(recvMaxRightsFDs*unixFDWireBytes)+unix.CmsgSpace(unixFDWireBytes))
	n, oobn, flags, err := readMsgUnixRetryEINTR(conn, payload[:], oob)
	if oobn > len(oob) {
		oobn = len(oob)
	}
	fds, parseErr := parseAndCloexecRights(oob[:oobn])
	if err != nil {
		closeAllFDs(fds)
		return -1, fmt.Errorf("OS call ReadMsgUnix failed: %w", err)
	}
	if err := validateRecvRightsResult(n, flags, payload[0], fds, parseErr); err != nil {
		closeAllFDs(fds)
		return -1, err
	}
	return fds[0], nil
}

// CloseFD calls unix.Close once; never retry close(2) on EINTR or a concurrently reused FD may be closed.
func CloseFD(fd int) {
	if fd >= 0 {
		_ = unix.Close(fd)
	}
}

func TerminalSize(fd int) (zero ports.TerminalSize, err error) {
	if fd < 0 {
		return zero, fmt.Errorf("%w: fd cannot be negative", ports.ErrInvalidArgument)
	}
	var ws *unix.Winsize
	for {
		ws, err = unix.IoctlGetWinsize(fd, unix.TIOCGWINSZ)
		if !errors.Is(err, unix.EINTR) {
			break
		}
	}
	if err != nil {
		return zero, fmt.Errorf("OS call IoctlGetWinsize failed: %w", err)
	}
	if ws == nil {
		return zero, fmt.Errorf("%w: winsize must not be nil", ports.ErrInvalidTTYSize)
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

func parseAndCloexecRights(oob []byte) ([]int, error) {
	if len(oob) == 0 {
		return nil, nil
	}
	var fds []int
	var firstErr error
	minHdr := unix.CmsgLen(0)
	for rem := oob; len(rem) > 0; {
		if len(rem) < minHdr {
			firstErr = cmp.Or(firstErr, wrapCmsgParseErr("ParseOneSocketControlMessage", unix.EINVAL))
			break
		}
		hdr, data, next, err := unix.ParseOneSocketControlMessage(rem)
		if err != nil {
			firstErr = cmp.Or(firstErr, wrapCmsgParseErr("ParseOneSocketControlMessage", err))
			break
		}
		if hdr.Level == unix.SOL_SOCKET && hdr.Type == unix.SCM_RIGHTS {
			parsed, pErr := extractRightsFDs(hdr, data)
			fds = append(fds, parsed...)
			firstErr = cmp.Or(firstErr, pErr)
		}
		rem = next
	}
	return fds, firstErr
}

// Extract and FD_CLOEXEC aligned 4-byte prefix FDs before returning ErrCorruptData so unaligned payloads never leak FDs or panic.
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

func wrapCmsgParseErr(call string, err error) error {
	return fmt.Errorf("%w: OS call %s failed: %w", ports.ErrCorruptData, call, err)
}

func validateRecvRightsResult(n, flags int, payloadByte byte, fds []int, parseErr error) error {
	if flags&unix.MSG_CTRUNC != 0 {
		return fmt.Errorf("%w: cmsg_flags mismatch: expected 0, got %d", ports.ErrCorruptData, uint64(flags))
	}
	if parseErr != nil {
		return parseErr
	}
	if n == 0 {
		return fmt.Errorf("OS call ReadMsgUnix failed: %w", io.EOF)
	}
	if n != 1 {
		return fmt.Errorf("%w: scm_rights_payload_len mismatch: expected 1, got %d", ports.ErrCorruptData, n)
	}
	if payloadByte != 0 {
		return fmt.Errorf("%w: scm_rights_byte mismatch: expected 0, got %d", ports.ErrCorruptData, int(payloadByte))
	}
	if len(fds) != 1 || fds[0] < 0 {
		return fmt.Errorf("%w: scm_rights_fds mismatch: expected 1, got %d", ports.ErrCorruptData, len(fds))
	}
	return nil
}

func closeAllFDs(fds []int) {
	for _, fd := range fds {
		CloseFD(fd)
	}
}
