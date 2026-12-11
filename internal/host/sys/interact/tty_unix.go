//go:build unix

package interact

import (
	"context"
	"errors"
	"os"
	"runtime"

	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/host/sys"
	"github.com/wentf9/xops-cli/internal/i18n"
	"github.com/wentf9/xops-cli/internal/termstyle"
	"golang.org/x/sys/unix"
)

func probeFileTTYOS(in, out *os.File) ttyAvailability {
	if in == nil || out == nil {
		return ttyUnavailable
	}
	_, inErr := unix.IoctlGetTermios(int(in.Fd()), sys.TermiosReadIoctl)
	runtime.KeepAlive(in)
	if inErr != nil {
		return ttyUnavailable
	}
	_, outErr := unix.IoctlGetTermios(int(out.Fd()), sys.TermiosReadIoctl)
	runtime.KeepAlive(out)
	if outErr != nil {
		return ttyUnavailable
	}
	return ttyAvailable
}

func probeControllingTTYOS() ttyAvailability {
	fd, err := unix.Open("/dev/tty", unix.O_RDWR|unix.O_NOCTTY|unix.O_CLOEXEC, 0)
	if err != nil {
		return ttyUnavailable
	}
	defer func() { _ = unix.Close(fd) }()
	if _, tErr := unix.IoctlGetTermios(fd, sys.TermiosReadIoctl); tErr != nil {
		return ttyUnavailable
	}
	return ttyAvailable
}

func probeLiveTTYOS(in, out *os.File, allowDevTTY bool) ttyAvailability {
	if probeFileTTYOS(in, out) == ttyAvailable {
		return ttyAvailable
	}
	if allowDevTTY {
		return probeControllingTTYOS()
	}
	return ttyUnavailable
}

func promptTTYLineOS(
	ctx context.Context,
	in, out *os.File,
	allowDevTTY bool,
	renderPrompt func(termstyle.StreamCaps) string,
	noEcho bool,
	skipNextLF *bool,
) ([]byte, error) {
	unixTTYCaps := termstyle.StreamCaps{IsTTY: true, VTEnabled: true}
	if probeFileTTYOS(in, out) == ttyAvailable {
		defer runtime.KeepAlive(in)
		defer runtime.KeepAlive(out)
		return readPromptFromUnixFDs(ctx, int(in.Fd()), int(out.Fd()), renderPrompt(unixTTYCaps), noEcho, skipNextLF)
	}
	if !allowDevTTY {
		return nil, ports.ErrInteractionUnavailable
	}
	fd, err := unix.Open("/dev/tty", unix.O_RDWR|unix.O_NOCTTY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, ports.ErrInteractionUnavailable
	}
	defer func() { _ = unix.Close(fd) }()
	if _, tErr := unix.IoctlGetTermios(fd, sys.TermiosReadIoctl); tErr != nil {
		return nil, ports.ErrInteractionUnavailable
	}
	return readPromptFromUnixFDs(ctx, fd, fd, renderPrompt(unixTTYCaps), noEcho, skipNextLF)
}

func readPromptFromUnixFDs(ctx context.Context, inFD, outFD int, prompt string, noEcho bool, skipNextLF *bool) (line []byte, retErr error) {
	restoreIn, err := preparePromptTermiosUnixFD(inFD, noEcho)
	if err != nil {
		return nil, err
	}
	var restoreOut func() error
	if inFD != outFD {
		restoreOut, err = preparePromptOutputTermiosUnixFD(outFD)
		if err != nil {
			_ = restoreIn()
			return nil, err
		}
	}
	promptWritten := false
	defer func() {
		// 须在 OPOST|ONLCR 生效期间先写 '\n' 再按 LIFO 恢复 outFD/inFD termios，避免上游 raw mode（OPOST==0）或分离 TTY 下阶梯换行。
		if promptWritten && (noEcho || retErr != nil) {
			_ = writeAllUnixFD(outFD, []byte("\n"))
		}
		if restoreOut != nil {
			_ = restoreOut()
		}
		_ = restoreIn()
	}()
	if err := writeAllUnixFD(outFD, []byte(showCursorSeq+prompt)); err != nil {
		return nil, err
	}
	promptWritten = true
	return readCancelableLineUnixFD(ctx, inFD, skipNextLF)
}

// buildPromptTermiosUnix 强制恢复 ICANON|ISIG|ICRNL|OPOST|ONLCR 并清除 IGNCR，防止上游残留 raw mode 丢弃回车或引发读行卡死/阶梯错位。
func buildPromptTermiosUnix(orig unix.Termios, noEcho bool) unix.Termios {
	next := orig
	next.Lflag |= unix.ICANON | unix.ISIG
	next.Iflag &^= unix.IGNCR
	next.Iflag |= unix.ICRNL
	next.Oflag |= unix.OPOST | unix.ONLCR
	if noEcho {
		next.Lflag &^= unix.ECHO | unix.ECHONL
	} else {
		next.Lflag |= unix.ECHO
	}
	return next
}

func buildPromptOutputTermiosUnix(orig unix.Termios) unix.Termios {
	next := orig
	next.Oflag |= unix.OPOST | unix.ONLCR
	return next
}

func preparePromptTermiosUnixFD(fd int, noEcho bool) (func() error, error) {
	orig, err := unix.IoctlGetTermios(fd, sys.TermiosReadIoctl)
	if err != nil {
		return nil, i18n.Wrap(err, i18n.KeyInteractUnixReadTermios)
	}
	saved := *orig
	target := buildPromptTermiosUnix(saved, noEcho)
	if target == saved {
		return func() error { return nil }, nil
	}
	if err := setTermiosUnixFD(fd, &target); err != nil {
		return nil, i18n.Wrap(err, i18n.KeyInteractUnixDisableEcho)
	}
	return func() error {
		return setTermiosUnixFD(fd, &saved)
	}, nil
}

func preparePromptOutputTermiosUnixFD(fd int) (func() error, error) {
	orig, err := unix.IoctlGetTermios(fd, sys.TermiosReadIoctl)
	if err != nil {
		return nil, i18n.Wrap(err, i18n.KeyInteractUnixReadTermios)
	}
	saved := *orig
	target := buildPromptOutputTermiosUnix(saved)
	if target == saved {
		return func() error { return nil }, nil
	}
	if err := setTermiosUnixFD(fd, &target); err != nil {
		return nil, i18n.Wrap(err, i18n.KeyInteractUnixDisableEcho)
	}
	return func() error {
		return setTermiosUnixFD(fd, &saved)
	}, nil
}

func setTermiosUnixFD(fd int, t *unix.Termios) error {
	for {
		err := unix.IoctlSetTermios(fd, sys.TermiosWriteIoctl, t)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		return err
	}
}

func readCancelableLineUnixFD(ctx context.Context, inFD int, skipNextLF *bool) ([]byte, error) {
	return readCancelableLineUnixFDBuf(ctx, inFD, skipNextLF, make([]byte, 0, maxPromptLineBytes))
}

func readCancelableLineUnixFDBuf(ctx context.Context, inFD int, skipNextLF *bool, out []byte) ([]byte, error) {
	out = resetPromptLineBuf(out)
	wakeR, wakeW, err := os.Pipe()
	if err != nil {
		clear(out[:cap(out)])
		return nil, i18n.Wrap(err, i18n.KeyInteractUnixWakePipe)
	}
	defer func() {
		_ = wakeW.Close()
		_ = wakeR.Close()
	}()
	stop := context.AfterFunc(ctx, func() { _ = wakeW.Close() })
	defer stop()

	fds := []unix.PollFd{
		{Fd: int32(inFD), Events: unix.POLLIN},
		{Fd: int32(wakeR.Fd()), Events: unix.POLLIN},
	}
	var one [1]byte
	defer clear(one[:])
	first := true
	for {
		if err := pollNextByteUnix(ctx, fds, wakeR); err != nil {
			clear(out[:cap(out)])
			return nil, err
		}
		n, rErr := readByteUnixFD(inFD, one[:])
		if rErr != nil {
			clear(out[:cap(out)])
			return nil, rErr
		}
		if n == 0 {
			if len(out) > 0 {
				return out, nil
			}
			clear(out[:cap(out)])
			return nil, ports.ErrInteractionCanceled
		}
		done, appendErr := appendPromptByte(&out, one[0], &first, skipNextLF)
		if appendErr != nil {
			clear(out[:cap(out)])
			drainUnixFDToNewline(ctx, inFD, fds, wakeR, skipNextLF)
			return nil, appendErr
		}
		if done {
			return out, nil
		}
	}
}

func drainUnixFDToNewline(ctx context.Context, inFD int, fds []unix.PollFd, wakeR *os.File, skipNextLF *bool) {
	var one [1]byte
	defer clear(one[:])
	for {
		if err := pollNextByteUnix(ctx, fds, wakeR); err != nil {
			return
		}
		n, err := readByteUnixFD(inFD, one[:])
		if err != nil || n == 0 || isLineTerminator(one[0], skipNextLF) {
			return
		}
	}
}

func pollNextByteUnix(ctx context.Context, fds []unix.PollFd, wakeR *os.File) error {
	for {
		_, err := unix.Poll(fds, -1)
		runtime.KeepAlive(wakeR)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			return err
		}
		if fds[1].Revents&(unix.POLLIN|unix.POLLHUP|unix.POLLNVAL) != 0 {
			if cErr := ctx.Err(); cErr != nil {
				return cErr
			}
			return ports.ErrInteractionCanceled
		}
		if fds[0].Revents&(unix.POLLIN|unix.POLLHUP|unix.POLLERR|unix.POLLNVAL) != 0 {
			return nil
		}
	}
}

func readByteUnixFD(fd int, buf []byte) (int, error) {
	for {
		n, err := unix.Read(fd, buf)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		return n, err
	}
}

func writeAllUnixFD(fd int, data []byte) error {
	for len(data) > 0 {
		n, err := unix.Write(fd, data)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			return err
		}
		data = data[n:]
	}
	return nil
}
