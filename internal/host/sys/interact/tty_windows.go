//go:build windows

package interact

import (
	"context"
	"errors"
	"io"
	"os"
	"runtime"
	"sync/atomic"
	"time"

	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/i18n"
	"github.com/wentf9/xops-cli/internal/termstyle"
	"golang.org/x/sys/windows"
)

// windowsVTOutputFlags：Win32 ConHost 要求同时置位 ENABLE_PROCESSED_OUTPUT，ENABLE_VIRTUAL_TERMINAL_PROCESSING 才会生效。
const windowsVTOutputFlags = windows.ENABLE_VIRTUAL_TERMINAL_PROCESSING | windows.ENABLE_PROCESSED_OUTPUT

func probeFileTTYOS(in, out *os.File) ttyAvailability {
	if in == nil || out == nil {
		return ttyUnavailable
	}
	var inMode, outMode uint32
	inErr := windows.GetConsoleMode(windows.Handle(in.Fd()), &inMode)
	runtime.KeepAlive(in)
	if inErr != nil {
		return ttyUnavailable
	}
	outErr := windows.GetConsoleMode(windows.Handle(out.Fd()), &outMode)
	runtime.KeepAlive(out)
	if outErr != nil {
		return ttyUnavailable
	}
	return ttyAvailable
}

func probeLiveTTYOS(in, out *os.File, _ bool) ttyAvailability {
	return probeFileTTYOS(in, out)
}

func promptTTYLineOS(
	ctx context.Context,
	in, out *os.File,
	_ bool,
	renderPrompt func(termstyle.StreamCaps) string,
	noEcho bool,
	_ *bool,
) (line []byte, retErr error) {
	if probeFileTTYOS(in, out) != ttyAvailable {
		return nil, ports.ErrInteractionUnavailable
	}
	restore, err := preparePromptConsoleModeWindows(in, noEcho)
	if err != nil {
		return nil, err
	}
	prefix, outCaps, restoreOut := prepareWindowsPromptOutput(out)
	promptWritten := false
	defer func() {
		if promptWritten && (noEcho || retErr != nil) {
			_, _ = io.WriteString(out, "\r\n")
		}
		_ = restoreOut()
		_ = restore()
	}()
	prompt := renderPrompt(outCaps)
	if _, err := io.WriteString(out, prefix+prompt); err != nil {
		return nil, err
	}
	promptWritten = true
	return readCancelableLineWindows(ctx, in)
}

// buildPromptConsoleModeWindows 清除 ENABLE_VIRTUAL_TERMINAL_INPUT 并开启 LINE/PROCESSED 位，防止上游 raw/VT 输入模式残留导致读行异常。
func buildPromptConsoleModeWindows(orig uint32, noEcho bool) uint32 {
	target := (orig &^ windows.ENABLE_VIRTUAL_TERMINAL_INPUT) | windows.ENABLE_LINE_INPUT | windows.ENABLE_PROCESSED_INPUT
	if noEcho {
		target &^= windows.ENABLE_ECHO_INPUT
	} else {
		target |= windows.ENABLE_ECHO_INPUT
	}
	return target
}

func preparePromptConsoleModeWindows(in *os.File, noEcho bool) (func() error, error) {
	inH := windows.Handle(in.Fd())
	var orig uint32
	if err := windows.GetConsoleMode(inH, &orig); err != nil {
		runtime.KeepAlive(in)
		return nil, i18n.Wrap(err, i18n.KeyInteractWinReadConsole)
	}
	target := buildPromptConsoleModeWindows(orig, noEcho)
	if target == orig {
		runtime.KeepAlive(in)
		return func() error { return nil }, nil
	}
	if err := windows.SetConsoleMode(inH, target); err != nil {
		runtime.KeepAlive(in)
		return nil, i18n.Wrap(err, i18n.KeyInteractWinDisableEcho)
	}
	runtime.KeepAlive(in)
	return func() error {
		err := windows.SetConsoleMode(windows.Handle(in.Fd()), orig)
		runtime.KeepAlive(in)
		return err
	}, nil
}

type windowsPromptOutputOps struct {
	verifyOutput func(h windows.Handle) error
	getMode      func(h windows.Handle) (uint32, error)
	setMode      func(h windows.Handle, mode uint32) error
	handleOf     func(f *os.File) windows.Handle
}

func defaultWindowsPromptOutputOps() windowsPromptOutputOps {
	return windowsPromptOutputOps{
		verifyOutput: func(h windows.Handle) error {
			var info windows.ConsoleScreenBufferInfo
			return windows.GetConsoleScreenBufferInfo(h, &info)
		},
		getMode: func(h windows.Handle) (uint32, error) {
			var mode uint32
			err := windows.GetConsoleMode(h, &mode)
			return mode, err
		},
		setMode: windows.SetConsoleMode,
		handleOf: func(f *os.File) windows.Handle {
			return windows.Handle(f.Fd())
		},
	}
}

func hasWindowsVTOutputFlags(mode uint32) bool {
	return mode&windowsVTOutputFlags == windowsVTOutputFlags
}

func noopWindowsRestore() error { return nil }

// prepareWindowsPromptOutput 校验输出屏幕缓冲并在按需开启 windowsVTOutputFlags 后回读确认生效，老旧 ConHost 失败时严格降级为 VTEnabled=false。
func prepareWindowsPromptOutput(out *os.File) (prefix string, caps termstyle.StreamCaps, restore func() error) {
	return prepareWindowsPromptOutputWithOps(out, defaultWindowsPromptOutputOps())
}

func prepareWindowsPromptOutputWithOps(out *os.File, ops windowsPromptOutputOps) (prefix string, caps termstyle.StreamCaps, restore func() error) {
	if out == nil {
		return "", termstyle.StreamCaps{}, noopWindowsRestore
	}
	outH := ops.handleOf(out)
	if err := ops.verifyOutput(outH); err != nil {
		runtime.KeepAlive(out)
		return "", termstyle.StreamCaps{}, noopWindowsRestore
	}
	orig, err := ops.getMode(outH)
	if err != nil {
		runtime.KeepAlive(out)
		return "", termstyle.StreamCaps{}, noopWindowsRestore
	}
	if hasWindowsVTOutputFlags(orig) {
		runtime.KeepAlive(out)
		return showCursorSeq, termstyle.StreamCaps{IsTTY: true, VTEnabled: true}, noopWindowsRestore
	}
	if err := ops.setMode(outH, orig|windowsVTOutputFlags); err != nil {
		runtime.KeepAlive(out)
		return "", termstyle.StreamCaps{IsTTY: true, VTEnabled: false}, noopWindowsRestore
	}
	after, err := ops.getMode(outH)
	if err != nil || !hasWindowsVTOutputFlags(after) {
		_ = ops.setMode(outH, orig)
		runtime.KeepAlive(out)
		return "", termstyle.StreamCaps{IsTTY: true, VTEnabled: false}, noopWindowsRestore
	}
	runtime.KeepAlive(out)
	return showCursorSeq, termstyle.StreamCaps{IsTTY: true, VTEnabled: true}, func() error {
		rErr := ops.setMode(ops.handleOf(out), orig)
		runtime.KeepAlive(out)
		return rErr
	}
}

// readCancelableLineWindows 以 AfterFunc 屏障 + Dekker CancelIoEx 防止关闭 stopEv 竞态，并用 ReadConsole UTF-16 避免 ReadFile 截断中文输入。
func readCancelableLineWindows(ctx context.Context, in *os.File) ([]byte, error) {
	stopEv, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		return nil, i18n.Wrap(err, i18n.KeyInteractWinCancelEvent)
	}
	inH := windows.Handle(in.Fd())
	var canceled, reading atomic.Bool
	afterDone := make(chan struct{})
	stop := context.AfterFunc(ctx, func() {
		defer close(afterDone)
		canceled.Store(true)
		_ = windows.SetEvent(stopEv)
		cancelPendingConsoleRead(in, &reading)
	})
	defer func() {
		if !stop() {
			<-afterDone
		}
		_ = windows.CloseHandle(stopEv)
		runtime.KeepAlive(in)
	}()

	return scanWindowsConsoleLine(ctx, inH, stopEv, &canceled, &reading)
}

func scanWindowsConsoleLine(ctx context.Context, inH, stopEv windows.Handle, canceled, reading *atomic.Bool) ([]byte, error) {
	dec := newUTF16LineDecoder(maxPromptLineBytes)
	defer dec.wipe()
	var chunk [256]uint16
	defer clear(chunk[:])

	for {
		n, err := readWindowsConsoleChunk(ctx, inH, stopEv, canceled, reading, chunk[:])
		if err != nil {
			return nil, err
		}
		if n == 0 {
			return finishWindowsConsoleEOF(&dec)
		}
		done, tooLong := dec.consumeChunk(chunk[:n], n == len(chunk))
		clear(chunk[:n])
		if tooLong {
			if !done {
				drainWindowsConsoleToNewline(ctx, inH, stopEv, canceled, reading)
			}
			return nil, i18n.EF(ports.ErrLimitExceeded, i18n.KeyInteractLineTooLong, i18n.Int("max", maxPromptLineBytes))
		}
		if done {
			return dec.takeBytes(), nil
		}
	}
}

func finishWindowsConsoleEOF(dec *utf16LineDecoder) ([]byte, error) {
	out, tooLong := dec.finishEOF()
	if tooLong {
		return nil, i18n.EF(ports.ErrLimitExceeded, i18n.KeyInteractLineTooLong, i18n.Int("max", maxPromptLineBytes))
	}
	if len(out) > 0 {
		return out, nil
	}
	return nil, ports.ErrInteractionCanceled
}

func readWindowsConsoleChunk(ctx context.Context, inH, stopEv windows.Handle, canceled, reading *atomic.Bool, buf []uint16) (int, error) {
	if err := waitConsoleOrCancelWindows(ctx, stopEv, inH, canceled); err != nil {
		return 0, err
	}
	reading.Store(true)
	defer reading.Store(false)
	if canceled.Load() {
		return 0, mapWindowsCancelErr(ctx)
	}
	var done uint32
	if err := windows.ReadConsole(inH, &buf[0], uint32(len(buf)), &done, nil); err != nil {
		clear(buf)
		return 0, mapWindowsReadErr(ctx, err, canceled)
	}
	if done == 0 && (canceled.Load() || ctx.Err() != nil) {
		return 0, mapWindowsCancelErr(ctx)
	}
	return int(done), nil
}

func drainWindowsConsoleToNewline(ctx context.Context, inH, stopEv windows.Handle, canceled, reading *atomic.Bool) {
	var chunk [256]uint16
	defer clear(chunk[:])
	for {
		n, err := readWindowsConsoleChunk(ctx, inH, stopEv, canceled, reading, chunk[:])
		if err != nil || n == 0 {
			return
		}
		ended := hasUTF16LineTerminator(chunk[:n], n == len(chunk))
		clear(chunk[:n])
		if ended {
			return
		}
	}
}

func cancelPendingConsoleRead(in *os.File, reading *atomic.Bool) {
	inH := windows.Handle(in.Fd())
	defer runtime.KeepAlive(in)
	for {
		err := windows.CancelIoEx(inH, nil)
		if !reading.Load() || errors.Is(err, windows.ERROR_INVALID_HANDLE) {
			return
		}
		if err == nil {
			runtime.Gosched()
			continue
		}
		tm := time.NewTimer(time.Millisecond)
		<-tm.C
	}
}

func waitConsoleOrCancelWindows(ctx context.Context, stopEv, inH windows.Handle, canceled *atomic.Bool) error {
	if canceled.Load() {
		return mapWindowsCancelErr(ctx)
	}
	ev, err := windows.WaitForMultipleObjects([]windows.Handle{stopEv, inH}, false, windows.INFINITE)
	if err != nil {
		return err
	}
	if ev == windows.WAIT_OBJECT_0 || canceled.Load() {
		return mapWindowsCancelErr(ctx)
	}
	return nil
}

func mapWindowsCancelErr(ctx context.Context) error {
	if cErr := ctx.Err(); cErr != nil {
		return cErr
	}
	return ports.ErrInteractionCanceled
}

func mapWindowsReadErr(ctx context.Context, err error, canceled *atomic.Bool) error {
	if errors.Is(err, windows.ERROR_OPERATION_ABORTED) || canceled.Load() {
		return mapWindowsCancelErr(ctx)
	}
	if errors.Is(err, windows.ERROR_BROKEN_PIPE) || errors.Is(err, windows.ERROR_HANDLE_EOF) {
		return ports.ErrInteractionCanceled
	}
	return err
}
