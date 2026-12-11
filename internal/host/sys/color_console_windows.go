//go:build windows

package sys

import (
	"os"
	"runtime"
	"sync"

	"github.com/wentf9/xops-cli/internal/termstyle"
	"golang.org/x/sys/windows"
)

// windowsVTOutputFlags：Win32 ConHost 要求同时置位 ENABLE_PROCESSED_OUTPUT，ENABLE_VIRTUAL_TERMINAL_PROCESSING 才会生效。
const windowsVTOutputFlags = windows.ENABLE_VIRTUAL_TERMINAL_PROCESSING | windows.ENABLE_PROCESSED_OUTPUT

type savedConsoleMode struct {
	file *os.File
	orig uint32
}

type windowsConsoleOps struct {
	verifyOutput func(h windows.Handle) error
	getMode      func(h windows.Handle) (uint32, error)
	setMode      func(h windows.Handle, mode uint32) error
	handleOf     func(f *os.File) windows.Handle
}

func defaultWindowsConsoleOps() windowsConsoleOps {
	return windowsConsoleOps{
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

// probeStreamColorCapsOS 须先经 GetConsoleScreenBufferInfo 确认输出句柄，防止输入句柄的 ENABLE_ECHO_INPUT（同为 0x0004）被误判为 VT。
func probeStreamColorCapsOS(f *os.File) termstyle.StreamCaps {
	return probeWindowsStreamColorCaps(f, defaultWindowsConsoleOps())
}

func probeWindowsStreamColorCaps(f *os.File, ops windowsConsoleOps) termstyle.StreamCaps {
	if f == nil {
		return termstyle.StreamCaps{}
	}
	h := ops.handleOf(f)
	if err := ops.verifyOutput(h); err != nil {
		runtime.KeepAlive(f)
		return termstyle.StreamCaps{}
	}
	mode, err := ops.getMode(h)
	runtime.KeepAlive(f)
	if err != nil {
		return termstyle.StreamCaps{}
	}
	return termstyle.StreamCaps{
		IsTTY:     true,
		VTEnabled: mode&windowsVTOutputFlags == windowsVTOutputFlags,
	}
}

func prepareConsoleStreamsOS(stdout, stderr *os.File) (termstyle.StreamCaps, termstyle.StreamCaps, func()) {
	return prepareWindowsConsoleStreams(stdout, stderr, defaultWindowsConsoleOps())
}

func prepareWindowsConsoleStreams(stdout, stderr *os.File, ops windowsConsoleOps) (termstyle.StreamCaps, termstyle.StreamCaps, func()) {
	saved := make([]savedConsoleMode, 0, 2)
	seen := make(map[windows.Handle]termstyle.StreamCaps, 2)

	outCaps := prepareSingleWindowsConsole(stdout, ops, seen, &saved)
	errCaps := prepareSingleWindowsConsole(stderr, ops, seen, &saved)
	if len(saved) == 0 {
		return outCaps, errCaps, noopColorRestore
	}
	var restoreOnce sync.Once
	restore := func() {
		restoreOnce.Do(func() {
			for i := len(saved) - 1; i >= 0; i-- {
				s := saved[i]
				_ = ops.setMode(ops.handleOf(s.file), s.orig)
				runtime.KeepAlive(s.file)
			}
			clear(saved)
			saved = nil
		})
	}
	return outCaps, errCaps, restore
}

func prepareSingleWindowsConsole(
	f *os.File,
	ops windowsConsoleOps,
	seen map[windows.Handle]termstyle.StreamCaps,
	saved *[]savedConsoleMode,
) termstyle.StreamCaps {
	if f == nil {
		return termstyle.StreamCaps{}
	}
	h := ops.handleOf(f)
	if prev, ok := seen[h]; ok {
		runtime.KeepAlive(f)
		return prev
	}
	if err := ops.verifyOutput(h); err != nil {
		runtime.KeepAlive(f)
		seen[h] = termstyle.StreamCaps{}
		return termstyle.StreamCaps{}
	}
	origMode, err := ops.getMode(h)
	if err != nil {
		runtime.KeepAlive(f)
		seen[h] = termstyle.StreamCaps{}
		return termstyle.StreamCaps{}
	}
	if origMode&windowsVTOutputFlags == windowsVTOutputFlags {
		runtime.KeepAlive(f)
		caps := termstyle.StreamCaps{IsTTY: true, VTEnabled: true}
		seen[h] = caps
		return caps
	}
	targetMode := origMode | windowsVTOutputFlags
	if err := ops.setMode(h, targetMode); err != nil {
		runtime.KeepAlive(f)
		caps := termstyle.StreamCaps{IsTTY: true, VTEnabled: false}
		seen[h] = caps
		return caps
	}
	runtime.KeepAlive(f)
	*saved = append(*saved, savedConsoleMode{file: f, orig: origMode})
	caps := termstyle.StreamCaps{IsTTY: true, VTEnabled: true}
	seen[h] = caps
	return caps
}
