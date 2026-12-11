//go:build windows

package interact

import (
	"errors"
	"os"
	"testing"

	"github.com/wentf9/xops-cli/internal/termstyle"
	"golang.org/x/sys/windows"
)

func TestBuildPromptConsoleModeWindows(t *testing.T) {
	const extraFlags uint32 = windows.ENABLE_EXTENDED_FLAGS
	const rawLike uint32 = windows.ENABLE_VIRTUAL_TERMINAL_INPUT | extraFlags

	echoMode := buildPromptConsoleModeWindows(rawLike, false)
	const wantEcho = windows.ENABLE_LINE_INPUT | windows.ENABLE_PROCESSED_INPUT | windows.ENABLE_ECHO_INPUT
	if echoMode&wantEcho != wantEcho {
		t.Fatalf("普通提示模式未开启 LINE/PROCESSED/ECHO: got=%#x", echoMode)
	}
	if echoMode&windows.ENABLE_VIRTUAL_TERMINAL_INPUT != 0 {
		t.Fatalf("普通提示模式必须清除 ENABLE_VIRTUAL_TERMINAL_INPUT: got=%#x", echoMode)
	}
	if echoMode&extraFlags != extraFlags {
		t.Fatalf("普通提示模式不应破坏无关控制台标志位: got=%#x", echoMode)
	}

	secretMode := buildPromptConsoleModeWindows(rawLike|windows.ENABLE_ECHO_INPUT, true)
	const wantSecret = windows.ENABLE_LINE_INPUT | windows.ENABLE_PROCESSED_INPUT
	if secretMode&wantSecret != wantSecret {
		t.Fatalf("无回显提示模式未开启 LINE/PROCESSED: got=%#x", secretMode)
	}
	if secretMode&windows.ENABLE_ECHO_INPUT != 0 {
		t.Fatalf("无回显提示模式必须清除 ENABLE_ECHO_INPUT: got=%#x", secretMode)
	}
	if secretMode&windows.ENABLE_VIRTUAL_TERMINAL_INPUT != 0 {
		t.Fatalf("无回显提示模式必须清除 ENABLE_VIRTUAL_TERMINAL_INPUT: got=%#x", secretMode)
	}
	if secretMode&extraFlags != extraFlags {
		t.Fatalf("无回显提示模式不应破坏无关控制台标志位: got=%#x", secretMode)
	}
}

func TestHasWindowsVTOutputFlags(t *testing.T) {
	if !hasWindowsVTOutputFlags(windows.ENABLE_VIRTUAL_TERMINAL_PROCESSING | windows.ENABLE_PROCESSED_OUTPUT) {
		t.Fatal("双位均置位时必须返回 true")
	}
	if hasWindowsVTOutputFlags(windows.ENABLE_VIRTUAL_TERMINAL_PROCESSING) {
		t.Fatal("缺少 ENABLE_PROCESSED_OUTPUT 时必须失败关闭返回 false")
	}
	if hasWindowsVTOutputFlags(windows.ENABLE_PROCESSED_OUTPUT) {
		t.Fatal("缺少 ENABLE_VIRTUAL_TERMINAL_PROCESSING 时必须失败关闭返回 false")
	}
	if hasWindowsVTOutputFlags(0) {
		t.Fatal("零模式必须返回 false")
	}
}

func TestPrepareWindowsPromptOutputWithOps_DualBitFailClosed(t *testing.T) {
	t.Run("already_dual_bit_no_set", verifyWinPromptAlreadyDualBit)
	t.Run("legacy_conhost_set_fails_closed", verifyWinPromptLegacyConHostFailsClosed)
	t.Run("enable_then_restore_original", verifyWinPromptEnableThenRestore)
	t.Run("non_output_handle_rejected", verifyWinPromptNonOutputHandleRejected)
	t.Run("silent_set_without_dual_bit_readback_fails_closed", verifyWinPromptSilentSetReadbackFailClosed)
}

func verifyWinPromptAlreadyDualBit(t *testing.T) {
	const handleVal windows.Handle = 0x1234
	setCalls := 0
	ops := windowsPromptOutputOps{
		verifyOutput: func(windows.Handle) error { return nil },
		getMode:      func(windows.Handle) (uint32, error) { return windowsVTOutputFlags, nil },
		setMode: func(windows.Handle, uint32) error {
			setCalls++
			return nil
		},
		handleOf: func(*os.File) windows.Handle { return handleVal },
	}
	prefix, caps, restore := prepareWindowsPromptOutputWithOps(os.Stdout, ops)
	if prefix != showCursorSeq || caps != (termstyle.StreamCaps{IsTTY: true, VTEnabled: true}) {
		t.Fatalf("已开启双位结果异常: prefix=%q caps=%+v", prefix, caps)
	}
	if err := restore(); err != nil || setCalls != 0 {
		t.Fatalf("已开启双位不应调用 SetConsoleMode: err=%v setCalls=%d", err, setCalls)
	}
}

func verifyWinPromptLegacyConHostFailsClosed(t *testing.T) {
	const handleVal windows.Handle = 0x1234
	ops := windowsPromptOutputOps{
		verifyOutput: func(windows.Handle) error { return nil },
		getMode:      func(windows.Handle) (uint32, error) { return windows.ENABLE_PROCESSED_OUTPUT, nil },
		setMode:      func(windows.Handle, uint32) error { return errors.New("unsupported") },
		handleOf:     func(*os.File) windows.Handle { return handleVal },
	}
	prefix, caps, restore := prepareWindowsPromptOutputWithOps(os.Stdout, ops)
	if prefix != "" || caps != (termstyle.StreamCaps{IsTTY: true, VTEnabled: false}) {
		t.Fatalf("老旧 ConHost 必须失败关闭为 VTEnabled=false 且空前缀: prefix=%q caps=%+v", prefix, caps)
	}
	_ = restore()
}

func verifyWinPromptEnableThenRestore(t *testing.T) {
	const handleVal windows.Handle = 0x1234
	curMode := uint32(windows.ENABLE_PROCESSED_OUTPUT)
	ops := windowsPromptOutputOps{
		verifyOutput: func(windows.Handle) error { return nil },
		getMode:      func(windows.Handle) (uint32, error) { return curMode, nil },
		setMode: func(_ windows.Handle, m uint32) error {
			curMode = m
			return nil
		},
		handleOf: func(*os.File) windows.Handle { return handleVal },
	}
	prefix, caps, restore := prepareWindowsPromptOutputWithOps(os.Stdout, ops)
	if prefix != showCursorSeq || caps != (termstyle.StreamCaps{IsTTY: true, VTEnabled: true}) {
		t.Fatalf("启用双位结果异常: prefix=%q caps=%+v", prefix, caps)
	}
	if !hasWindowsVTOutputFlags(curMode) {
		t.Fatalf("SetConsoleMode 未写入双位: mode=%#x", curMode)
	}
	if err := restore(); err != nil || curMode != windows.ENABLE_PROCESSED_OUTPUT {
		t.Fatalf("restore 未还原原 ConsoleMode: err=%v mode=%#x", err, curMode)
	}
}

func verifyWinPromptNonOutputHandleRejected(t *testing.T) {
	const handleVal windows.Handle = 0x1234
	setCalls := 0
	ops := windowsPromptOutputOps{
		verifyOutput: func(windows.Handle) error { return errors.New("not screen buffer") },
		getMode:      func(windows.Handle) (uint32, error) { return windowsVTOutputFlags, nil },
		setMode: func(windows.Handle, uint32) error {
			setCalls++
			return nil
		},
		handleOf: func(*os.File) windows.Handle { return handleVal },
	}
	prefix, caps, restore := prepareWindowsPromptOutputWithOps(os.Stdout, ops)
	if prefix != "" || caps != (termstyle.StreamCaps{}) || setCalls != 0 {
		t.Fatalf("非输出缓冲句柄必须失败关闭且零 SetConsoleMode: prefix=%q caps=%+v setCalls=%d", prefix, caps, setCalls)
	}
	_ = restore()
}

func verifyWinPromptSilentSetReadbackFailClosed(t *testing.T) {
	const handleVal windows.Handle = 0x1234
	var restored uint32
	setCalls := 0
	ops := windowsPromptOutputOps{
		verifyOutput: func(windows.Handle) error { return nil },
		getMode:      func(windows.Handle) (uint32, error) { return windows.ENABLE_PROCESSED_OUTPUT, nil },
		setMode: func(_ windows.Handle, m uint32) error {
			setCalls++
			restored = m
			return nil
		},
		handleOf: func(*os.File) windows.Handle { return handleVal },
	}
	prefix, caps, restore := prepareWindowsPromptOutputWithOps(os.Stdout, ops)
	if prefix != "" || caps != (termstyle.StreamCaps{IsTTY: true, VTEnabled: false}) {
		t.Fatalf("回读未生效双位必须失败关闭: prefix=%q caps=%+v", prefix, caps)
	}
	if setCalls != 2 || restored != windows.ENABLE_PROCESSED_OUTPUT {
		t.Fatalf("回读失败必须立即还原原始 ConsoleMode: setCalls=%d restored=%#x", setCalls, restored)
	}
	_ = restore()
}
