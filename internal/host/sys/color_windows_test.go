//go:build windows

package sys

import (
	"os"
	"slices"
	"testing"

	"github.com/wentf9/xops-cli/internal/termstyle"
	"golang.org/x/sys/windows"
)

type fakeWinConsoleSetCall struct {
	handle windows.Handle
	mode   uint32
}

type fakeWinConsoleHarness struct {
	handles      map[*os.File]windows.Handle
	outputErr    map[windows.Handle]error
	modes        map[windows.Handle]uint32
	getErr       map[windows.Handle]error
	setErr       map[windows.Handle]error
	sharedBuffer map[windows.Handle]windows.Handle
	getCalls     map[windows.Handle]int
	setCalls     []fakeWinConsoleSetCall
}

func newFakeWinConsoleHarness() *fakeWinConsoleHarness {
	return &fakeWinConsoleHarness{
		handles:      make(map[*os.File]windows.Handle),
		outputErr:    make(map[windows.Handle]error),
		modes:        make(map[windows.Handle]uint32),
		getErr:       make(map[windows.Handle]error),
		setErr:       make(map[windows.Handle]error),
		sharedBuffer: make(map[windows.Handle]windows.Handle),
		getCalls:     make(map[windows.Handle]int),
	}
}

func (h *fakeWinConsoleHarness) canonicalHandle(handle windows.Handle) windows.Handle {
	if target, ok := h.sharedBuffer[handle]; ok {
		return target
	}
	return handle
}

func (h *fakeWinConsoleHarness) ops() windowsConsoleOps {
	return windowsConsoleOps{
		handleOf: func(f *os.File) windows.Handle {
			return h.handles[f]
		},
		verifyOutput: func(handle windows.Handle) error {
			return h.outputErr[handle]
		},
		getMode: func(handle windows.Handle) (uint32, error) {
			h.getCalls[handle]++
			if err := h.getErr[handle]; err != nil {
				return 0, err
			}
			return h.modes[h.canonicalHandle(handle)], nil
		},
		setMode: func(handle windows.Handle, mode uint32) error {
			h.setCalls = append(h.setCalls, fakeWinConsoleSetCall{handle: handle, mode: mode})
			if err := h.setErr[handle]; err != nil {
				return err
			}
			h.modes[h.canonicalHandle(handle)] = mode
			return nil
		},
	}
}

func TestWindowsProbeStreamColorCaps_FailClosedOnPipeFileAndNil(t *testing.T) {
	if got := probeStreamColorCapsOS(nil); got != (termstyle.StreamCaps{}) {
		t.Fatalf("probeStreamColorCapsOS(nil) = %+v, want zero", got)
	}
	rPipe, wPipe, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe 失败: %v", err)
	}
	defer func() {
		_ = rPipe.Close()
		_ = wPipe.Close()
	}()
	if got := probeStreamColorCapsOS(wPipe); got != (termstyle.StreamCaps{}) {
		t.Fatalf("probeStreamColorCapsOS(pipe) = %+v, want zero", got)
	}

	tmpFile, err := os.CreateTemp(t.TempDir(), "win-color-*")
	if err != nil {
		t.Fatalf("os.CreateTemp 失败: %v", err)
	}
	if got := probeStreamColorCapsOS(tmpFile); got != (termstyle.StreamCaps{}) {
		_ = tmpFile.Close()
		t.Fatalf("probeStreamColorCapsOS(regular file) = %+v, want zero", got)
	}
	_ = tmpFile.Close()
	if got := probeStreamColorCapsOS(tmpFile); got != (termstyle.StreamCaps{}) {
		t.Fatalf("probeStreamColorCapsOS(closed file) = %+v, want zero", got)
	}
}

func TestWindowsProbeStreamColorCaps_MockedModes(t *testing.T) {
	fOutVT := &os.File{}
	fOutNoVT := &os.File{}
	fInputHandle := &os.File{}
	fGetModeErr := &os.File{}

	harness := newFakeWinConsoleHarness()
	harness.handles[fOutVT] = 101
	harness.modes[101] = windowsVTOutputFlags
	harness.handles[fOutNoVT] = 102
	harness.modes[102] = windows.ENABLE_PROCESSED_OUTPUT
	harness.handles[fInputHandle] = 103
	harness.outputErr[103] = windows.ERROR_INVALID_HANDLE
	harness.modes[103] = windows.ENABLE_ECHO_INPUT
	harness.handles[fGetModeErr] = 104
	harness.getErr[104] = windows.ERROR_ACCESS_DENIED

	ops := harness.ops()
	if got := probeWindowsStreamColorCaps(fOutVT, ops); got != (termstyle.StreamCaps{IsTTY: true, VTEnabled: true}) {
		t.Fatalf("VT 已启用控制台探测 = %+v, want {IsTTY:true VTEnabled:true}", got)
	}
	if got := probeWindowsStreamColorCaps(fOutNoVT, ops); got != (termstyle.StreamCaps{IsTTY: true, VTEnabled: false}) {
		t.Fatalf("VT 未启用控制台探测 = %+v, want {IsTTY:true VTEnabled:false}", got)
	}
	if got := probeWindowsStreamColorCaps(fInputHandle, ops); got != (termstyle.StreamCaps{}) {
		t.Fatalf("控制台输入句柄必须失败关闭不得误读 ENABLE_ECHO_INPUT: got=%+v", got)
	}
	if got := probeWindowsStreamColorCaps(fGetModeErr, ops); got != (termstyle.StreamCaps{}) {
		t.Fatalf("GetConsoleMode 失败必须返回零值: got=%+v", got)
	}
	if len(harness.setCalls) != 0 {
		t.Fatalf("只读探测不得调用 SetConsoleMode: calls=%+v", harness.setCalls)
	}
}

func TestWindowsPrepareConsoleStreams_AlreadyEnabledNoMutation(t *testing.T) {
	fOut, fErr := &os.File{}, &os.File{}
	harness := newFakeWinConsoleHarness()
	harness.handles[fOut] = 201
	harness.handles[fErr] = 202
	harness.modes[201] = windowsVTOutputFlags
	harness.modes[202] = windowsVTOutputFlags

	outCaps, errCaps, restore := prepareWindowsConsoleStreams(fOut, fErr, harness.ops())
	want := termstyle.StreamCaps{IsTTY: true, VTEnabled: true}
	if outCaps != want || errCaps != want {
		t.Fatalf("got (%+v, %+v), want (%+v, %+v)", outCaps, errCaps, want, want)
	}
	if len(harness.setCalls) != 0 {
		t.Fatalf("已启用 VT 时不得调用 SetConsoleMode: %+v", harness.setCalls)
	}
	restore()
	restore()
	if len(harness.setCalls) != 0 {
		t.Fatalf("无修改场景 restore 不得调用 SetConsoleMode: %+v", harness.setCalls)
	}
}

func TestWindowsPrepareConsoleStreams_EnableAndLIFOIdempotentRestore(t *testing.T) {
	fOut, fErr := &os.File{}, &os.File{}
	harness := newFakeWinConsoleHarness()
	harness.handles[fOut] = 301
	harness.handles[fErr] = 302
	origOut := uint32(windows.ENABLE_WRAP_AT_EOL_OUTPUT)
	origErr := uint32(windows.ENABLE_PROCESSED_OUTPUT)
	harness.modes[301] = origOut
	harness.modes[302] = origErr

	outCaps, errCaps, restore := prepareWindowsConsoleStreams(fOut, fErr, harness.ops())
	want := termstyle.StreamCaps{IsTTY: true, VTEnabled: true}
	if outCaps != want || errCaps != want {
		t.Fatalf("got (%+v, %+v), want (%+v, %+v)", outCaps, errCaps, want, want)
	}

	wantEnable := []fakeWinConsoleSetCall{
		{handle: 301, mode: origOut | windowsVTOutputFlags},
		{handle: 302, mode: origErr | windowsVTOutputFlags},
	}
	if !slices.Equal(harness.setCalls, wantEnable) {
		t.Fatalf("开启阶段 SetConsoleMode 调用序列 = %+v, want %+v", harness.setCalls, wantEnable)
	}

	restore()
	restore()

	wantAll := append(wantEnable,
		fakeWinConsoleSetCall{handle: 302, mode: origErr},
		fakeWinConsoleSetCall{handle: 301, mode: origOut},
	)
	if !slices.Equal(harness.setCalls, wantAll) {
		t.Fatalf("含 LIFO 恢复完整 SetConsoleMode 序列 = %+v, want %+v", harness.setCalls, wantAll)
	}
	if harness.modes[301] != origOut || harness.modes[302] != origErr {
		t.Fatalf("还原后模式不匹配: out=%#x err=%#x", harness.modes[301], harness.modes[302])
	}
}

func TestWindowsPrepareConsoleStreams_IdenticalHandleMutatedOnce(t *testing.T) {
	fOut, fErr := &os.File{}, &os.File{}
	harness := newFakeWinConsoleHarness()
	harness.handles[fOut] = 401
	harness.handles[fErr] = 401
	orig := uint32(windows.ENABLE_PROCESSED_OUTPUT)
	harness.modes[401] = orig

	outCaps, errCaps, restore := prepareWindowsConsoleStreams(fOut, fErr, harness.ops())
	want := termstyle.StreamCaps{IsTTY: true, VTEnabled: true}
	if outCaps != want || errCaps != want {
		t.Fatalf("同句柄双流返回 = (%+v, %+v), want (%+v, %+v)", outCaps, errCaps, want, want)
	}
	if harness.getCalls[401] != 1 || len(harness.setCalls) != 1 {
		t.Fatalf("同句柄应仅探测与修改一次: get=%d set=%d", harness.getCalls[401], len(harness.setCalls))
	}
	restore()
	if len(harness.setCalls) != 2 || harness.modes[401] != orig {
		t.Fatalf("同句柄还原应仅执行一次且复原原值: calls=%+v mode=%#x", harness.setCalls, harness.modes[401])
	}
}

func TestWindowsPrepareConsoleStreams_SharedBufferRestoredOnce(t *testing.T) {
	fOut, fErr := &os.File{}, &os.File{}
	harness := newFakeWinConsoleHarness()
	harness.handles[fOut] = 411
	harness.handles[fErr] = 412
	harness.sharedBuffer[412] = 411
	orig := uint32(windows.ENABLE_PROCESSED_OUTPUT)
	harness.modes[411] = orig

	outCaps, errCaps, restore := prepareWindowsConsoleStreams(fOut, fErr, harness.ops())
	want := termstyle.StreamCaps{IsTTY: true, VTEnabled: true}
	if outCaps != want || errCaps != want {
		t.Fatalf("共享屏缓冲双流返回 = (%+v, %+v), want (%+v, %+v)", outCaps, errCaps, want, want)
	}
	if len(harness.setCalls) != 1 {
		t.Fatalf("第二句柄应观测到已启用的 VT 而不重复 SetConsoleMode: calls=%+v", harness.setCalls)
	}
	restore()
	if len(harness.setCalls) != 2 || harness.modes[411] != orig {
		t.Fatalf("共享屏缓冲还原异常: calls=%+v mode=%#x", harness.setCalls, harness.modes[411])
	}
}

func TestWindowsPrepareConsoleStreams_LegacyConHostFailClosed(t *testing.T) {
	fOut, fErr := &os.File{}, &os.File{}
	harness := newFakeWinConsoleHarness()
	harness.handles[fOut] = 501
	harness.handles[fErr] = 502
	harness.modes[501] = windows.ENABLE_PROCESSED_OUTPUT
	harness.setErr[501] = windows.ERROR_INVALID_PARAMETER
	harness.outputErr[502] = windows.ERROR_INVALID_HANDLE

	outCaps, errCaps, restore := prepareWindowsConsoleStreams(fOut, fErr, harness.ops())
	if outCaps != (termstyle.StreamCaps{IsTTY: true, VTEnabled: false}) {
		t.Fatalf("旧版 ConHost stdout caps = %+v, want {IsTTY:true VTEnabled:false}", outCaps)
	}
	if errCaps != (termstyle.StreamCaps{}) {
		t.Fatalf("非控制台 stderr caps = %+v, want zero", errCaps)
	}
	beforeRestore := len(harness.setCalls)
	restore()
	if len(harness.setCalls) != beforeRestore {
		t.Fatalf("开启失败时 restore 不得再次调用 SetConsoleMode: calls=%+v", harness.setCalls)
	}
}

func TestWindowsProbeStreamColorCaps_VTWithoutProcessedOutputFailClosed(t *testing.T) {
	fVTOnly := &os.File{}
	fVTAndWrap := &os.File{}

	harness := newFakeWinConsoleHarness()
	harness.handles[fVTOnly] = 601
	harness.modes[601] = windows.ENABLE_VIRTUAL_TERMINAL_PROCESSING
	harness.handles[fVTAndWrap] = 602
	harness.modes[602] = windows.ENABLE_VIRTUAL_TERMINAL_PROCESSING | windows.ENABLE_WRAP_AT_EOL_OUTPUT

	ops := harness.ops()
	want := termstyle.StreamCaps{IsTTY: true, VTEnabled: false}
	if got := probeWindowsStreamColorCaps(fVTOnly, ops); got != want {
		t.Fatalf("仅置位 VT 位探测 = %+v, want %+v", got, want)
	}
	if got := probeWindowsStreamColorCaps(fVTAndWrap, ops); got != want {
		t.Fatalf("置位 VT+Wrap 但缺 ENABLE_PROCESSED_OUTPUT 探测 = %+v, want %+v", got, want)
	}
	if len(harness.setCalls) != 0 {
		t.Fatalf("只读探测不得调用 SetConsoleMode: calls=%+v", harness.setCalls)
	}
}

func TestWindowsPrepareConsoleStreams_VTWithoutProcessedOutputEnablesAndRestores(t *testing.T) {
	fOut, fErr := &os.File{}, &os.File{}
	harness := newFakeWinConsoleHarness()
	harness.handles[fOut] = 611
	harness.handles[fErr] = 612
	origOut := uint32(windows.ENABLE_VIRTUAL_TERMINAL_PROCESSING)
	origErr := uint32(windows.ENABLE_VIRTUAL_TERMINAL_PROCESSING | windows.ENABLE_WRAP_AT_EOL_OUTPUT)
	harness.modes[611] = origOut
	harness.modes[612] = origErr

	outCaps, errCaps, restore := prepareWindowsConsoleStreams(fOut, fErr, harness.ops())
	want := termstyle.StreamCaps{IsTTY: true, VTEnabled: true}
	if outCaps != want || errCaps != want {
		t.Fatalf("缺 ENABLE_PROCESSED_OUTPUT 场景返回 = (%+v, %+v), want (%+v, %+v)", outCaps, errCaps, want, want)
	}

	wantEnable := []fakeWinConsoleSetCall{
		{handle: 611, mode: origOut | windowsVTOutputFlags},
		{handle: 612, mode: origErr | windowsVTOutputFlags},
	}
	if !slices.Equal(harness.setCalls, wantEnable) {
		t.Fatalf("补齐 VT 双位 SetConsoleMode 调用序列 = %+v, want %+v", harness.setCalls, wantEnable)
	}
	if harness.modes[611]&windowsVTOutputFlags != windowsVTOutputFlags ||
		harness.modes[612]&windowsVTOutputFlags != windowsVTOutputFlags {
		t.Fatalf("启用后未同时置位 windowsVTOutputFlags: out=%#x err=%#x", harness.modes[611], harness.modes[612])
	}

	restore()
	restore()

	wantAll := append(wantEnable,
		fakeWinConsoleSetCall{handle: 612, mode: origErr},
		fakeWinConsoleSetCall{handle: 611, mode: origOut},
	)
	if !slices.Equal(harness.setCalls, wantAll) {
		t.Fatalf("含恢复完整 SetConsoleMode 序列 = %+v, want %+v", harness.setCalls, wantAll)
	}
	if harness.modes[611] != origOut || harness.modes[612] != origErr {
		t.Fatalf("还原后模式必须严格匹配原始值: out=%#x(want %#x) err=%#x(want %#x)",
			harness.modes[611], origOut, harness.modes[612], origErr)
	}
}

func TestWindowsPrepareConsoleStreams_VTWithoutProcessedOutputSetModeErrorFailClosed(t *testing.T) {
	fOut := &os.File{}
	harness := newFakeWinConsoleHarness()
	harness.handles[fOut] = 621
	origOut := uint32(windows.ENABLE_VIRTUAL_TERMINAL_PROCESSING)
	harness.modes[621] = origOut
	harness.setErr[621] = windows.ERROR_INVALID_PARAMETER

	outCaps, errCaps, restore := prepareWindowsConsoleStreams(fOut, nil, harness.ops())
	if outCaps != (termstyle.StreamCaps{IsTTY: true, VTEnabled: false}) {
		t.Fatalf("SetConsoleMode 失败必须失败关闭: got=%+v, want {IsTTY:true VTEnabled:false}", outCaps)
	}
	if errCaps != (termstyle.StreamCaps{}) {
		t.Fatalf("nil stderr 必须返回零值: got=%+v", errCaps)
	}
	if len(harness.setCalls) != 1 || harness.setCalls[0] != (fakeWinConsoleSetCall{handle: 621, mode: origOut | windowsVTOutputFlags}) {
		t.Fatalf("应尝试补齐 windowsVTOutputFlags 一次: calls=%+v", harness.setCalls)
	}
	restore()
	if len(harness.setCalls) != 1 {
		t.Fatalf("开启失败时 restore 不得再次调用 SetConsoleMode: calls=%+v", harness.setCalls)
	}
}
