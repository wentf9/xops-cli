//go:build windows

package sys

import (
	"context"
	"errors"
	"io"
	"os"
	"testing"
	"unicode/utf16"

	"golang.org/x/sys/windows"
)

func TestWindowsCancelableFileReaderMapReadResult(t *testing.T) {
	r := &windowsCancelableFileReader{slot: newCancelableReadSlot()}

	n, retry, err := r.mapReadResult(context.Background(), 0, windows.ERROR_OPERATION_ABORTED)
	if n != 0 || !retry || err != nil {
		t.Fatalf("瞬态 ERROR_OPERATION_ABORTED = (%d, retry=%v, %v), 期望 (0, true, nil)", n, retry, err)
	}

	canceledCtx, cancel := context.WithCancel(context.Background())
	cancel()
	n, retry, err = r.mapReadResult(canceledCtx, 0, windows.ERROR_OPERATION_ABORTED)
	if n != 0 || retry || !errors.Is(err, context.Canceled) {
		t.Fatalf("ctx 取消后 ERROR_OPERATION_ABORTED = (%d, retry=%v, %v), 期望 (0, false, context.Canceled)", n, retry, err)
	}

	n, retry, err = r.mapReadResult(canceledCtx, 7, nil)
	if n != 7 || retry || err != nil {
		t.Fatalf("已读字节并发取消 = (%d, retry=%v, %v), 期望 (7, false, nil)", n, retry, err)
	}

	n, retry, err = r.mapReadResult(context.Background(), 0, windows.ERROR_BROKEN_PIPE)
	if n != 0 || retry || !errors.Is(err, io.EOF) {
		t.Fatalf("ERROR_BROKEN_PIPE = (%d, retry=%v, %v), 期望 (0, false, io.EOF)", n, retry, err)
	}

	r.canceled.Store(true)
	n, retry, err = r.mapReadResult(context.Background(), 0, windows.ERROR_OPERATION_ABORTED)
	if n != 0 || retry || !errors.Is(err, errInputCanceled) {
		t.Fatalf("永久停止后 ERROR_OPERATION_ABORTED = (%d, retry=%v, %v), 期望 (0, false, errInputCanceled)", n, retry, err)
	}
}

func TestWindowsCancelableFileReaderMapReadResultZeroDone(t *testing.T) {
	r := &windowsCancelableFileReader{slot: newCancelableReadSlot()}

	n, retry, err := r.mapReadResult(context.Background(), 0, nil)
	if n != 0 || retry || !errors.Is(err, io.EOF) {
		t.Fatalf("正常 0 字节读 = (%d, retry=%v, %v), 期望 (0, false, io.EOF)", n, retry, err)
	}

	canceledCtx, cancel := context.WithCancel(context.Background())
	cancel()
	n, retry, err = r.mapReadResult(canceledCtx, 0, nil)
	if n != 0 || retry || !errors.Is(err, context.Canceled) {
		t.Fatalf("ctx 取消后 done==0 = (%d, retry=%v, %v), 期望 (0, false, context.Canceled)", n, retry, err)
	}

	r.canceled.Store(true)
	n, retry, err = r.mapReadResult(context.Background(), 0, nil)
	if n != 0 || retry || !errors.Is(err, errInputCanceled) {
		t.Fatalf("永久停止后 done==0 = (%d, retry=%v, %v), 期望 (0, false, errInputCanceled)", n, retry, err)
	}
}

func TestWindowsIsCancelableInputFileOS(t *testing.T) {
	if isCancelableInputFileOS(nil) {
		t.Fatal("nil 文件句柄必须返回 false")
	}
	rPipe, wPipe, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe 失败: %v", err)
	}
	defer func() { _ = wPipe.Close() }()
	if !isCancelableInputFileOS(rPipe) {
		t.Fatal("Windows 匿名管道必须被识别为可取消流式句柄")
	}
	_ = rPipe.Close()
	if isCancelableInputFileOS(rPipe) {
		t.Fatal("已关闭 Windows 句柄必须返回 false")
	}

	tmpFile, err := os.CreateTemp(t.TempDir(), "win-regular-*")
	if err != nil {
		t.Fatalf("os.CreateTemp 失败: %v", err)
	}
	defer func() { _ = tmpFile.Close() }()
	if isCancelableInputFileOS(tmpFile) {
		t.Fatal("Windows 普通磁盘文件不得被识别为可取消流式句柄")
	}
}

func TestWindowsInputRawModeFlagsAndPipeSizeFallback(t *testing.T) {
	orig := uint32(windows.ENABLE_ECHO_INPUT | windows.ENABLE_PROCESSED_INPUT | windows.ENABLE_LINE_INPUT | windows.ENABLE_WINDOW_INPUT | windows.ENABLE_MOUSE_INPUT)
	got := buildRawWindowsInputMode(orig)
	if got&(windows.ENABLE_ECHO_INPUT|windows.ENABLE_PROCESSED_INPUT|windows.ENABLE_LINE_INPUT|windows.ENABLE_WINDOW_INPUT|windows.ENABLE_MOUSE_INPUT) != 0 {
		t.Fatalf("buildRawWindowsInputMode 未清除规范/回显/窗口/鼠标位: %#x", got)
	}
	if got&windows.ENABLE_VIRTUAL_TERMINAL_INPUT == 0 {
		t.Fatalf("buildRawWindowsInputMode 必须开启 ENABLE_VIRTUAL_TERMINAL_INPUT: %#x", got)
	}

	rPipe, wPipe, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe 失败: %v", err)
	}
	defer func() { _ = rPipe.Close(); _ = wPipe.Close() }()
	if _, err := queryFileSize(rPipe, wPipe); err == nil {
		t.Fatal("非控制台管道 queryFileSize 必须返回错误以供调用方回退默认宽度")
	}
	if _, err := enterInputRawFileOS(rPipe, wPipe, nil); err == nil {
		t.Fatal("非控制台管道 enterInputRawFileOS 必须返回错误")
	}
}

func TestWindowsConsoleUTF16StreamDecoder(t *testing.T) {
	r := &windowsCancelableFileReader{slot: newCancelableReadSlot()}
	all := utf16.Encode([]rune("中文😀ok"))
	r.appendConsoleUTF16(all[:3])
	r.appendConsoleUTF16(all[3:])

	var out []byte
	var one [1]byte
	for {
		n := r.drainPendingUTF8(one[:])
		if n == 0 {
			break
		}
		out = append(out, one[:n]...)
	}
	if string(out) != "中文😀ok" {
		t.Fatalf("UTF-16 控制台增量解码 = %q, want %q", string(out), "中文😀ok")
	}
}
