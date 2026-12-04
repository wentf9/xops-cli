//go:build windows

package sys

import (
	"context"
	"errors"
	"io"
	"os"
	"testing"

	"golang.org/x/sys/windows"
)

// TestWindowsCancelableFileReaderMapReadResult 验证 Windows 读取结果映射不变量：
//   - ERROR_OPERATION_ABORTED 在 ctx 未取消且读取器未永久停止时指示重试，杜绝误杀活跃读取；
//   - ERROR_OPERATION_ABORTED 在 ctx 取消或读取器永久停止时精确映射对应终止错误；
//   - 已读出字节（done > 0 且 err == nil）即使 ctx 并发取消亦完整保留。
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

// TestWindowsIsCancelableInputFileOS 验证 Windows 句柄类型分流：
// 匿名管道（FILE_TYPE_PIPE）识别为可取消流式句柄；普通磁盘文件（FILE_TYPE_DISK）、nil 及已关闭句柄返回 false。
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
