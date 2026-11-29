//go:build windows

package osfs_test

import (
	"errors"
	"io"
	"testing"

	"github.com/wentf9/xops-cli/core/osfs"
	"golang.org/x/sys/windows"
)

func TestOpenNullDeviceWindows(t *testing.T) {
	f, err := osfs.OpenNullDevice()
	if err != nil {
		t.Fatalf("Windows OpenNullDevice 失败: %v", err)
	}
	defer func() {
		if cErr := f.Close(); cErr != nil {
			t.Errorf("关闭空设备句柄失败: %v", cErr)
		}
	}()

	raw, err := f.SyscallConn()
	if err != nil {
		t.Fatalf("空设备 SyscallConn 失败: %v", err)
	}
	var (
		ft    uint32
		ftErr error
	)
	if err := raw.Control(func(fd uintptr) { ft, ftErr = windows.GetFileType(windows.Handle(fd)) }); err != nil {
		t.Fatalf("空设备 RawConn.Control 失败: %v", err)
	}
	if ftErr != nil || ft != windows.FILE_TYPE_CHAR {
		t.Fatalf("Windows 空设备 GetFileType = (%d, %v), 期望 FILE_TYPE_CHAR", ft, ftErr)
	}

	payload := []byte("discard-windows-null-device")
	if n, wErr := f.Write(payload); wErr != nil || n != len(payload) {
		t.Fatalf("写入 NUL 失败: n=%d err=%v", n, wErr)
	}
	var buf [16]byte
	if n, rErr := f.Read(buf[:]); n != 0 || !errors.Is(rErr, io.EOF) {
		t.Fatalf("读取 NUL = (%d, %v), 期望 (0, io.EOF)", n, rErr)
	}
}
