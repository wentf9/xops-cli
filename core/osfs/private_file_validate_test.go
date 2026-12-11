package osfs_test

import (
	"errors"
	"io/fs"
	"runtime"
	"testing"
	"time"

	"github.com/wentf9/xops-cli/core/osfs"
	"github.com/wentf9/xops-cli/core/ports"
)

func TestValidatePrivateKeyFileInfo(t *testing.T) {
	ts := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	reg600, err := ports.NewLocalFileInfo(ports.LocalFileInfoSpec{Name: "id_ed25519", Size: 64, Mode: 0o600, ModTime: ts})
	if err != nil {
		t.Fatalf("NewLocalFileInfo(0600): %v", err)
	}
	if err := osfs.ValidatePrivateKeyFileInfo(reg600); err != nil {
		t.Fatalf("0600 regular key failed: %v", err)
	}
	sym, err := ports.NewLocalFileInfo(ports.LocalFileInfoSpec{Name: "id_link", Size: 0, Mode: fs.ModeSymlink | 0o600, ModTime: ts})
	if err != nil {
		t.Fatalf("NewLocalFileInfo(sym): %v", err)
	}
	if err := osfs.ValidatePrivateKeyFileInfo(sym); !errors.Is(err, ports.ErrSymlinkRejected) {
		t.Fatalf("symlink = %v, want ErrSymlinkRejected", err)
	}
	reg644, err := ports.NewLocalFileInfo(ports.LocalFileInfoSpec{Name: "id_wide", Size: 64, Mode: 0o644, ModTime: ts})
	if err != nil {
		t.Fatalf("NewLocalFileInfo(0644): %v", err)
	}
	err = osfs.ValidatePrivateKeyFileInfo(reg644)
	if runtime.GOOS == "windows" {
		if err != nil {
			t.Fatalf("windows 0644 = %v, want nil", err)
		}
	} else if !errors.Is(err, ports.ErrPermissionDenied) || !errors.Is(err, osfs.ErrInsecurePermissions) {
		t.Fatalf("unix 0644 = %v, want ErrPermissionDenied + ErrInsecurePermissions", err)
	}
}
