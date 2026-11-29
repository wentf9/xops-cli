//go:build unix

package osfs

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/wentf9/xops-cli/core/ports"
	"golang.org/x/sys/unix"
)

// TestCreatePrivateStageDirUnix_FDHardening 验证 createPrivateStageDirUnix 通过 dirFD+openat+fchmod+fstat
// 创建 0o700 属主私有暂存目录，并在遭遇同名符号链接或非目录目标时严格失败关闭且不修改软链目标权限。
func TestCreatePrivateStageDirUnix_FDHardening(t *testing.T) {
	parent := t.TempDir()
	if err := os.Chmod(parent, 0o755); err != nil {
		t.Fatalf("Chmod(parent, 0755): %v", err)
	}
	dirFile, err := os.OpenFile(parent, os.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatalf("OpenFile(parent): %v", err)
	}
	defer func() { _ = dirFile.Close() }()

	stageName := ".xs12345678"
	stageDir := filepath.Join(parent, stageName)
	stageFD, err := createPrivateStageDirFDUnix(int(dirFile.Fd()), stageName, stageDir)
	if err != nil {
		t.Fatalf("createPrivateStageDirFDUnix 失败: %v", err)
	}
	_ = unix.Close(stageFD)
	fi, err := os.Lstat(stageDir)
	if err != nil || !fi.IsDir() || fi.Mode().Perm() != 0o700 {
		t.Fatalf("暂存目录类型或权限异常: err=%v fi=%v", err, fi)
	}
	verifyStageDirSymlinkAndNonDirRejection(t, int(dirFile.Fd()), parent)
}

func verifyStageDirSymlinkAndNonDirRejection(t *testing.T, dirFD int, parent string) {
	t.Helper()
	// 预置同名符号链接指向另一 0o755 目标目录：createPrivateStageDirFDUnix 必须拒绝且不得篡改目标目录权限。
	victimDir := filepath.Join(parent, "victim")
	if err := os.Mkdir(victimDir, 0o755); err != nil {
		t.Fatalf("Mkdir(victim): %v", err)
	}
	if err := os.Chmod(victimDir, 0o755); err != nil {
		t.Fatalf("Chmod(victim, 0755): %v", err)
	}
	linkName := ".xsdeadbeef"
	linkPath := filepath.Join(parent, linkName)
	if err := os.Symlink(victimDir, linkPath); err != nil {
		t.Fatalf("Symlink: %v", err)
	}
	if fd, err := createPrivateStageDirFDUnix(dirFD, linkName, linkPath); !errors.Is(err, ports.ErrAlreadyExists) {
		if fd >= 0 {
			_ = unix.Close(fd)
		}
		t.Fatalf("同名符号链接冲突应返回 ErrAlreadyExists，实际: %v", err)
	}
	if vInfo, err := os.Lstat(victimDir); err != nil || vInfo.Mode().Perm() != 0o755 {
		t.Fatalf("符号链接目标权限被意外篡改: err=%v info=%v", err, vInfo)
	}

	// 对普通文件 fd 直接调用 hardenStageDirFDUnix 必须识别非目录并 fail-closed 返回 ErrInsecurePermissions。
	regPath := filepath.Join(parent, "plain.txt")
	regFile, err := os.OpenFile(regPath, os.O_CREATE|os.O_RDWR|os.O_EXCL, 0o644)
	if err != nil {
		t.Fatalf("OpenFile(plain.txt): %v", err)
	}
	defer func() { _ = regFile.Close() }()
	if err := hardenStageDirFDUnix(int(regFile.Fd()), regPath); !errors.Is(err, ErrInsecurePermissions) || !errors.Is(err, ports.ErrPermissionDenied) {
		t.Fatalf("hardenStageDirFDUnix(普通文件) 应返回 ErrInsecurePermissions+ErrPermissionDenied，实际: %v", err)
	}
}
