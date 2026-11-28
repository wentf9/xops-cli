package osfs_test

import (
	"context"
	"errors"
	"io/fs"
	"path/filepath"
	"testing"

	"github.com/wentf9/xops-cli/core/osfs"
	"github.com/wentf9/xops-cli/core/ports"
	"go.uber.org/goleak"
)

// TestSocketSlot_RejectsSpecialFilePermBits 跨平台验证 SocketSlotOptions.FilePerm 严格仅允许低 9 位（<= 0o777），
// 含 setuid/setgid/sticky/文件类型等特殊模式位时在绑定前即 fail-closed 返回 ErrInvalidArgument。
func TestSocketSlot_RejectsSpecialFilePermBits(t *testing.T) {
	defer goleak.VerifyNone(t)
	dir := shortSocketTempDir(t)
	sockPath, err := osfs.ValidateControlSocketPath(filepath.Join(dir, "perm-invalid.sock"))
	if err != nil {
		t.Fatalf("ValidateControlSocketPath: %v", err)
	}
	badPerms := []fs.FileMode{
		fs.ModeSetuid | 0o600,
		fs.ModeSetgid | 0o600,
		fs.ModeSticky | 0o600,
		fs.ModeDir | 0o600,
		0o1000,
		0o7777,
	}
	for _, perm := range badPerms {
		called := false
		err := osfs.WithSocketSlot(context.Background(), sockPath, osfs.SocketSlotOptions{FilePerm: perm}, func(*osfs.SocketSlot) error {
			called = true
			return nil
		})
		if !errors.Is(err, ports.ErrInvalidArgument) {
			t.Fatalf("FilePerm=%#o 应返回 ErrInvalidArgument，实际 %v", perm, err)
		}
		if called {
			t.Fatalf("FilePerm=%#o 拒绝时严禁执行回调", perm)
		}
	}
}

// TestSocketSlot_PeerPolicyAndOptionsValidation 跨平台验证 SocketPeerPolicy 零值最严语义、未知策略拒绝
// 以及 OwnerOnly 策略与非属主权限位（filePerm&0o077 != 0）冲突时的 fail-closed 拦截。
func TestSocketSlot_PeerPolicyAndOptionsValidation(t *testing.T) {
	defer goleak.VerifyNone(t)
	def := osfs.DefaultSocketSlotOptions()
	if def.ReplaceStale || def.FilePerm != 0o600 || def.PeerPolicy != osfs.SocketPeerOwnerOnly ||
		def.EffectiveFilePerm() != 0o600 || def.EffectivePeerPolicy() != osfs.SocketPeerOwnerOnly {
		t.Fatalf("DefaultSocketSlotOptions 异常: %+v", def)
	}
	var zeroOpts osfs.SocketSlotOptions
	if zeroOpts.EffectiveFilePerm() != 0o600 || zeroOpts.EffectivePeerPolicy() != osfs.SocketPeerOwnerOnly {
		t.Fatalf("零值 SocketSlotOptions 未归一为最严默认: %+v", zeroOpts)
	}
	if !osfs.SocketPeerPolicyUnset.IsValid() || osfs.SocketPeerPolicyUnset.String() != "unset" ||
		osfs.SocketPeerPolicyUnset.Effective() != osfs.SocketPeerOwnerOnly ||
		osfs.SocketPeerOwnerOnly.String() != "owner_only" ||
		osfs.SocketPeerFilesystemPerm.String() != "filesystem_perm" ||
		osfs.SocketPeerFilesystemPerm.Effective() != osfs.SocketPeerFilesystemPerm {
		t.Fatal("SocketPeerPolicy 常量语义异常")
	}

	dir := shortSocketTempDir(t)
	sockPath, err := osfs.ValidateControlSocketPath(filepath.Join(dir, "policy-conflict.sock"))
	if err != nil {
		t.Fatalf("ValidateControlSocketPath: %v", err)
	}

	conflictCases := []osfs.SocketSlotOptions{
		{FilePerm: 0o660},
		{FilePerm: 0o640, PeerPolicy: osfs.SocketPeerPolicyUnset},
		{FilePerm: 0o660, PeerPolicy: osfs.SocketPeerOwnerOnly},
		{FilePerm: 0o666, PeerPolicy: osfs.SocketPeerOwnerOnly},
		{FilePerm: 0o604, PeerPolicy: osfs.SocketPeerOwnerOnly},
	}
	for i, opts := range conflictCases {
		cb := false
		cErr := osfs.WithSocketSlot(context.Background(), sockPath, opts, func(*osfs.SocketSlot) error {
			cb = true
			return nil
		})
		if !errors.Is(cErr, ports.ErrInvalidArgument) || !errors.Is(cErr, osfs.ErrInsecurePermissions) || cb {
			t.Fatalf("权限与策略冲突 #%d (%+v) 须同时匹配 ErrInvalidArgument 与 ErrInsecurePermissions: err=%v called=%v", i, opts, cErr, cb)
		}
	}
}
