package autoplan

import (
	"context"
	"errors"
	"slices"
	"strings"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/ports"
)

// ResolveCanonicalRemotePath 在有界跳数预算（pathalg.MaxSymlinkHops）内解析远端真实 POSIX 路径，
// 全程仅使用 pathalg，严格禁止 path/filepath。
func ResolveCanonicalRemotePath(ctx context.Context, rfs ports.RemoteFSPort, p pathalg.RemotePath) (pathalg.RemotePath, error) {
	cur, err := anchorRemotePath(ctx, rfs, p)
	if err != nil {
		return ZeroVal[pathalg.RemotePath](), err
	}
	var suffix []pathalg.RemoteName
	for hops := 0; len(suffix) < MaxRemoteCanonicalHops; {
		if realCur, rErr := rfs.RealPath(ctx, cur); rErr == nil {
			return rejoinRemoteSuffix(realCur, suffix)
		} else if !errors.Is(rErr, ports.ErrNotFound) {
			return ZeroVal[pathalg.RemotePath](), rErr
		}
		if nextCur, jumped, jErr := expandDanglingSymlinkStep(ctx, rfs, cur, suffix, &hops); jErr != nil {
			return ZeroVal[pathalg.RemotePath](), jErr
		} else if jumped {
			cur, suffix = nextCur, suffix[:0]
			continue
		}
		base, ok := cur.Base()
		if !ok || cur.IsRoot() || cur.Dir().Equal(cur) {
			return rejoinRemoteSuffix(cur, suffix)
		}
		suffix, cur = append(suffix, base), cur.Dir()
	}
	return ZeroVal[pathalg.RemotePath](), domi18n.EF(ErrInvalidRequest, domi18n.KeyUCAutoRemoteCanonHops, domi18n.Int("count", len(suffix)), domi18n.Int("limit", MaxRemoteCanonicalHops))
}

func anchorRemotePath(ctx context.Context, rfs ports.RemoteFSPort, p pathalg.RemotePath) (pathalg.RemotePath, error) {
	if p.IsAbs() {
		return p, nil
	}
	dot, _ := pathalg.ParseRemotePath(".")
	cwd, err := rfs.RealPath(ctx, dot)
	if err != nil || !cwd.IsAbs() {
		return ZeroVal[pathalg.RemotePath](), FirstErr(err, domi18n.EF(ErrInvalidRequest, domi18n.KeyUCTransferRemoteAbs))
	}
	return cwd.Resolve(p)
}

func expandDanglingSymlinkStep(ctx context.Context, rfs ports.RemoteFSPort, cur pathalg.RemotePath, suffix []pathalg.RemoteName, hops *int) (pathalg.RemotePath, bool, error) {
	lst, err := rfs.Lstat(ctx, cur)
	if errors.Is(err, ports.ErrNotFound) || (err == nil && !lst.IsSymlink()) {
		return ZeroVal[pathalg.RemotePath](), false, nil
	}
	if err != nil {
		return ZeroVal[pathalg.RemotePath](), false, err
	}
	if *hops >= pathalg.MaxSymlinkHops {
		return ZeroVal[pathalg.RemotePath](), false, domi18n.EF(ErrSymlinkPolicyDenied, domi18n.KeyUCTransferRemoteHops, domi18n.Int("limit", pathalg.MaxSymlinkHops))
	}
	*hops++
	raw, err := rfs.ReadLink(ctx, cur)
	if err != nil {
		return ZeroVal[pathalg.RemotePath](), false, err
	}
	targetP, err := pathalg.ParseRemotePath(raw)
	if err != nil {
		return ZeroVal[pathalg.RemotePath](), false, err
	}
	nextBase, err := resolveSymlinkBase(ctx, rfs, cur, targetP)
	if err != nil {
		return ZeroVal[pathalg.RemotePath](), false, err
	}
	nextFull, err := rejoinRemoteSuffix(nextBase, suffix)
	return nextFull, err == nil, err
}

func resolveSymlinkBase(ctx context.Context, rfs ports.RemoteFSPort, cur, targetP pathalg.RemotePath) (pathalg.RemotePath, error) {
	if targetP.IsAbs() {
		return targetP, nil
	}
	realParent, err := rfs.RealPath(ctx, cur.Dir())
	if err != nil || !realParent.IsAbs() {
		return ZeroVal[pathalg.RemotePath](), FirstErr(err, domi18n.EF(ErrInvalidRequest, domi18n.KeyUCTransferRemoteAbs))
	}
	return realParent.Resolve(targetP)
}

func rejoinRemoteSuffix(base pathalg.RemotePath, revSuffix []pathalg.RemoteName) (pathalg.RemotePath, error) {
	if len(revSuffix) == 0 {
		return base, nil
	}
	ordered := slices.Clone(revSuffix)
	slices.Reverse(ordered)
	return base.Join(ordered...)
}

// VerifyRemotePathAuthorized 在严格路径模式下于操作前复核远端规范路径是否仍落于已授权绑定范围（防 TOCTOU 漂移）。
func VerifyRemotePathAuthorized(ctx context.Context, enforce bool, rfs ports.RemoteFSPort, binding security.OperationBinding, target pathalg.RemotePath) error {
	if !enforce {
		return nil
	}
	canon, err := ResolveCanonicalRemotePath(ctx, rfs, target)
	if err != nil {
		return err
	}
	cs := canon.String()
	ok := slices.Contains(binding.CanonicalPaths(), cs) ||
		slices.ContainsFunc(binding.RecursivePaths(), func(root string) bool {
			return root == "/" || cs == root || strings.HasPrefix(cs, root+"/")
		})
	if !ok {
		return domi18n.EF(gate.ErrScopeEscalated, domi18n.KeyUCTransferRemoteDrift, domi18n.BoundStr("path", target.String()), domi18n.BoundStr("target", canon.String()))
	}
	return nil
}

// CheckRemoteNoClobber 在禁止覆盖模式下预检远端路径是否已存在。
func CheckRemoteNoClobber(ctx context.Context, rfs ports.RemoteFSPort, dest pathalg.RemotePath, spec ports.RemoteWriteSpec) error {
	if !spec.NoClobber() {
		return nil
	}
	_, err := rfs.Lstat(ctx, dest)
	if err == nil {
		return domi18n.EF(ports.ErrAlreadyExists, domi18n.KeyUCAutoRemoteExists, domi18n.BoundStr("path", dest.String()))
	}
	if errors.Is(err, ports.ErrNotFound) {
		return nil
	}
	return err
}
