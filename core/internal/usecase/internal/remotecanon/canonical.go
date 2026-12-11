package remotecanon

import (
	"context"
	"errors"
	"path"
	"slices"
	"time"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/ports"
)

const maxRemoteCanonicalDepth = 128

func JoinRemoteBase(dir pathalg.RemotePath, base string, invalidErr error) (pathalg.RemotePath, error) {
	name, err := pathalg.ParseRemoteName(path.Base(base))
	if err != nil {
		return algebraic.Zero[pathalg.RemotePath](), domi18n.WrapS(invalidErr, err, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "remote_name"), domi18n.BoundStr("value", base))
	}
	return dir.Join(name)
}

func InspectUploadTarget(ctx context.Context, rfs ports.RemoteFSPort, p pathalg.RemotePath) (exists, isDir bool, err error) {
	lstat, err := rfs.Lstat(ctx, p)
	if errors.Is(err, ports.ErrNotFound) {
		return false, false, nil
	}
	if err != nil || lstat.IsDir() || !lstat.IsSymlink() {
		return err == nil, err == nil && lstat.IsDir(), err
	}
	st, err := rfs.Stat(ctx, p)
	if errors.Is(err, ports.ErrNotFound) {
		return true, false, nil
	}
	return true, err == nil && st.IsDir(), err
}

func ResolveUploadTarget(
	ctx context.Context,
	rfs ports.RemoteFSPort,
	dest pathalg.RemotePath,
	sourceBase string,
	expandIntoDir, noClobber, wantDir bool,
	invalidErr error,
) (pathalg.RemotePath, error) {
	exists, isDir, err := InspectUploadTarget(ctx, rfs, dest)
	if err == nil && exists && isDir && expandIntoDir {
		dest, exists, isDir, err = expandUploadContainer(ctx, rfs, dest, sourceBase, invalidErr)
	}
	if err != nil {
		return algebraic.Zero[pathalg.RemotePath](), err
	}
	if exists && isDir != wantDir {
		if wantDir {
			return algebraic.Zero[pathalg.RemotePath](), domi18n.EF(
				ports.ErrAlreadyExists,
				domi18n.KeyCommonPathForbidden,
				domi18n.BoundStr("path", dest.String()),
				domi18n.Msg("reason", domi18n.NewMessage(domi18n.KeyUCTransferReasonExistsNonDir)),
			)
		}
		return algebraic.Zero[pathalg.RemotePath](), domi18n.EF(
			ports.ErrRemoteIsDir,
			domi18n.KeyCommonPathForbidden,
			domi18n.BoundStr("path", dest.String()),
			domi18n.Msg("reason", domi18n.NewMessage(domi18n.KeyUCTransferReasonTargetIsDir)),
		)
	}
	if exists && noClobber {
		return dest, domi18n.EF(
			ports.ErrAlreadyExists,
			domi18n.KeyCommonPathForbidden,
			domi18n.BoundStr("path", dest.String()),
			domi18n.Msg("reason", domi18n.NewMessage(domi18n.KeyUCTransferReasonNoClobber)),
		)
	}
	return dest, nil
}

func expandUploadContainer(ctx context.Context, rfs ports.RemoteFSPort, dest pathalg.RemotePath, sourceBase string, invalidErr error) (pathalg.RemotePath, bool, bool, error) {
	joined, err := JoinRemoteBase(dest, sourceBase, invalidErr)
	if err != nil {
		return algebraic.Zero[pathalg.RemotePath](), false, false, err
	}
	exists, isDir, err := InspectUploadTarget(ctx, rfs, joined)
	return joined, exists, isDir, err
}

func ResolveCanonicalList(ctx context.Context, rfs ports.RemoteFSPort, rpaths []pathalg.RemotePath, expandBase string, extra []string, s Sentinels) ([]string, error) {
	hasValid := slices.ContainsFunc(rpaths, pathalg.RemotePath.IsValid)
	if !hasValid {
		return slices.DeleteFunc(slices.Clone(extra), func(str string) bool { return str == "" }), nil
	}
	ns, err := ProbeNamespace(ctx, rfs, s.Invalid)
	if err != nil {
		return nil, err
	}
	return ResolveCanonicalListWithNS(ctx, rfs, ns, rpaths, expandBase, extra, s)
}

func ResolveCanonicalListWithNS(ctx context.Context, rfs ports.RemoteFSPort, ns RemoteNamespace, rpaths []pathalg.RemotePath, expandBase string, extra []string, s Sentinels) ([]string, error) {
	if !ns.IsValid() {
		return nil, domi18n.EF(s.Invalid, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "remote_namespace"))
	}
	out := make([]string, 0, len(rpaths)*2+len(extra))
	for _, p := range rpaths {
		if !p.IsValid() {
			continue
		}
		canon, err := ResolveCanonicalPathWithNS(ctx, rfs, ns, p, s)
		if err != nil {
			return nil, err
		}
		out = append(out, p.String())
		if !BaselineMatches(ns, p, canon) {
			out = append(out, canon.String())
		}
		if expandBase != "" {
			if exp, ok, eErr := resolveExpandedCandidateWithNS(ctx, rfs, ns, p, expandBase, s); eErr != nil {
				return nil, eErr
			} else if ok {
				out = append(out, exp)
			}
		}
	}
	return append(out, slices.DeleteFunc(slices.Clone(extra), func(str string) bool { return str == "" })...), nil
}

func resolveExpandedCandidateWithNS(ctx context.Context, rfs ports.RemoteFSPort, ns RemoteNamespace, dest pathalg.RemotePath, baseName string, s Sentinels) (string, bool, error) {
	exists, isDir, err := InspectUploadTarget(ctx, rfs, dest)
	if err != nil || !exists || !isDir {
		return "", false, err
	}
	expanded, err := JoinRemoteBase(dest, baseName, s.Invalid)
	var canon pathalg.RemotePath
	if err == nil {
		canon, err = ResolveCanonicalPathWithNS(ctx, rfs, ns, expanded, s)
	}
	return canon.String(), err == nil, err
}

func ResolveCanonicalPath(ctx context.Context, rfs ports.RemoteFSPort, p pathalg.RemotePath, s Sentinels) (pathalg.RemotePath, error) {
	ns, err := ProbeNamespace(ctx, rfs, s.Invalid)
	if err != nil {
		return algebraic.Zero[pathalg.RemotePath](), err
	}
	return ResolveCanonicalPathWithNS(ctx, rfs, ns, p, s)
}

func ResolveCanonicalPathWithNS(ctx context.Context, rfs ports.RemoteFSPort, ns RemoteNamespace, p pathalg.RemotePath, s Sentinels) (pathalg.RemotePath, error) {
	cur, err := AnchorPath(ns, p)
	if err != nil {
		return algebraic.Zero[pathalg.RemotePath](), err
	}
	var suffix []pathalg.RemoteName
	for hops := 0; len(suffix) < maxRemoteCanonicalDepth; {
		if realCur, rErr := rfs.RealPath(ctx, cur); rErr == nil {
			return rejoinRemoteSuffix(normalizeWinRealPath(ns, realCur), suffix)
		} else if !errors.Is(rErr, ports.ErrNotFound) {
			return algebraic.Zero[pathalg.RemotePath](), rErr
		}
		if nextCur, jumped, jErr := expandDanglingSymlinkStep(ctx, rfs, ns, cur, suffix, &hops, s); jErr != nil {
			return algebraic.Zero[pathalg.RemotePath](), jErr
		} else if jumped {
			cur, suffix = nextCur, suffix[:0]
			continue
		}
		base, ok := cur.Base()
		if !ok || isCanonicalBacktrackStop(ns, cur) {
			return rejoinRemoteSuffix(cur, suffix)
		}
		suffix, cur = append(suffix, base), cur.Dir()
	}
	return algebraic.Zero[pathalg.RemotePath](), domi18n.EF(
		s.Invalid,
		domi18n.KeyCommonFieldMaxExceeded,
		domi18n.Str("field", "canonical_depth"),
		domi18n.Int("value", maxRemoteCanonicalDepth),
		domi18n.Int("max", maxRemoteCanonicalDepth),
	)
}

func normalizeWinRealPath(ns RemoteNamespace, p pathalg.RemotePath) pathalg.RemotePath {
	if ns.IsWinSFTP() {
		if winReal, ok := p.AsSFTPWindowsAbs(); ok {
			return winReal
		}
	}
	return p
}

func isCanonicalBacktrackStop(ns RemoteNamespace, cur pathalg.RemotePath) bool {
	return cur.IsRoot() || (ns.IsWinSFTP() && cur.IsWindowsDriveRoot()) || cur.Dir().Equal(cur)
}

func expandDanglingSymlinkStep(
	ctx context.Context,
	rfs ports.RemoteFSPort,
	ns RemoteNamespace,
	cur pathalg.RemotePath,
	suffix []pathalg.RemoteName,
	hops *int,
	s Sentinels,
) (pathalg.RemotePath, bool, error) {
	lst, err := rfs.Lstat(ctx, cur)
	if errors.Is(err, ports.ErrNotFound) || (err == nil && !lst.IsSymlink()) {
		return algebraic.Zero[pathalg.RemotePath](), false, nil
	}
	if err != nil || *hops >= pathalg.MaxSymlinkHops {
		if err != nil {
			return algebraic.Zero[pathalg.RemotePath](), false, err
		}
		return algebraic.Zero[pathalg.RemotePath](), false, domi18n.EF(s.Symlink, domi18n.KeyUCTransferRemoteHops, domi18n.Int("limit", pathalg.MaxSymlinkHops))
	}
	*hops++
	raw, err := rfs.ReadLink(ctx, cur)
	var targetP, nextBase pathalg.RemotePath
	var isAbs bool
	if err == nil {
		targetP, isAbs, err = ParseSymlinkTarget(ns, cur.Dir(), raw, s)
	}
	if err == nil && isAbs {
		nextBase = targetP
	} else if err == nil {
		nextBase, err = resolveRelativeLinkBase(ctx, rfs, ns, cur.Dir(), targetP, s.Invalid)
	}
	if err != nil {
		return algebraic.Zero[pathalg.RemotePath](), false, err
	}
	nextFull, err := rejoinRemoteSuffix(nextBase, suffix)
	return nextFull, err == nil, err
}

func resolveRelativeLinkBase(ctx context.Context, rfs ports.RemoteFSPort, ns RemoteNamespace, parent, rel pathalg.RemotePath, invalidErr error) (pathalg.RemotePath, error) {
	realParent, err := rfs.RealPath(ctx, parent)
	if err != nil || !realParent.IsAbs() {
		if err != nil {
			return algebraic.Zero[pathalg.RemotePath](), err
		}
		return algebraic.Zero[pathalg.RemotePath](), domi18n.EF(invalidErr, domi18n.KeyUCTransferRemoteAbs)
	}
	if ns.IsWinSFTP() {
		if winParent, ok := realParent.AsSFTPWindowsAbs(); ok {
			return resolveUnderWinAbs(winParent, rel)
		}
	}
	return realParent.Resolve(rel)
}

func rejoinRemoteSuffix(base pathalg.RemotePath, revSuffix []pathalg.RemoteName) (pathalg.RemotePath, error) {
	if len(revSuffix) == 0 {
		return base, nil
	}
	ordered := slices.Clone(revSuffix)
	slices.Reverse(ordered)
	return base.Join(ordered...)
}

func VerifyPathAuthorized(ctx context.Context, enforce bool, rfs ports.RemoteFSPort, binding security.OperationBinding, target pathalg.RemotePath, s Sentinels) error {
	if !enforce {
		return nil
	}
	ns, err := ProbeNamespace(ctx, rfs, s.Invalid)
	if err != nil {
		return err
	}
	return VerifyPathAuthorizedWithNS(ctx, enforce, rfs, ns, binding, target, s)
}

func VerifyPathAuthorizedWithNS(ctx context.Context, enforce bool, rfs ports.RemoteFSPort, ns RemoteNamespace, binding security.OperationBinding, target pathalg.RemotePath, s Sentinels) error {
	if !enforce {
		return nil
	}
	canon, err := ResolveCanonicalPathWithNS(ctx, rfs, ns, target, s)
	if err != nil {
		return err
	}
	ok := MatchesAuthorizedBinding(ns, canon, binding)
	if ok {
		return nil
	}
	return domi18n.EF(gate.ErrScopeEscalated, domi18n.KeyUCTransferRemoteDrift, domi18n.BoundStr("path", target.String()), domi18n.BoundStr("target", canon.String()))
}

func VerifyDownloadSource(
	ctx context.Context,
	enforce bool,
	rfs ports.RemoteFSPort,
	binding security.OperationBinding,
	rs pathalg.RemotePath,
	expAnchor ports.RemoteFileAnchor,
	expSize int64,
	expModTime time.Time,
	s Sentinels,
) error {
	if err := VerifyPathAuthorized(ctx, enforce, rfs, binding, rs, s); err != nil {
		return err
	}
	st, err := rfs.Lstat(ctx, rs)
	if err != nil || !st.IsRegular() {
		if err != nil {
			return err
		}
		if st.IsSymlink() {
			return ports.ErrSymlinkRejected
		}
		if st.IsDir() {
			return ports.ErrRemoteIsDir
		}
		return ports.ErrNotRegularFile
	}
	if expAnchor.Equal(st.Anchor()) && st.Size() == expSize && expModTime.Equal(st.ModTime()) {
		return nil
	}
	return ports.ErrRemoteAnchorMismatch
}

func DereferenceRemoteSymlink(
	ctx context.Context,
	rfs ports.RemoteFSPort,
	ns RemoteNamespace,
	linkPath pathalg.RemotePath,
	s Sentinels,
) (pathalg.RemotePath, ports.RemoteFileStat, error) {
	cur, err := AnchorPath(ns, linkPath)
	if err != nil {
		return algebraic.Zero[pathalg.RemotePath](), algebraic.Zero[ports.RemoteFileStat](), err
	}
	seen := make(map[string]struct{}, 8)
	for hops := 0; ; {
		st, err := inspectUnvisitedRemoteHop(ctx, rfs, cur, seen, s)
		if err != nil {
			return algebraic.Zero[pathalg.RemotePath](), algebraic.Zero[ports.RemoteFileStat](), err
		}
		if !st.IsSymlink() {
			nextCur, finalSt, resolved, fErr := finalizeDereferencedTarget(ctx, rfs, ns, cur, st, s.Invalid)
			if fErr != nil || resolved {
				return nextCur, finalSt, fErr
			}
			if hops >= pathalg.MaxSymlinkHops {
				return algebraic.Zero[pathalg.RemotePath](), algebraic.Zero[ports.RemoteFileStat](), domi18n.WrapS(
					s.Symlink,
					ports.ErrSymlinkRejected,
					domi18n.KeyUCTransferRemoteHops,
					domi18n.Int("limit", pathalg.MaxSymlinkHops),
				)
			}
			hops++
			cur = nextCur
			continue
		}
		cur, err = stepRemoteSymlink(ctx, rfs, ns, cur, &hops, s)
		if err != nil {
			return algebraic.Zero[pathalg.RemotePath](), algebraic.Zero[ports.RemoteFileStat](), err
		}
	}
}

func inspectUnvisitedRemoteHop(
	ctx context.Context,
	rfs ports.RemoteFSPort,
	cur pathalg.RemotePath,
	seen map[string]struct{},
	s Sentinels,
) (ports.RemoteFileStat, error) {
	if err := ctx.Err(); err != nil {
		return algebraic.Zero[ports.RemoteFileStat](), err
	}
	if _, dup := seen[cur.String()]; dup {
		return algebraic.Zero[ports.RemoteFileStat](), domi18n.WrapS(s.Symlink, ports.ErrSymlinkRejected, domi18n.KeyUCTransferRemoteCycle, domi18n.BoundStr("path", cur.String()))
	}
	seen[cur.String()] = struct{}{}
	return rfs.Lstat(ctx, cur)
}

func finalizeDereferencedTarget(
	ctx context.Context,
	rfs ports.RemoteFSPort,
	ns RemoteNamespace,
	cur pathalg.RemotePath,
	st ports.RemoteFileStat,
	invalidErr error,
) (pathalg.RemotePath, ports.RemoteFileStat, bool, error) {
	realCur, rErr := rfs.RealPath(ctx, cur)
	if rErr != nil {
		if errors.Is(rErr, ports.ErrUnsupported) {
			return cur, st, true, nil
		}
		return algebraic.Zero[pathalg.RemotePath](), algebraic.Zero[ports.RemoteFileStat](), false, rErr
	}
	canon := normalizeWinRealPath(ns, realCur)
	if !canon.IsAbs() {
		return algebraic.Zero[pathalg.RemotePath](), algebraic.Zero[ports.RemoteFileStat](), false, domi18n.EF(invalidErr, domi18n.KeyUCTransferRemoteAbs)
	}
	if canon.Equal(cur) {
		return canon, st, true, nil
	}
	canonSt, cErr := rfs.Lstat(ctx, canon)
	if cErr != nil {
		return algebraic.Zero[pathalg.RemotePath](), algebraic.Zero[ports.RemoteFileStat](), false, cErr
	}
	if canonSt.IsSymlink() {
		return canon, canonSt, false, nil
	}
	return canon, canonSt, true, nil
}

func stepRemoteSymlink(
	ctx context.Context,
	rfs ports.RemoteFSPort,
	ns RemoteNamespace,
	cur pathalg.RemotePath,
	hops *int,
	s Sentinels,
) (pathalg.RemotePath, error) {
	if *hops >= pathalg.MaxSymlinkHops {
		return algebraic.Zero[pathalg.RemotePath](), domi18n.WrapS(s.Symlink, ports.ErrSymlinkRejected, domi18n.KeyUCTransferRemoteHops, domi18n.Int("limit", pathalg.MaxSymlinkHops))
	}
	*hops++
	raw, err := rfs.ReadLink(ctx, cur)
	if err != nil {
		return algebraic.Zero[pathalg.RemotePath](), err
	}
	targetP, isAbs, err := ParseSymlinkTarget(ns, cur.Dir(), raw, s)
	if err != nil {
		return algebraic.Zero[pathalg.RemotePath](), err
	}
	if isAbs {
		return targetP, nil
	}
	return resolveRelativeLinkBase(ctx, rfs, ns, cur.Dir(), targetP, s.Invalid)
}
