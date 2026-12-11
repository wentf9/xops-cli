package xfrtree

import (
	"cmp"
	"context"
	"fmt"
	"slices"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/usecase/internal/remotecanon"
	"github.com/wentf9/xops-cli/core/internal/usecase/transfer/internal/xfrcore"
	"github.com/wentf9/xops-cli/core/ports"
)

const (
	MaxRemoveTreeDepth      = 64
	DefaultMaxRemoveEntries = xfrcore.DefaultMaxRecursiveFiles
	MaxRemoveEntriesLimit   = xfrcore.MaxRecursiveFilesLimit
)

type RemoveTreeResult struct {
	Target       pathalg.RemotePath
	FilesRemoved int
	DirsRemoved  int
	TotalRemoved int
}

func ResolveMaxRemoveEntries(requested int) (int, error) {
	if requested == 0 {
		return DefaultMaxRemoveEntries, nil
	}
	if requested < 1 || requested > MaxRemoveEntriesLimit {
		return 0, domi18n.EF(
			xfrcore.ErrInvalidRequest,
			domi18n.KeyCommonFieldRange,
			domi18n.Str("field", "MaxEntries"),
			domi18n.Int("value", requested),
			domi18n.Int("min", 1),
			domi18n.Int("max", MaxRemoveEntriesLimit),
		)
	}
	return requested, nil
}

func ValidateRemoveTarget(target pathalg.RemotePath) error {
	if !target.IsValid() {
		return domi18n.EF(xfrcore.ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "Path"))
	}
	if _, ok := target.Base(); !ok || target.IsRoot() || target.IsWindowsDriveRoot() {
		return domi18n.EF(
			ports.ErrPermissionDenied,
			domi18n.KeyCommonPathForbidden,
			domi18n.BoundStr("path", target.String()),
			domi18n.Msg("reason", domi18n.NewMessage(domi18n.KeyCommonInvalidArgument)),
		)
	}
	return nil
}

type removeWalker struct {
	strictPaths bool
	ns          remotecanon.RemoteNamespace
	binding     security.OperationBinding
	rfs         ports.RemoteFSPort
	sent        remotecanon.Sentinels
	maxEntries  int
	visited     map[string]struct{}
	res         RemoveTreeResult
}

func RemoveRemoteTree(
	ctx context.Context,
	strictPaths bool,
	binding security.OperationBinding,
	rfs ports.RemoteFSPort,
	target pathalg.RemotePath,
	maxEntries int,
) (RemoveTreeResult, error) {
	if ctx == nil {
		return RemoveTreeResult{}, xfrcore.ErrNilContext
	}
	if err := cmp.Or(ctx.Err(), ValidateRemoveTarget(target)); err != nil {
		return RemoveTreeResult{}, err
	}
	limit, err := ResolveMaxRemoveEntries(maxEntries)
	if err != nil {
		return RemoveTreeResult{}, err
	}
	sent := canonSentinels()
	var ns remotecanon.RemoteNamespace
	if strictPaths {
		if ns, err = remotecanon.ProbeNamespace(ctx, rfs, sent.Invalid); err != nil {
			return RemoveTreeResult{}, err
		}
	}
	w := &removeWalker{
		strictPaths: strictPaths,
		ns:          ns,
		binding:     binding,
		rfs:         rfs,
		sent:        sent,
		maxEntries:  limit,
		visited:     make(map[string]struct{}),
		res:         RemoveTreeResult{Target: target},
	}
	st, err := rfs.Lstat(ctx, target)
	if err != nil {
		return w.res, err
	}
	if !st.IsDir() {
		if err := w.removeNonDir(ctx, target.Dir(), target, st); err != nil {
			return w.res, err
		}
		return w.res, nil
	}
	if err := w.verifyDirNotRoot(ctx, target); err != nil {
		return w.res, err
	}
	err = w.removeDirPostOrder(ctx, target, st, 0)
	return w.res, err
}

func (w *removeWalker) verifyDirNotRoot(ctx context.Context, target pathalg.RemotePath) error {
	if !w.ns.IsValid() {
		ns, err := remotecanon.ProbeNamespace(ctx, w.rfs, w.sent.Invalid)
		if err != nil {
			return err
		}
		w.ns = ns
	}
	canon, err := remotecanon.ResolveCanonicalPathWithNS(ctx, w.rfs, w.ns, target, w.sent)
	if err != nil {
		return err
	}
	if canon.IsRoot() || canon.IsWindowsDriveRoot() {
		return domi18n.EF(
			ports.ErrPermissionDenied,
			domi18n.KeyCommonPathForbidden,
			domi18n.BoundStr("path", canon.String()),
			domi18n.Msg("reason", domi18n.NewMessage(domi18n.KeyCommonInvalidArgument)),
		)
	}
	return nil
}

func (w *removeWalker) removeDirPostOrder(ctx context.Context, dir pathalg.RemotePath, st ports.RemoteFileStat, depth int) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if depth > MaxRemoveTreeDepth {
		return domi18n.EF(ports.ErrLimitExceeded, domi18n.KeyCommonCountLimit, domi18n.Str("kind", "remove_depth"), domi18n.Int("count", depth), domi18n.Int("limit", MaxRemoveTreeDepth))
	}
	if err := remotecanon.VerifyPathAuthorizedWithNS(ctx, w.strictPaths, w.rfs, w.ns, w.binding, dir, w.sent); err != nil {
		return err
	}
	visitKey := dirVisitKey(dir, st)
	if _, seen := w.visited[visitKey]; seen {
		return domi18n.EF(xfrcore.ErrInvalidRequest, domi18n.KeyUCTransferRemoteCycle, domi18n.BoundStr("path", dir.String()))
	}
	w.visited[visitKey] = struct{}{}
	entries, err := w.rfs.ReadDir(ctx, dir)
	if err != nil {
		return err
	}
	sorted := slices.Clone(entries)
	slices.SortFunc(sorted, func(a, b ports.RemoteDirEntry) int { return a.Name().Compare(b.Name()) })
	for _, ent := range sorted {
		if err := w.removeDirChild(ctx, dir, ent.Name(), depth); err != nil {
			return err
		}
	}
	if err := w.checkEntryBudget(); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := w.rfs.RemoveDir(ctx, dir); err != nil {
		return err
	}
	w.res.DirsRemoved++
	w.res.TotalRemoved++
	return nil
}

func (w *removeWalker) removeDirChild(ctx context.Context, parent pathalg.RemotePath, name pathalg.RemoteName, depth int) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	child, err := parent.Join(name)
	if err != nil {
		return err
	}
	st, err := w.rfs.Lstat(ctx, child)
	if err != nil {
		return err
	}
	if st.IsDir() {
		return w.removeDirPostOrder(ctx, child, st, depth+1)
	}
	return w.removeNonDir(ctx, parent, child, st)
}

func (w *removeWalker) removeNonDir(ctx context.Context, parent, target pathalg.RemotePath, st ports.RemoteFileStat) error {
	if err := w.checkEntryBudget(); err != nil {
		return err
	}
	if err := w.verifyNonDirAuthorized(ctx, parent, target, st.IsSymlink()); err != nil {
		return err
	}
	if err := w.rfs.Remove(ctx, target); err != nil {
		return err
	}
	w.res.FilesRemoved++
	w.res.TotalRemoved++
	return nil
}

func (w *removeWalker) verifyNonDirAuthorized(ctx context.Context, parent, target pathalg.RemotePath, isSymlink bool) error {
	if !w.strictPaths {
		return nil
	}
	if !isSymlink {
		return remotecanon.VerifyPathAuthorizedWithNS(ctx, true, w.rfs, w.ns, w.binding, target, w.sent)
	}
	base, ok := target.Base()
	if !ok {
		return domi18n.EF(xfrcore.ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "Path"))
	}
	canonParent, err := remotecanon.ResolveCanonicalPathWithNS(ctx, w.rfs, w.ns, parent, w.sent)
	if err != nil {
		return err
	}
	linkAtCanonParent, err := canonParent.Join(base)
	if err != nil {
		return err
	}
	if !remotecanon.MatchesAuthorizedBinding(w.ns, linkAtCanonParent, w.binding) {
		return domi18n.EF(gate.ErrScopeEscalated, domi18n.KeyUCTransferRemoteDrift, domi18n.BoundStr("path", target.String()), domi18n.BoundStr("target", linkAtCanonParent.String()))
	}
	return nil
}

func (w *removeWalker) checkEntryBudget() error {
	if w.res.TotalRemoved >= w.maxEntries {
		return domi18n.EF(ports.ErrLimitExceeded, domi18n.KeyCommonCountLimit, domi18n.Str("kind", "remove_entries"), domi18n.Int("count", w.res.TotalRemoved+1), domi18n.Int("limit", w.maxEntries))
	}
	return nil
}

func dirVisitKey(dir pathalg.RemotePath, st ports.RemoteFileStat) string {
	if st.Anchor().HasDevIno() {
		return fmt.Sprintf("%d:%d", st.Anchor().Dev(), st.Anchor().Ino())
	}
	return dir.String()
}

func canonSentinels() remotecanon.Sentinels {
	return remotecanon.Sentinels{Invalid: xfrcore.ErrInvalidRequest, Symlink: xfrcore.ErrSymlinkPolicyDenied}
}
