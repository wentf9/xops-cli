package xfrlocal

import (
	"context"
	"io/fs"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/events"
	"github.com/wentf9/xops-cli/core/internal/usecase/transfer/internal/xfrcore"
	"github.com/wentf9/xops-cli/core/ports"
)

//xops:opaque
//xops:failclosed
type LocalFsOpKind uint8

const (
	LocalFsOpInvalid LocalFsOpKind = iota
	LocalFsOpMkdir
	LocalFsOpRemove
	LocalFsOpCopy
	LocalFsOpMove
)

func (k LocalFsOpKind) IsValid() bool { return k >= LocalFsOpMkdir && k <= LocalFsOpMove }
func (k LocalFsOpKind) String() string {
	switch k {
	case LocalFsOpMkdir:
		return "lmkdir"
	case LocalFsOpRemove:
		return "lrm"
	case LocalFsOpCopy:
		return "lcp"
	case LocalFsOpMove:
		return "lmv"
	default:
		return "invalid"
	}
}

type LocalFsOpRequest struct {
	ExplicitCLI      bool
	Kind             LocalFsOpKind
	ScopedLocalOnly  bool
	SandboxRoot      algebraic.Option[pathalg.LocalDir]
	LocalDir         algebraic.Option[pathalg.LocalDir]
	Target           pathalg.LocalRootedDest
	Dest             algebraic.Option[pathalg.LocalRootedDest]
	Recursive        bool
	NoClobber        bool
	OverwritePolicy  xfrcore.OverwritePolicy
	OverwritePrompt  xfrcore.OverwritePromptFunc
	Perm             algebraic.Option[fs.FileMode]
	ProtectedMatcher algebraic.Option[pathalg.ProtectedPathMatcher]
	Risk             algebraic.Option[security.RiskLevel]
	Approver         ports.ApprovalPort
	OperationStream  *events.OperationStream
}

type LocalFsOpResult struct {
	Kind         LocalFsOpKind
	RootDir      pathalg.LocalDir
	Target       pathalg.LocalRootedDest
	Dest         algebraic.Option[pathalg.LocalRootedDest]
	ItemsRemoved int
	ItemsCopied  int
	FilesSkipped int
}

func ValidateLocalFsOp(disallow bool, hasScopedFS bool, req LocalFsOpRequest) (pathalg.LocalDir, []string, fs.FileMode, xfrcore.OverwritePolicy, error) {
	if disallow || !req.ExplicitCLI {
		return algebraic.Zero[pathalg.LocalDir](), nil, 0, xfrcore.OverwriteUnset, domi18n.EF(
			ports.ErrPermissionDenied,
			domi18n.KeyUCTransferLocalFsOpForbidden,
			domi18n.Str("action", req.Kind.String()),
		)
	}
	if !hasScopedFS {
		return algebraic.Zero[pathalg.LocalDir](), nil, 0, xfrcore.OverwriteUnset, xfrcore.ErrScopedFSUnavailable
	}
	if !req.Kind.IsValid() || !req.Target.IsValid() {
		return algebraic.Zero[pathalg.LocalDir](), nil, 0, xfrcore.OverwriteUnset, domi18n.EF(xfrcore.ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "Kind/Target"))
	}
	if r, ok := req.Risk.Get(); ok && !r.IsValid() {
		return algebraic.Zero[pathalg.LocalDir](), nil, 0, xfrcore.OverwriteUnset, domi18n.EF(xfrcore.ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "RiskLevel"))
	}
	ovPol, ovErr := xfrcore.ResolveOverwritePolicy(req.OverwritePolicy, req.NoClobber)
	if ovErr != nil {
		return algebraic.Zero[pathalg.LocalDir](), nil, 0, xfrcore.OverwriteUnset, ovErr
	}
	anchorDir, err := resolveLocalFsAnchorDir(req)
	if err != nil {
		return algebraic.Zero[pathalg.LocalDir](), nil, 0, xfrcore.OverwriteUnset, err
	}
	perm := xfrcore.DefaultDirPerm
	if p, ok := req.Perm.Get(); ok {
		if p == 0 || p != p.Perm() {
			return algebraic.Zero[pathalg.LocalDir](), nil, 0, xfrcore.OverwriteUnset, domi18n.EF(xfrcore.ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "Perm"))
		}
		perm = p
	}
	fullPaths, err := buildAndCheckLocalFsPaths(anchorDir, req)
	return anchorDir, fullPaths, perm, ovPol, err
}

func resolveLocalFsAnchorDir(req LocalFsOpRequest) (pathalg.LocalDir, error) {
	if req.ScopedLocalOnly {
		dir, ok := req.SandboxRoot.Get()
		if !ok || !dir.IsValid() {
			return algebraic.Zero[pathalg.LocalDir](), domi18n.EF(xfrcore.ErrInvalidRequest, domi18n.KeyCommonFieldRequired, domi18n.Str("field", "SandboxRoot"))
		}
		return dir, nil
	}
	dir, ok := req.LocalDir.Get()
	if !ok || !dir.IsValid() {
		return algebraic.Zero[pathalg.LocalDir](), domi18n.EF(xfrcore.ErrInvalidRequest, domi18n.KeyCommonFieldRequired, domi18n.Str("field", "LocalDir"))
	}
	return dir, nil
}

func buildAndCheckLocalFsPaths(anchorDir pathalg.LocalDir, req LocalFsOpRequest) ([]string, error) {
	needDest := req.Kind == LocalFsOpCopy || req.Kind == LocalFsOpMove
	dest, hasDest := req.Dest.Get()
	if needDest && (!hasDest || !dest.IsValid()) {
		return nil, domi18n.EF(xfrcore.ErrInvalidRequest, domi18n.KeyCommonFieldRequired, domi18n.Str("field", "Dest"))
	}
	base := strings.TrimRight(anchorDir.String(), `/\`)
	paths := []string{base + "/" + req.Target.String()}
	if needDest {
		paths = append(paths, base+"/"+dest.String())
	}
	if matcher, hasM := req.ProtectedMatcher.Get(); hasM {
		if err := checkLocalProtectedPaths(matcher, paths, req.Recursive); err != nil {
			return nil, err
		}
	}
	return paths, nil
}

func checkLocalProtectedPaths(matcher pathalg.ProtectedPathMatcher, paths []string, recursive bool) error {
	if !matcher.IsValid() {
		return domi18n.EF(xfrcore.ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "ProtectedMatcher"))
	}
	for _, p := range paths {
		var (
			m   pathalg.ProtectedMatch
			err error
		)
		if recursive {
			m, err = matcher.MatchRecursive(p)
		} else {
			m, err = matcher.Match(p)
		}
		if err != nil {
			return domi18n.WrapSentinel(xfrcore.ErrInvalidRequest, err)
		}
		if m.Matched() {
			return domi18n.EF(ports.ErrPermissionDenied, domi18n.KeyUCTransferLocalProtectedPath, domi18n.BoundStr("path", p))
		}
	}
	return nil
}

func ExecuteLocalFsOp(
	ctx context.Context,
	scopedFS ports.ScopedRootFS,
	interaction ports.InteractionPort,
	anchorDir pathalg.LocalDir,
	req LocalFsOpRequest,
	ovPol xfrcore.OverwritePolicy,
	perm fs.FileMode,
	flavor pathalg.LocalPathFlavor,
) (LocalFsOpResult, error) {
	res := LocalFsOpResult{Kind: req.Kind, RootDir: anchorDir, Target: req.Target, Dest: req.Dest}
	switch req.Kind {
	case LocalFsOpCopy:
		err := executeLocalCopyPhased(ctx, scopedFS, interaction, anchorDir, req, ovPol, flavor, &res)
		return res, err
	case LocalFsOpMove:
		err := executeLocalMovePhased(ctx, scopedFS, interaction, anchorDir, req, ovPol, flavor, &res)
		return res, err
	}
	err := scopedFS.WithRoot(anchorDir, func(root ports.RootHandle) error {
		switch req.Kind {
		case LocalFsOpMkdir:
			if err := rejectExistingLocalSymlink(root, req.Target, flavor); err != nil {
				return err
			}
			return root.MkdirAll(req.Target, perm)
		case LocalFsOpRemove:
			return executeLocalRemove(root, req, flavor, &res.ItemsRemoved)
		default:
			return xfrcore.ErrInvalidRequest
		}
	})
	return res, err
}

func executeLocalRemove(
	//xops:borrowed
	root ports.RootHandle,
	req LocalFsOpRequest,
	flavor pathalg.LocalPathFlavor,
	removed *int,
) error {
	if err := rejectLocalAncestorSymlinks(root, req.Target, flavor); err != nil {
		return err
	}
	st, err := root.Lstat(req.Target)
	if err != nil {
		return err
	}
	if st.IsDir() && !st.IsSymlink() && req.Recursive {
		return RemoveLocalTreePostOrder(root, req.Target, flavor, 0, removed)
	}
	if err := root.Remove(req.Target); err != nil {
		return err
	}
	*removed++
	return nil
}
