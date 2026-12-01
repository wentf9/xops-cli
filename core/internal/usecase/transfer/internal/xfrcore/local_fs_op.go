package xfrcore

import (
	"io/fs"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/events"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/ports"
)

// LocalFsOpKind 标识 sftpshell 受门控本机文件写操作类别；零值 LocalFsOpInvalid 失败关闭。
//
//xops:opaque
//xops:failclosed
type LocalFsOpKind uint8

const (
	LocalFsOpInvalid LocalFsOpKind = iota // 无效零值（失败关闭）
	LocalFsOpMkdir                        // lmkdir
	LocalFsOpRemove                       // lrm（支持后序递归删除且绝不跟软链）
	LocalFsOpCopy                         // lcp（SymlinkReject + 有界原子拷贝）
	LocalFsOpMove                         // lmv（同根原子重命名）
)

// IsValid / String 返回本机文件操作类别的合法性与规范英文名称。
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

// LocalFsOpRequest 描述 sftpshell 受门控本机目录/文件写操作（lmkdir/lrm/lcp/lmv）的强类型输入（ADR-020）。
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
	Perm             algebraic.Option[fs.FileMode]
	ProtectedMatcher algebraic.Option[pathalg.ProtectedPathMatcher]
	Risk             algebraic.Option[security.RiskLevel]
	Approval         algebraic.Option[gate.ApprovalSubmission]
	OperationStream  *events.OperationStream
}

// LocalFsOpResult 描述受门控本机写操作的执行结果摘要。
type LocalFsOpResult struct {
	Kind         LocalFsOpKind
	RootDir      pathalg.LocalDir
	Target       pathalg.LocalRootedDest
	Dest         algebraic.Option[pathalg.LocalRootedDest]
	ItemsRemoved int
	ItemsCopied  int
}

// ValidateLocalFsOp 校验 LocalFsOp 的 MCP 纵深拒绝、锚定目录、权限位与受保护路径规则。
func ValidateLocalFsOp(disallow bool, hasScopedFS bool, req LocalFsOpRequest) (pathalg.LocalDir, []string, fs.FileMode, error) {
	if disallow || !req.ExplicitCLI {
		return ZeroVal[pathalg.LocalDir](), nil, 0, domi18n.EF(ports.ErrPermissionDenied, domi18n.KeyUCTransferLocalFsOpForbidden, domi18n.Str("action", req.Kind.String()))
	}
	if !hasScopedFS {
		return ZeroVal[pathalg.LocalDir](), nil, 0, ErrScopedFSUnavailable
	}
	if !req.Kind.IsValid() || !req.Target.IsValid() {
		return ZeroVal[pathalg.LocalDir](), nil, 0, domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "Kind/Target"))
	}
	if r, ok := req.Risk.Get(); ok && !r.IsValid() {
		return ZeroVal[pathalg.LocalDir](), nil, 0, domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "RiskLevel"))
	}
	anchorDir, err := resolveLocalFsAnchorDir(req)
	if err != nil {
		return ZeroVal[pathalg.LocalDir](), nil, 0, err
	}
	perm := DefaultDirPerm
	if p, ok := req.Perm.Get(); ok {
		if p == 0 || p != p.Perm() {
			return ZeroVal[pathalg.LocalDir](), nil, 0, domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "Perm"))
		}
		perm = p
	}
	fullPaths, err := buildAndCheckLocalFsPaths(anchorDir, req)
	return anchorDir, fullPaths, perm, err
}

func resolveLocalFsAnchorDir(req LocalFsOpRequest) (pathalg.LocalDir, error) {
	if req.ScopedLocalOnly {
		dir, ok := req.SandboxRoot.Get()
		if !ok || !dir.IsValid() {
			return ZeroVal[pathalg.LocalDir](), domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldRequired, domi18n.Str("field", "SandboxRoot"))
		}
		return dir, nil
	}
	dir, ok := req.LocalDir.Get()
	if !ok || !dir.IsValid() {
		return ZeroVal[pathalg.LocalDir](), domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldRequired, domi18n.Str("field", "LocalDir"))
	}
	return dir, nil
}

func buildAndCheckLocalFsPaths(anchorDir pathalg.LocalDir, req LocalFsOpRequest) ([]string, error) {
	needDest := req.Kind == LocalFsOpCopy || req.Kind == LocalFsOpMove
	dest, hasDest := req.Dest.Get()
	if needDest && (!hasDest || !dest.IsValid()) {
		return nil, domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldRequired, domi18n.Str("field", "Dest"))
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
		return domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "ProtectedMatcher"))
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
			return domi18n.WrapSentinel(ErrInvalidRequest, err)
		}
		if m.Matched() {
			return domi18n.EF(ports.ErrPermissionDenied, domi18n.KeyUCTransferLocalProtectedPath, domi18n.BoundStr("path", p))
		}
	}
	return nil
}

// ExecuteLocalFsOp 在 ScopedRootFS 沙箱根内执行 lmkdir / lrm（后序防软链）/ lcp / lmv。
func ExecuteLocalFsOp(scopedFS ports.ScopedRootFS, anchorDir pathalg.LocalDir, req LocalFsOpRequest, perm fs.FileMode) (LocalFsOpResult, error) {
	res := LocalFsOpResult{Kind: req.Kind, RootDir: anchorDir, Target: req.Target, Dest: req.Dest}
	err := scopedFS.WithRoot(anchorDir, func(root ports.RootHandle) error {
		switch req.Kind {
		case LocalFsOpMkdir:
			if err := rejectExistingLocalSymlink(root, req.Target); err != nil {
				return err
			}
			return root.MkdirAll(req.Target, perm)
		case LocalFsOpRemove:
			return executeLocalRemove(root, req, &res.ItemsRemoved)
		case LocalFsOpCopy:
			return executeLocalCopy(root, req, &res.ItemsCopied)
		case LocalFsOpMove:
			return executeLocalMove(root, req)
		default:
			return ErrInvalidRequest
		}
	})
	return res, err
}

func executeLocalRemove(
	//xops:borrowed
	root ports.RootHandle,
	req LocalFsOpRequest,
	removed *int,
) error {
	if err := rejectLocalAncestorSymlinks(root, req.Target); err != nil {
		return err
	}
	st, err := root.Lstat(req.Target)
	if err != nil {
		return err
	}
	if st.IsDir() && !st.IsSymlink() && req.Recursive {
		return RemoveLocalTreePostOrder(root, req.Target, 0, removed)
	}
	if err := root.Remove(req.Target); err != nil {
		return err
	}
	*removed++
	return nil
}

func executeLocalCopy(
	//xops:borrowed
	root ports.RootHandle,
	req LocalFsOpRequest,
	copied *int,
) error {
	dest, _ := req.Dest.Get()
	if err := rejectExistingLocalSymlink(root, req.Target); err != nil {
		return err
	}
	if err := rejectExistingLocalSymlink(root, dest); err != nil {
		return err
	}
	st, err := root.Lstat(req.Target)
	if err != nil {
		return err
	}
	switch {
	case st.IsSymlink():
		return domi18n.WrapS(ErrSymlinkPolicyDenied, ports.ErrSymlinkRejected, domi18n.KeyUCTransferSymlinkPol, domi18n.Str("policy", pathalg.SymlinkReject.String()), domi18n.BoundStr("path", req.Target.String()))
	case st.IsDir():
		if !req.Recursive {
			return domi18n.EF(ports.ErrRemoteIsDir, domi18n.KeyCommonPathForbidden, domi18n.BoundStr("path", req.Target.String()), domi18n.Msg("reason", domi18n.NewMessage(domi18n.KeyUCTransferReasonRecursiveReq)))
		}
		return CopyLocalTree(root, req.Target, dest, req.NoClobber, 0, copied)
	case st.IsRegular():
		if err := CopyLocalRegularFile(root, req.Target, dest, st.Perm(), req.NoClobber); err != nil {
			return err
		}
		*copied++
		return nil
	default:
		return domi18n.EF(ports.ErrNotRegularFile, domi18n.KeyCommonPathForbidden, domi18n.BoundStr("path", req.Target.String()), domi18n.Msg("reason", domi18n.NewMessage(domi18n.KeyUCTransferReasonNotRegular)))
	}
}

func executeLocalMove(
	//xops:borrowed
	root ports.RootHandle,
	req LocalFsOpRequest,
) error {
	dest, _ := req.Dest.Get()
	if err := rejectExistingLocalSymlink(root, req.Target); err != nil {
		return err
	}
	st, err := root.Lstat(req.Target)
	if err != nil {
		return err
	}
	if st.IsSymlink() {
		return domi18n.WrapS(ErrSymlinkPolicyDenied, ports.ErrSymlinkRejected, domi18n.KeyUCTransferSymlinkPol, domi18n.Str("policy", pathalg.SymlinkReject.String()), domi18n.BoundStr("path", req.Target.String()))
	}
	if err := rejectExistingLocalSymlink(root, dest); err != nil {
		return err
	}
	if err := CheckLocalNoClobber(root, dest, req.NoClobber); err != nil {
		return err
	}
	if err := EnsureParentLocalDir(root, dest); err != nil {
		return err
	}
	return root.Rename(req.Target, dest)
}
