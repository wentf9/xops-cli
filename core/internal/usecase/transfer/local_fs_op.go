package transfer

import (
	"context"
	"strconv"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/usecase/transfer/internal/xfrcore"
)

// LocalFsOpKind / LocalFsOpRequest / LocalFsOpResult 重导出 sftpshell 受门控本机写操作强类型契约（ADR-020）。
type (
	LocalFsOpKind    = xfrcore.LocalFsOpKind
	LocalFsOpRequest = xfrcore.LocalFsOpRequest
	LocalFsOpResult  = xfrcore.LocalFsOpResult
)

// 本机受控文件写操作类别常量重导出（零值 LocalFsOpInvalid 失败关闭）。
const (
	LocalFsOpInvalid = xfrcore.LocalFsOpInvalid
	LocalFsOpMkdir   = xfrcore.LocalFsOpMkdir
	LocalFsOpRemove  = xfrcore.LocalFsOpRemove
	LocalFsOpCopy    = xfrcore.LocalFsOpCopy
	LocalFsOpMove    = xfrcore.LocalFsOpMove
)

// LocalFsOp 在显式 CLI 边界执行受门控本地目录/文件写操作（lmkdir/lrm/lcp/lmv，ADR-020）：
//   - 若 s.disallowLocalFsOp || !req.ExplicitCLI 立即 fail-closed（物理纵深隔离 MCP）；
//   - 经 ScopedRootFS + SymlinkReject + ProtectedPathMatcher 校验并过 gate.WithAuthorized[CapTransfer]（lrm 恒抬升至 RiskDangerous）；
//   - 递归 lrm -r 采用后序遍历 + Lstat（绝不跟随符号链接）。
func (s *Service) LocalFsOp(ctx context.Context, req LocalFsOpRequest) (LocalFsOpResult, error) {
	defer closeStream(req.OperationStream)
	if err := s.checkReadyCtx(ctx); err != nil {
		return LocalFsOpResult{}, err
	}
	anchorDir, fullPaths, perm, err := xfrcore.ValidateLocalFsOp(s.disallowLocalFsOp, s.scopedFS != nil, req)
	if err != nil {
		return LocalFsOpResult{}, err
	}
	defaultRisk := xfrcore.PickIf(req.Kind == LocalFsOpRemove, security.RiskDangerous, security.RiskModerate)
	effRisk := defaultRisk.Join(req.Risk.OrElse(security.RiskSafe))
	params := map[string]string{
		"root_dir":   anchorDir.String(),
		"target":     req.Target.String(),
		"recursive":  strconv.FormatBool(req.Recursive),
		"no_clobber": strconv.FormatBool(req.NoClobber),
	}
	if dst, ok := req.Dest.Get(); ok {
		params["dest"] = dst.String()
	}
	spec := authOpSpec{
		base: CallBase{
			NodeID: "local", Risk: algebraic.Some(effRisk),
			Approval: req.Approval, OperationStream: req.OperationStream,
		},
		tool: "sftpshell", action: req.Kind.String(),
		summary:             "sftpshell " + req.Kind.String() + " " + fullPaths[0],
		extraPaths:          xfrcore.PickIf(req.Recursive, nil, fullPaths),
		extraRecursivePaths: xfrcore.PickIf(req.Recursive, fullPaths, nil),
		defaultRisk:         defaultRisk,
		params:              params,
	}
	return runAuthorizedVal[security.CapTransfer](ctx, s, spec, func(_ context.Context, _ gate.Authorized[security.CapTransfer], _ *xfrcore.Emitter) (LocalFsOpResult, error) {
		return xfrcore.ExecuteLocalFsOp(s.scopedFS, anchorDir, req, perm)
	})
}
