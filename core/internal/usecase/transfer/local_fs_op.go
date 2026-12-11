package transfer

import (
	"context"
	"strconv"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/usecase/transfer/internal/xfrcore"
	"github.com/wentf9/xops-cli/core/internal/usecase/transfer/internal/xfrlocal"
)

type (
	LocalFsOpKind    = xfrlocal.LocalFsOpKind
	LocalFsOpRequest = xfrlocal.LocalFsOpRequest
	LocalFsOpResult  = xfrlocal.LocalFsOpResult
)

const (
	LocalFsOpInvalid = xfrlocal.LocalFsOpInvalid
	LocalFsOpMkdir   = xfrlocal.LocalFsOpMkdir
	LocalFsOpRemove  = xfrlocal.LocalFsOpRemove
	LocalFsOpCopy    = xfrlocal.LocalFsOpCopy
	LocalFsOpMove    = xfrlocal.LocalFsOpMove
)

func (s *Service) LocalFsOp(ctx context.Context, req LocalFsOpRequest) (LocalFsOpResult, error) {
	defer closeStream(req.OperationStream)
	if err := s.checkReadyCtx(ctx); err != nil {
		return LocalFsOpResult{}, err
	}
	anchorDir, fullPaths, perm, ovPol, err := xfrlocal.ValidateLocalFsOp(s.disallowLocalFsOp, s.scopedFS != nil, req)
	if err != nil {
		return LocalFsOpResult{}, err
	}
	defaultRisk := security.RiskModerate
	if req.Kind == LocalFsOpRemove {
		defaultRisk = security.RiskDangerous
	}
	effRisk := defaultRisk.Join(req.Risk.OrElse(security.RiskSafe))
	params := map[string]string{
		"root_dir":   anchorDir.String(),
		"target":     req.Target.String(),
		"recursive":  strconv.FormatBool(req.Recursive),
		"no_clobber": strconv.FormatBool(xfrcore.EffectiveNoClobber(ovPol, req.NoClobber)),
	}
	if dst, ok := req.Dest.Get(); ok {
		params["dest"] = dst.String()
	}
	var extraPaths, extraRecPaths []string
	if req.Recursive {
		extraRecPaths = fullPaths
	} else {
		extraPaths = fullPaths
	}
	spec := authOpSpec{
		base: CallBase{
			NodeID: "local", Risk: algebraic.Some(effRisk),
			Approver: req.Approver, OperationStream: req.OperationStream,
		},
		tool: "sftpshell", action: req.Kind.String(),
		summary:             "sftpshell " + req.Kind.String() + " " + fullPaths[0],
		extraPaths:          extraPaths,
		extraRecursivePaths: extraRecPaths,
		defaultRisk:         defaultRisk,
		params:              params,
	}
	return runAuthorizedVal[security.CapTransfer](ctx, s, spec, func(authCtx context.Context, _ gate.Authorized[security.CapTransfer], _ *xfrcore.Emitter) (LocalFsOpResult, error) {
		return xfrlocal.ExecuteLocalFsOp(authCtx, s.scopedFS, s.interaction, anchorDir, req, ovPol, perm, s.localFlavor)
	})
}
