package transfer

import (
	"context"
	"errors"
	"slices"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/events"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/pool"
	"github.com/wentf9/xops-cli/core/internal/usecase/transfer/internal/xfrcore"
	"github.com/wentf9/xops-cli/core/internal/usecase/transfer/internal/xfrrelay"
	"github.com/wentf9/xops-cli/core/internal/usecase/transfer/remotecanon"
	"github.com/wentf9/xops-cli/core/ports"
)

// RelayRemoteTransferRequest / RelayRemoteTransferResult / CopyRemoteFileResult 重导出远端直转与拷贝 DTO。
type (
	RelayRemoteTransferRequest = xfrrelay.RelayRemoteTransferRequest
	RelayRemoteTransferResult  = xfrrelay.RelayRemoteTransferResult
	CopyRemoteFileResult       = xfrrelay.CopyRemoteFileResult
)

// CopyRemoteFileRequest 描述同主机远端到远端流式文件拷贝（sftpshell cp）的强类型输入（ADR-020）。
type CopyRemoteFileRequest struct {
	CallBase
	SrcPath        pathalg.RemotePath
	DstPath        pathalg.RemotePath
	NoClobber      bool
	PreserveMode   bool
	PreserveTimes  bool
	ChunkSize      int64
	ExpectedAnchor algebraic.Option[ports.RemoteFileAnchor]
}

// RelayRemoteTransfer 经 pool.WithMultiLease 执行零本地临时文件的远端到远端纯内存流式直转（ADR-020）：
//   - 双端 Round-2 规范化与双计划 OperationBinding；
//   - 同主机同 (dev,ino) 自拷贝与递归子树重叠（dst 位于 src/ 内）严格 fail-closed 拒载；
//   - 有界内存滑窗（64–256 KiB）+ SHA-256 端到端校验 + 确定性嵌套提权（src 外包 dst）；
//   - 共享中间跳板触发容量上限时返回明确 MaxConnsPerHop 提示。
func (s *Service) RelayRemoteTransfer(ctx context.Context, req RelayRemoteTransferRequest) (RelayRemoteTransferResult, error) {
	defer closeStream(req.OperationStream)
	if err := s.checkReadyCtx(ctx); err != nil {
		return RelayRemoteTransferResult{}, err
	}
	prep, err := xfrrelay.ValidateRelayRequest(s.privPorts(), req)
	if err != nil {
		return RelayRemoteTransferResult{}, err
	}
	gateReq, err := xfrrelay.BuildRelayGateReq(req, prep, s.strictPaths(), func(mkBinding func(cp, rp []string) (security.OperationBinding, error)) gate.CanonicalizeFunc {
		return func(c context.Context) (gate.CanonicalizeResult, error) {
			return s.canonicalizeRelay(c, req, prep, mkBinding)
		}
	})
	if err != nil {
		return RelayRemoteTransferResult{}, err
	}
	var out RelayRemoteTransferResult
	var emitter *xfrcore.Emitter
	startedAt, entered := s.clock.Now().UTC().Round(0), false
	finalErr := gate.ErrOperationPanicked
	defer func() {
		if entered {
			emitter.EmitCompleted(ctx, startedAt, finalErr)
		}
	}()
	deps := xfrrelay.RelayExecDeps{
		StrictPaths:    s.strictPaths(),
		BuildStagePath: func(dst pathalg.RemotePath) (pathalg.RemotePath, error) { return s.buildUploadStagePath(dst, false) },
	}
	finalErr = gate.WithAuthorized[security.CapTransfer](ctx, s.gate, gateReq, func(authCtx context.Context, auth gate.Authorized[security.CapTransfer]) error {
		entered, startedAt = true, s.clock.Now().UTC().Round(0)
		emitter = xfrcore.NewEmitter(req.OperationStream, s.clock, auth.TraceID(), auth.OperationID(), security.CapabilityTransfer, prep.DstNodeID)
		emitter.EmitBuilt(authCtx, func(m events.EventMeta) (events.Event, error) {
			return events.NewOperationStartedEvent(events.OperationStartedSpec{Meta: m, Capability: security.CapabilityTransfer, Tool: "scp", Action: "relay", Summary: gateReq.ScopeSummary()})
		})
		return s.withRelayRemoteFS(authCtx, req, prep, func(opCtx context.Context, srcRFS, dstRFS ports.RemoteFSPort) error {
			var rErr error
			out, rErr = xfrrelay.ExecuteRelayOnRFS(opCtx, deps, req, prep, auth.Binding(), auth.OperationID(), startedAt, srcRFS, dstRFS, emitter)
			return rErr
		})
	})
	return out, finalErr
}

func (s *Service) canonicalizeRelay(
	ctx context.Context,
	req RelayRemoteTransferRequest,
	prep xfrrelay.PreparedRelay,
	mkBinding func(cp, rp []string) (security.OperationBinding, error),
) (gate.CanonicalizeResult, error) {
	sent := canonSentinels()
	expandBase := ""
	if req.ExpandIntoDir {
		if b, ok := req.SrcPath.Base(); ok {
			expandBase = b.String()
		}
	}
	var merged []string
	err := s.withRelayRemoteFS(ctx, req, prep, func(opCtx context.Context, srcRFS, dstRFS ports.RemoteFSPort) error {
		srcList, e1 := remotecanon.ResolveCanonicalList(opCtx, srcRFS, []pathalg.RemotePath{req.SrcPath}, "", nil, sent)
		if e1 != nil {
			return e1
		}
		dstList, e2 := remotecanon.ResolveCanonicalList(opCtx, dstRFS, []pathalg.RemotePath{req.DstPath}, expandBase, nil, sent)
		if e2 != nil {
			return e2
		}
		merged = append(srcList, dstList...)
		slices.Sort(merged)
		merged = slices.Compact(merged)
		return nil
	})
	if err != nil {
		return gate.CanonicalizeResult{}, err
	}
	cp := xfrcore.PickIf(req.Recursive, nil, merged)
	rp := xfrcore.PickIf(req.Recursive, merged, nil)
	canBind, err := mkBinding(cp, rp)
	return gate.CanonicalizeResult{Binding: canBind, Paths: cp, RecursivePaths: rp}, err
}

// withRelayRemoteFS 先在池租约外按确定性嵌套序（src 外包 dst）借用提权口令，再经 WithMultiLease 打开双端 RemoteFSPort。
//
//xops:syncclosure
func (s *Service) withRelayRemoteFS(
	ctx context.Context,
	req RelayRemoteTransferRequest,
	prep xfrrelay.PreparedRelay,
	fn func(ctx context.Context, srcRFS, dstRFS ports.RemoteFSPort) error,
) error {
	pp := s.privPorts()
	return xfrcore.WithTransferPrivilegePassword(ctx, pp, prep.SrcPriv, prep.SrcNodeID, func(srcPass *secret.SecretBox) error {
		return xfrcore.WithTransferPrivilegePassword(ctx, pp, prep.DstPriv, prep.DstNodeID, func(dstPass *secret.SecretBox) error {
			plans := []plan.SealedConnectionPlan{req.SrcPlan, req.DstPlan}
			err := s.pool.WithMultiLease(ctx, plans, func(leaseCtx context.Context, leases []*pool.Lease) error {
				return xfrcore.OpenRemoteFSOnLease(leaseCtx, s.privRemoteFS, leases[0], prep.SrcPriv, srcPass, func(sCtx context.Context, srcRFS ports.RemoteFSPort) error {
					return xfrcore.OpenRemoteFSOnLease(sCtx, s.privRemoteFS, leases[1], prep.DstPriv, dstPass, func(dCtx context.Context, dstRFS ports.RemoteFSPort) error {
						return fn(dCtx, srcRFS, dstRFS)
					})
				})
			})
			if err != nil && prep.SharedHop && errors.Is(err, pool.ErrPoolCapacityExceeded) {
				return domi18n.WrapS(pool.ErrPoolCapacityExceeded, err, domi18n.KeyUCTransferRelayHopCapacity)
			}
			return err
		})
	})
}

// CopyRemoteFile 在单条连接租约内执行同主机远端文件流式拷贝（sftpshell cp）：
// 校验源为常规文件、拒绝同路径或同 (dev,ino) 自拷贝，采用暂存流式泵送 + SHA-256 校验 + FSTAT 锚定原子替换。
func (s *Service) CopyRemoteFile(ctx context.Context, req CopyRemoteFileRequest) (CopyRemoteFileResult, error) {
	defer closeStream(req.OperationStream)
	hop, e1 := s.validateBaseCall(ctx, req.CallBase)
	cs, e2 := xfrcore.ResolveRelayChunkSize(req.ChunkSize)
	renameSpec, e3 := ports.NewRemoteRenameSpec(ports.RemoteRenameSpecInput{ExpectedAnchor: req.ExpectedAnchor, NoClobber: req.NoClobber})
	pathErr := xfrcore.PickIf[error](req.SrcPath.IsValid() && req.DstPath.IsValid(), nil, domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "SrcPath/DstPath")))
	if err := xfrcore.FirstErr(e1, e2, e3, pathErr); err != nil {
		return CopyRemoteFileResult{}, err
	}
	spec := authOpSpec{
		base: req.CallBase, targetHop: hop, tool: "sftp", action: "copy",
		paths: []pathalg.RemotePath{req.SrcPath, req.DstPath}, defaultRisk: security.RiskModerate,
		summary: "sftp copy " + req.SrcPath.String() + " -> " + req.DstPath.String(), canonicalize: true,
	}
	return runAuthorizedRemoteFS[security.CapFileMut](ctx, s, spec, func(opCtx context.Context, auth gate.Authorized[security.CapFileMut], rfs ports.RemoteFSPort, emitter *xfrcore.Emitter) (CopyRemoteFileResult, error) {
		buildStage := func(dst pathalg.RemotePath) (pathalg.RemotePath, error) { return s.buildUploadStagePath(dst, false) }
		return xfrrelay.ExecuteCopyRemoteFile(opCtx, s.strictPaths(), auth.Binding(), req.SrcPath, req.DstPath, req.PreserveMode, req.PreserveTimes, cs, renameSpec, auth.OperationID(), s.clock.Now().UTC().Round(0), buildStage, rfs, emitter)
	})
}
