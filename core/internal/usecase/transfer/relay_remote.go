package transfer

import (
	"cmp"
	"context"
	"slices"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/events"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/usecase/internal/remotecanon"
	"github.com/wentf9/xops-cli/core/internal/usecase/transfer/internal/xfrcore"
	"github.com/wentf9/xops-cli/core/internal/usecase/transfer/internal/xfrrelay"
	"github.com/wentf9/xops-cli/core/ports"
)

type (
	RelayRemoteTransferRequest = xfrrelay.RelayRemoteTransferRequest
	RelayRemoteTransferResult  = xfrrelay.RelayRemoteTransferResult
	CopyRemoteFileResult       = xfrrelay.CopyRemoteFileResult
)

type CopyRemoteFileRequest struct {
	CallBase
	SrcPath         pathalg.RemotePath
	DstPath         pathalg.RemotePath
	NoClobber       bool
	OverwritePolicy OverwritePolicy
	OverwritePrompt OverwritePromptFunc
	PreserveMode    bool
	PreserveTimes   bool
	ChunkSize       int64
	ExpectedAnchor  algebraic.Option[ports.RemoteFileAnchor]
}

func (s *Service) RelayRemoteTransfer(ctx context.Context, req RelayRemoteTransferRequest) (RelayRemoteTransferResult, error) {
	defer closeStream(req.OperationStream)
	if err := s.checkReadyCtx(ctx); err != nil {
		return RelayRemoteTransferResult{}, err
	}
	prep, err := xfrrelay.ValidateRelayRequest(s.privPorts(), s.mcpSandbox, req)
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
		Interaction:    s.interaction,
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
	srcLabel := prep.SrcNodeID
	if srcLabel == "" {
		srcLabel = prep.SrcHop.Endpoint().String()
	}
	dstLabel := prep.DstNodeID
	if dstLabel == "" {
		dstLabel = prep.DstHop.Endpoint().String()
	}
	err := s.withRelayRemoteFS(ctx, req, prep, func(opCtx context.Context, srcRFS, dstRFS ports.RemoteFSPort) error {
		srcList, e1 := remotecanon.ResolveCanonicalList(opCtx, srcRFS, []pathalg.RemotePath{req.SrcPath}, "", nil, sent)
		if e1 != nil {
			return xfrrelay.WrapRelaySourceErr(srcLabel, req.SrcPath, e1)
		}
		dstList, e2 := remotecanon.ResolveCanonicalList(opCtx, dstRFS, []pathalg.RemotePath{req.DstPath}, expandBase, nil, sent)
		if e2 != nil {
			return xfrrelay.WrapRelayDestErr(opCtx, dstRFS, dstLabel, req.DstPath, e2)
		}
		merged = append(srcList, dstList...)
		slices.Sort(merged)
		merged = slices.Compact(merged)
		return nil
	})
	if err != nil {
		return gate.CanonicalizeResult{}, err
	}
	var cp, rp []string
	if req.Recursive {
		rp = merged
	} else {
		cp = merged
	}
	canBind, err := mkBinding(cp, rp)
	return gate.CanonicalizeResult{Binding: canBind, Paths: cp, RecursivePaths: rp}, err
}

//xops:syncclosure
func (s *Service) withRelayRemoteFS(
	ctx context.Context,
	req RelayRemoteTransferRequest,
	prep xfrrelay.PreparedRelay,
	fn func(ctx context.Context, srcRFS, dstRFS ports.RemoteFSPort) error,
) error {
	return xfrrelay.WithRelayRemoteFS(ctx, s.pool, s.privPorts(), req, prep, fn)
}

func (s *Service) CopyRemoteFile(ctx context.Context, req CopyRemoteFileRequest) (CopyRemoteFileResult, error) {
	defer closeStream(req.OperationStream)
	hop, e1 := s.validateBaseCall(ctx, req.CallBase)
	cs, e2 := xfrcore.ResolveRelayChunkSize(req.ChunkSize)
	ovPol, e3 := s.resolveWriteOverwritePolicy(hop, req.OverwritePolicy, req.NoClobber, req.ExpectedAnchor.IsSome())
	renameSpec, e4 := ports.NewRemoteRenameSpec(ports.RemoteRenameSpecInput{ExpectedAnchor: req.ExpectedAnchor, NoClobber: xfrcore.EffectiveNoClobber(ovPol, req.NoClobber)})
	var pathErr error
	if !req.SrcPath.IsValid() || !req.DstPath.IsValid() {
		pathErr = domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "SrcPath/DstPath"))
	}
	if err := cmp.Or(e1, e2, e3, e4, pathErr); err != nil {
		return CopyRemoteFileResult{}, err
	}
	spec := authOpSpec{
		base: req.CallBase, targetHop: hop, tool: "sftp", action: "copy",
		paths: []pathalg.RemotePath{req.SrcPath, req.DstPath}, defaultRisk: security.RiskModerate,
		summary: "sftp copy " + req.SrcPath.String() + " -> " + req.DstPath.String(), canonicalize: true,
	}
	return runAuthorizedRemoteFS[security.CapFileMut](ctx, s, spec, func(
		opCtx context.Context,
		auth gate.Authorized[security.CapFileMut],
		rfs ports.RemoteFSPort,
		emitter *xfrcore.Emitter,
	) (CopyRemoteFileResult, error) {
		buildStage := func(dst pathalg.RemotePath) (pathalg.RemotePath, error) { return s.buildUploadStagePath(dst, false) }
		return xfrrelay.ExecuteCopyRemoteFile(opCtx, xfrrelay.CopyRemoteFileExecParams{
			StrictPaths: s.strictPaths(), Binding: auth.Binding(), SrcPath: req.SrcPath, DstPath: req.DstPath,
			PreserveMode: req.PreserveMode, PreserveTimes: req.PreserveTimes, ChunkSize: cs, RenameSpec: renameSpec,
			OverwritePolicy: ovPol, Interaction: s.interaction, OverwritePrompt: req.OverwritePrompt,
			OpID: auth.OperationID(), StartedAt: s.clock.Now().UTC().Round(0), BuildStagePath: buildStage,
		}, rfs, emitter)
	})
}
