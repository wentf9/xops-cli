package xfrrelay

import (
	"cmp"
	"context"
	"io/fs"
	"strconv"
	"strings"
	"time"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/events"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/usecase/internal/remotecanon"
	"github.com/wentf9/xops-cli/core/internal/usecase/transfer/internal/xfrcore"
	"github.com/wentf9/xops-cli/core/ports"
)

const defaultRemoteFilePerm fs.FileMode = 0o644

type RelayRemoteTransferRequest struct {
	SrcPlan         plan.SealedConnectionPlan
	SrcNodeID       string
	SrcPath         pathalg.RemotePath
	SrcPrivilege    xfrcore.PrivilegeOptions
	DstPlan         plan.SealedConnectionPlan
	DstNodeID       string
	DstPath         pathalg.RemotePath
	DstPrivilege    xfrcore.PrivilegeOptions
	Recursive       bool
	ExpandIntoDir   bool
	NoClobber       bool
	OverwritePolicy xfrcore.OverwritePolicy
	OverwritePrompt xfrcore.OverwritePromptFunc
	PreserveMode    bool
	PreserveTimes   bool
	SymlinkPolicy   pathalg.SymlinkPolicy
	ChunkSize       int64
	MaxFiles        int
	MaxTotalBytes   uint64
	ExpectedDigest  algebraic.Option[security.Digest]
	Risk            algebraic.Option[security.RiskLevel]
	Approver        ports.ApprovalPort
	OperationStream *events.OperationStream
}

type RelayRemoteTransferResult struct {
	SrcPath          pathalg.RemotePath
	DstPath          pathalg.RemotePath
	FilesTransferred int
	DirsCreated      int
	FilesSkipped     int
	BytesTransferred int64
	Digest           algebraic.Option[security.Digest]
	ModTimePreserved bool
}

type CopyRemoteFileResult struct {
	SrcPath          pathalg.RemotePath
	DstPath          pathalg.RemotePath
	Stat             ports.RemoteFileStat
	BytesCopied      int64
	Digest           security.Digest
	ModTimePreserved bool
	Skipped          bool
}

type PreparedRelay struct {
	SrcHop, DstHop       plan.HopSpec
	SrcNodeID, DstNodeID string
	SrcPriv, DstPriv     xfrcore.ResolvedTransferPrivilege
	ChunkSize            int64
	MaxFiles             int
	MaxBytes             uint64
	RenameSpec           ports.RemoteRenameSpec
	OverwritePolicy      xfrcore.OverwritePolicy
	SameHost             bool
	SharedHop            bool
}

func ValidateRelayRequest(pp xfrcore.PrivilegePorts, mcpSandbox bool, req RelayRemoteTransferRequest) (PreparedRelay, error) {
	srcHop, okS := req.SrcPlan.Target()
	dstHop, okD := req.DstPlan.Target()
	if !req.SrcPlan.IsValid() || !okS || !req.DstPlan.IsValid() || !okD || !req.SrcPath.IsValid() || !req.DstPath.IsValid() {
		return PreparedRelay{}, domi18n.EF(xfrcore.ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "SrcPlan/DstPlan/SrcPath/DstPath"))
	}
	if r, ok := req.Risk.Get(); ok && !r.IsValid() {
		return PreparedRelay{}, domi18n.EF(xfrcore.ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "RiskLevel"))
	}
	if dig, ok := req.ExpectedDigest.Get(); ok && !dig.IsValid() {
		return PreparedRelay{}, domi18n.EF(xfrcore.ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "ExpectedDigest"))
	}
	if !req.SymlinkPolicy.IsValid() || req.SymlinkPolicy != pathalg.SymlinkReject {
		return PreparedRelay{}, domi18n.WrapS(
			xfrcore.ErrSymlinkPolicyDenied,
			ports.ErrSymlinkRejected,
			domi18n.KeyUCTransferSymlinkPol,
			domi18n.Str("policy", req.SymlinkPolicy.String()),
			domi18n.BoundStr("path", req.SrcPath.String()),
		)
	}
	cs, e1 := xfrcore.ResolveRelayChunkSize(req.ChunkSize)
	maxFiles, maxBytes, e2 := xfrcore.ResolveRecursiveLimits(req.MaxFiles, req.MaxTotalBytes)
	srcPriv, e3 := xfrcore.ResolveTransferPrivilege(pp, req.SrcPrivilege)
	dstPriv, e4 := xfrcore.ResolveTransferPrivilege(pp, req.DstPrivilege)
	ovPol, e5 := xfrcore.ResolveOverwritePolicy(req.OverwritePolicy, req.NoClobber)
	if e5 == nil && mcpSandbox && ovPol == xfrcore.OverwriteUnset && !req.NoClobber {
		ovPol = xfrcore.OverwriteNoClobber
	}
	if e5 == nil && ovPol == xfrcore.OverwriteAsk && (srcHop.Transport().BatchMode() || dstHop.Transport().BatchMode()) {
		ovPol = xfrcore.OverwriteNoClobber
	}
	renameSpec, e6 := ports.NewRemoteRenameSpec(ports.RemoteRenameSpecInput{NoClobber: xfrcore.EffectiveNoClobber(ovPol, req.NoClobber)})
	if err := cmp.Or(e1, e2, e3, e4, e5, e6); err != nil {
		return PreparedRelay{}, err
	}
	return PreparedRelay{
		SrcHop:          srcHop,
		DstHop:          dstHop,
		SrcNodeID:       resolveRelayNodeID(req.SrcNodeID, srcHop),
		DstNodeID:       resolveRelayNodeID(req.DstNodeID, dstHop),
		SrcPriv:         srcPriv,
		DstPriv:         dstPriv,
		ChunkSize:       cs,
		MaxFiles:        maxFiles,
		MaxBytes:        maxBytes,
		RenameSpec:      renameSpec,
		OverwritePolicy: ovPol,
		SameHost:        req.SrcPlan.PlanDigest().Equal(req.DstPlan.PlanDigest()) || srcHop.Endpoint().Equal(dstHop.Endpoint()),
		SharedHop:       xfrcore.PlansShareIntermediateHop(req.SrcPlan, req.DstPlan),
	}, nil
}

func resolveRelayNodeID(explicit string, hop plan.HopSpec) string {
	if explicit != "" {
		return explicit
	}
	return hop.NodeID()
}

func BuildRelayGateReq(
	req RelayRemoteTransferRequest,
	prep PreparedRelay,
	strictPaths bool,
	canonFnFactory func(mkBinding func(cp, rp []string) (security.OperationBinding, error)) gate.CanonicalizeFunc,
) (gate.GateRequest[security.CapTransfer], error) {
	srcBind, e1 := plan.DeriveTargetPolicyBinding(prep.SrcNodeID, req.SrcPlan)
	dstBind, e2 := plan.DeriveTargetPolicyBinding(prep.DstNodeID, req.DstPlan)
	nodeIDs, e3 := plan.MergePolicySubjects(srcBind, dstBind)
	if err := cmp.Or(e1, e2, e3); err != nil {
		return algebraic.Zero[gate.GateRequest[security.CapTransfer]](), domi18n.WrapSentinel(xfrcore.ErrInvalidRequest, err)
	}
	planDig := xfrcore.DigestRelayPlans(req.SrcPlan, req.DstPlan)
	params := map[string]string{
		"src_node":        prep.SrcNodeID,
		"dst_node":        prep.DstNodeID,
		"src_plan_digest": req.SrcPlan.PlanDigest().String(),
		"dst_plan_digest": req.DstPlan.PlanDigest().String(),
		"recursive":       strconv.FormatBool(req.Recursive),
	}
	xfrcore.AppendPrivilegeBindingParams(params, "src_", req.SrcPrivilege)
	xfrcore.AppendPrivilegeBindingParams(params, "dst_", req.DstPrivilege)
	rawPaths := []string{req.SrcPath.String(), req.DstPath.String()}
	var cp, rp []string
	if req.Recursive {
		rp = rawPaths
	} else {
		cp = rawPaths
	}
	mkBinding := func(canPaths, recPaths []string) (security.OperationBinding, error) {
		return security.NewOperationBinding(security.OperationBindingSpec{
			Capability: security.CapabilityTransfer, Tool: "scp", Action: "relay",
			NodeIDs: nodeIDs, CanonicalPaths: canPaths, RecursivePaths: recPaths,
			PlanDigest: algebraic.Some(planDig), Parameters: params,
		})
	}
	binding, err := mkBinding(cp, rp)
	if err != nil {
		return algebraic.Zero[gate.GateRequest[security.CapTransfer]](), err
	}
	var canonFn gate.CanonicalizeFunc
	if strictPaths && canonFnFactory != nil {
		canonFn = canonFnFactory(mkBinding)
	}
	effRisk := security.RiskModerate.Join(req.Risk.OrElse(security.RiskSafe))
	if prep.SrcPriv.Active || prep.DstPriv.Active {
		effRisk = effRisk.Join(security.RiskDangerous)
	}
	return gate.NewGateRequest[security.CapTransfer](gate.GateRequestSpec[security.CapTransfer]{
		Binding: binding, Risk: effRisk,
		ScopeSummary: "scp relay " + prep.SrcNodeID + ":" + req.SrcPath.String() + " -> " + prep.DstNodeID + ":" + req.DstPath.String(),
		Paths:        cp, RecursivePaths: rp, Canonicalize: canonFn, Approver: req.Approver, OperationStream: req.OperationStream,
	})
}

type RelayExecDeps struct {
	StrictPaths    bool
	Interaction    ports.InteractionPort
	BuildStagePath func(finalDest pathalg.RemotePath) (pathalg.RemotePath, error)
}

func ExecuteRelayOnRFS(
	ctx context.Context,
	deps RelayExecDeps,
	req RelayRemoteTransferRequest,
	prep PreparedRelay,
	binding security.OperationBinding,
	transferID security.OperationID,
	startedAt time.Time,
	srcRFS, dstRFS ports.RemoteFSPort,
	emitter *xfrcore.Emitter,
) (RelayRemoteTransferResult, error) {
	sent := remotecanon.Sentinels{Invalid: xfrcore.ErrInvalidRequest, Symlink: xfrcore.ErrSymlinkPolicyDenied}
	srcLabel := relayTargetLabel(prep.SrcNodeID, prep.SrcHop)
	srcStat, err := srcRFS.Lstat(ctx, req.SrcPath)
	if err != nil {
		return RelayRemoteTransferResult{}, WrapRelaySourceErr(srcLabel, req.SrcPath, err)
	}
	if srcStat.IsSymlink() {
		return RelayRemoteTransferResult{}, domi18n.WrapS(
			xfrcore.ErrSymlinkPolicyDenied,
			ports.ErrSymlinkRejected,
			domi18n.KeyUCTransferSymlinkPol,
			domi18n.Str("policy", pathalg.SymlinkReject.String()),
			domi18n.BoundStr("path", req.SrcPath.String()),
		)
	}
	if srcStat.IsDir() {
		if !req.Recursive {
			return RelayRemoteTransferResult{}, domi18n.EF(
				ports.ErrRemoteIsDir,
				domi18n.KeyCommonPathForbidden,
				domi18n.BoundStr("path", req.SrcPath.String()),
				domi18n.Msg("reason", domi18n.NewMessage(domi18n.KeyUCTransferReasonRecursiveReq)),
			)
		}
		return relayRemoteDirectory(ctx, deps, req, prep, binding, transferID, startedAt, srcStat, srcRFS, dstRFS, emitter, sent)
	}
	if !srcStat.IsRegular() {
		return RelayRemoteTransferResult{}, domi18n.EF(
			ports.ErrNotRegularFile,
			domi18n.KeyCommonPathForbidden,
			domi18n.BoundStr("path", req.SrcPath.String()),
			domi18n.Msg("reason", domi18n.NewMessage(domi18n.KeyUCTransferReasonNotRegular)),
		)
	}
	return relayRemoteSingleFile(ctx, deps, req, prep, binding, transferID, startedAt, srcStat, srcRFS, dstRFS, emitter, sent)
}

func relayRemoteSingleFile(
	ctx context.Context,
	deps RelayExecDeps,
	req RelayRemoteTransferRequest,
	prep PreparedRelay,
	binding security.OperationBinding,
	transferID security.OperationID,
	startedAt time.Time,
	srcStat ports.RemoteFileStat,
	srcRFS, dstRFS ports.RemoteFSPort,
	emitter *xfrcore.Emitter,
	sent remotecanon.Sentinels,
) (RelayRemoteTransferResult, error) {
	srcLabel := relayTargetLabel(prep.SrcNodeID, prep.SrcHop)
	dstLabel := relayTargetLabel(prep.DstNodeID, prep.DstHop)
	srcBase := ""
	if b, ok := req.SrcPath.Base(); ok {
		srcBase = b.String()
	}
	finalDst, err := remotecanon.ResolveUploadTarget(ctx, dstRFS, req.DstPath, srcBase, req.ExpandIntoDir, false, false, xfrcore.ErrInvalidRequest)
	if err != nil {
		return RelayRemoteTransferResult{}, WrapRelayDestErr(ctx, dstRFS, dstLabel, req.DstPath, err)
	}
	if err := remotecanon.VerifyPathAuthorized(ctx, deps.StrictPaths, srcRFS, binding, req.SrcPath, sent); err != nil {
		return RelayRemoteTransferResult{}, WrapRelaySourceErr(srcLabel, req.SrcPath, err)
	}
	if err := remotecanon.VerifyPathAuthorized(ctx, deps.StrictPaths, dstRFS, binding, finalDst, sent); err != nil {
		return RelayRemoteTransferResult{}, WrapRelayDestErr(ctx, dstRFS, dstLabel, finalDst, err)
	}
	if prep.SameHost {
		if err := CheckSameHostSelfCopy(ctx, srcRFS, dstRFS, req.SrcPath, finalDst, srcStat, sent); err != nil {
			return RelayRemoteTransferResult{}, err
		}
	}
	if ok, oErr := checkRelaySingleOverwrite(ctx, dstRFS, finalDst, prep.OverwritePolicy, deps.Interaction, req.OverwritePrompt); oErr != nil {
		return RelayRemoteTransferResult{}, WrapRelayDestErr(ctx, dstRFS, dstLabel, finalDst, oErr)
	} else if !ok {
		return RelayRemoteTransferResult{SrcPath: req.SrcPath, DstPath: finalDst, FilesSkipped: 1}, nil
	}
	stagePath, err := deps.BuildStagePath(finalDst)
	if err != nil {
		return RelayRemoteTransferResult{}, WrapRelayDestErr(ctx, dstRFS, dstLabel, finalDst, err)
	}
	perm := defaultRemoteFilePerm
	if req.PreserveMode && srcStat.Perm() != 0 {
		perm = srcStat.Perm()
	}
	dig, preserved, err := xfrcore.StreamRemoteToRemoteFile(ctx, srcRFS, dstRFS, emitter, xfrcore.RelayFileStreamParams{
		SrcPath: req.SrcPath, DstPath: finalDst, StagePath: stagePath, Size: srcStat.Size(), ChunkSize: prep.ChunkSize,
		Perm: perm, ApplyPerm: req.PreserveMode, PreserveTimes: req.PreserveTimes, ModTime: srcStat.ModTime(),
		RenameSpec: prep.RenameSpec, ExpectedDigest: req.ExpectedDigest, TransferID: transferID, StartedAt: startedAt,
		WrapSrcErr: func(e error) error { return WrapRelaySourceErr(srcLabel, req.SrcPath, e) },
		WrapDstErr: func(e error) error { return WrapRelayDestErr(ctx, dstRFS, dstLabel, finalDst, e) },
	})
	if err != nil {
		return RelayRemoteTransferResult{}, err
	}
	return RelayRemoteTransferResult{
		SrcPath: req.SrcPath, DstPath: finalDst, FilesTransferred: 1, BytesTransferred: srcStat.Size(),
		Digest: algebraic.Some(dig), ModTimePreserved: preserved,
	}, nil
}

func relayRemoteDirectory(
	ctx context.Context,
	deps RelayExecDeps,
	req RelayRemoteTransferRequest,
	prep PreparedRelay,
	binding security.OperationBinding,
	transferID security.OperationID,
	startedAt time.Time,
	srcStat ports.RemoteFileStat,
	srcRFS, dstRFS ports.RemoteFSPort,
	emitter *xfrcore.Emitter,
	sent remotecanon.Sentinels,
) (RelayRemoteTransferResult, error) {
	srcLabel := relayTargetLabel(prep.SrcNodeID, prep.SrcHop)
	dstLabel := relayTargetLabel(prep.DstNodeID, prep.DstHop)
	srcBase := ""
	if b, ok := req.SrcPath.Base(); ok {
		srcBase = b.String()
	}
	rootDst, err := remotecanon.ResolveUploadTarget(ctx, dstRFS, req.DstPath, srcBase, req.ExpandIntoDir, false, true, xfrcore.ErrInvalidRequest)
	if err != nil {
		return RelayRemoteTransferResult{}, WrapRelayDestErr(ctx, dstRFS, dstLabel, req.DstPath, err)
	}
	if prep.SameHost {
		if err := checkRelayDirOverlap(ctx, srcRFS, dstRFS, req.SrcPath, rootDst, sent); err != nil {
			return RelayRemoteTransferResult{}, err
		}
	}
	if err := remotecanon.VerifyPathAuthorized(ctx, deps.StrictPaths, srcRFS, binding, req.SrcPath, sent); err != nil {
		return RelayRemoteTransferResult{}, WrapRelaySourceErr(srcLabel, req.SrcPath, err)
	}
	if err := remotecanon.VerifyPathAuthorized(ctx, deps.StrictPaths, dstRFS, binding, rootDst, sent); err != nil {
		return RelayRemoteTransferResult{}, WrapRelayDestErr(ctx, dstRFS, dstLabel, rootDst, err)
	}
	if err := checkRelayDirNoClobber(ctx, dstRFS, rootDst, xfrcore.EffectiveNoClobber(prep.OverwritePolicy, req.NoClobber)); err != nil {
		return RelayRemoteTransferResult{}, WrapRelayDestErr(ctx, dstRFS, dstLabel, rootDst, err)
	}
	treePlan := &xfrcore.RelayTreePlan{MaxFiles: prep.MaxFiles, MaxBytes: prep.MaxBytes}
	if err := xfrcore.WalkRemoteSourceTree(ctx, srcRFS, req.SrcPath, srcStat, rootDst, req.PreserveMode, treePlan); err != nil {
		return RelayRemoteTransferResult{}, WrapRelaySourceErr(srcLabel, req.SrcPath, err)
	}
	return commitRelayDirectoryPlan(ctx, deps, req, prep, binding, transferID, startedAt, rootDst, treePlan, srcRFS, dstRFS, emitter, sent)
}

func commitRelayDirectoryPlan(
	ctx context.Context,
	deps RelayExecDeps,
	req RelayRemoteTransferRequest,
	prep PreparedRelay,
	binding security.OperationBinding,
	transferID security.OperationID,
	startedAt time.Time,
	rootDst pathalg.RemotePath,
	pl *xfrcore.RelayTreePlan,
	srcRFS, dstRFS ports.RemoteFSPort,
	emitter *xfrcore.Emitter,
	sent remotecanon.Sentinels,
) (RelayRemoteTransferResult, error) {
	skipped, err := filterRelayOverwriteConflicts(ctx, deps, binding, srcRFS, dstRFS, pl, prep.OverwritePolicy, req.OverwritePrompt, sent)
	if err != nil {
		return RelayRemoteTransferResult{}, err
	}
	out := RelayRemoteTransferResult{SrcPath: req.SrcPath, DstPath: rootDst, FilesSkipped: skipped}
	dstLabel := relayTargetLabel(prep.DstNodeID, prep.DstHop)
	if err := commitRelayDirs(ctx, deps, binding, dstLabel, pl.Dirs, dstRFS, sent, &out); err != nil {
		return out, err
	}
	if err := commitRelayFiles(ctx, deps, req, prep, binding, transferID, startedAt, pl.Files, srcRFS, dstRFS, emitter, sent, &out); err != nil {
		return out, err
	}
	if req.PreserveTimes {
		if err := xfrcore.ApplyDirTimesOrdered(pl.Dirs, func(a, b xfrcore.PlannedRelayDir) int {
			return cmp.Or(cmp.Compare(strings.Count(b.Dst.String(), "/"), strings.Count(a.Dst.String(), "/")), a.Dst.Compare(b.Dst))
		}, func(d xfrcore.PlannedRelayDir) time.Time { return d.ModTime }, func(d xfrcore.PlannedRelayDir, mt time.Time) error {
			return dstRFS.Chtimes(ctx, d.Dst, mt, mt)
		}, &out.ModTimePreserved); err != nil {
			return out, err
		}
	}
	return out, nil
}

func commitRelayDirs(
	ctx context.Context,
	deps RelayExecDeps,
	binding security.OperationBinding,
	dstLabel string,
	dirs []xfrcore.PlannedRelayDir,
	dstRFS ports.RemoteFSPort,
	sent remotecanon.Sentinels,
	out *RelayRemoteTransferResult,
) error {
	for _, d := range dirs {
		if err := remotecanon.VerifyPathAuthorized(ctx, deps.StrictPaths, dstRFS, binding, d.Dst, sent); err != nil {
			return WrapRelayDestErr(ctx, dstRFS, dstLabel, d.Dst, err)
		}
		if err := dstRFS.MkdirAll(ctx, d.Dst, d.Perm); err != nil {
			return WrapRelayDestErr(ctx, dstRFS, dstLabel, d.Dst, err)
		}
		out.DirsCreated++
	}
	return nil
}

func commitRelayFiles(
	ctx context.Context,
	deps RelayExecDeps,
	req RelayRemoteTransferRequest,
	prep PreparedRelay,
	binding security.OperationBinding,
	transferID security.OperationID,
	startedAt time.Time,
	files []xfrcore.PlannedRelayFile,
	srcRFS, dstRFS ports.RemoteFSPort,
	emitter *xfrcore.Emitter,
	sent remotecanon.Sentinels,
	out *RelayRemoteTransferResult,
) error {
	srcLabel := relayTargetLabel(prep.SrcNodeID, prep.SrcHop)
	dstLabel := relayTargetLabel(prep.DstNodeID, prep.DstHop)
	for _, f := range files {
		if err := remotecanon.VerifyPathAuthorized(ctx, deps.StrictPaths, srcRFS, binding, f.Src, sent); err != nil {
			return WrapRelaySourceErr(srcLabel, f.Src, err)
		}
		if err := remotecanon.VerifyPathAuthorized(ctx, deps.StrictPaths, dstRFS, binding, f.Dst, sent); err != nil {
			return WrapRelayDestErr(ctx, dstRFS, dstLabel, f.Dst, err)
		}
		stagePath, err := deps.BuildStagePath(f.Dst)
		if err != nil {
			return WrapRelayDestErr(ctx, dstRFS, dstLabel, f.Dst, err)
		}
		_, preserved, err := xfrcore.StreamRemoteToRemoteFile(ctx, srcRFS, dstRFS, emitter, xfrcore.RelayFileStreamParams{
			SrcPath: f.Src, DstPath: f.Dst, StagePath: stagePath, Size: f.Size, ChunkSize: prep.ChunkSize,
			Perm: f.Perm, ApplyPerm: req.PreserveMode, PreserveTimes: req.PreserveTimes, ModTime: f.ModTime,
			RenameSpec: prep.RenameSpec, TransferID: transferID, StartedAt: startedAt,
			WrapSrcErr: func(e error) error { return WrapRelaySourceErr(srcLabel, f.Src, e) },
			WrapDstErr: func(e error) error { return WrapRelayDestErr(ctx, dstRFS, dstLabel, f.Dst, e) },
		})
		if err != nil {
			return err
		}
		out.FilesTransferred++
		out.BytesTransferred += f.Size
		out.ModTimePreserved = out.ModTimePreserved || preserved
	}
	return nil
}

func ExecuteCopyRemoteFile(
	ctx context.Context,
	p CopyRemoteFileExecParams,
	rfs ports.RemoteFSPort,
	emitter *xfrcore.Emitter,
) (CopyRemoteFileResult, error) {
	sent := remotecanon.Sentinels{Invalid: xfrcore.ErrInvalidRequest, Symlink: xfrcore.ErrSymlinkPolicyDenied}
	if err := remotecanon.VerifyPathAuthorized(ctx, p.StrictPaths, rfs, p.Binding, p.SrcPath, sent); err != nil {
		return CopyRemoteFileResult{}, err
	}
	if err := remotecanon.VerifyPathAuthorized(ctx, p.StrictPaths, rfs, p.Binding, p.DstPath, sent); err != nil {
		return CopyRemoteFileResult{}, err
	}
	srcStat, err := rfs.Lstat(ctx, p.SrcPath)
	if err != nil {
		return CopyRemoteFileResult{}, err
	}
	if !srcStat.IsRegular() {
		return CopyRemoteFileResult{}, classifyNonRegularCopySrc(srcStat)
	}
	if err := CheckSameHostSelfCopy(ctx, rfs, rfs, p.SrcPath, p.DstPath, srcStat, sent); err != nil {
		return CopyRemoteFileResult{}, err
	}
	if ok, oErr := checkRelaySingleOverwrite(ctx, rfs, p.DstPath, p.OverwritePolicy, p.Interaction, p.OverwritePrompt); oErr != nil {
		return CopyRemoteFileResult{}, oErr
	} else if !ok {
		return CopyRemoteFileResult{SrcPath: p.SrcPath, DstPath: p.DstPath, Skipped: true}, nil
	}
	stagePath, err := p.BuildStagePath(p.DstPath)
	if err != nil {
		return CopyRemoteFileResult{}, err
	}
	perm := defaultRemoteFilePerm
	if p.PreserveMode && srcStat.Perm() != 0 {
		perm = srcStat.Perm()
	}
	dig, preserved, err := xfrcore.StreamRemoteToRemoteFile(ctx, rfs, rfs, emitter, xfrcore.RelayFileStreamParams{
		SrcPath: p.SrcPath, DstPath: p.DstPath, StagePath: stagePath, Size: srcStat.Size(), ChunkSize: p.ChunkSize,
		Perm: perm, ApplyPerm: p.PreserveMode, PreserveTimes: p.PreserveTimes, ModTime: srcStat.ModTime(),
		RenameSpec: p.RenameSpec, TransferID: p.OpID, StartedAt: p.StartedAt,
	})
	if err != nil {
		return CopyRemoteFileResult{}, err
	}
	afterStat, err := rfs.Stat(ctx, p.DstPath)
	if err != nil {
		return CopyRemoteFileResult{}, err
	}
	return CopyRemoteFileResult{
		SrcPath: p.SrcPath, DstPath: p.DstPath, Stat: afterStat,
		BytesCopied: srcStat.Size(), Digest: dig, ModTimePreserved: preserved,
	}, nil
}

func classifyNonRegularCopySrc(st ports.RemoteFileStat) error {
	if st.IsDir() {
		return ports.ErrRemoteIsDir
	}
	if st.IsSymlink() {
		return ports.ErrSymlinkRejected
	}
	return ports.ErrNotRegularFile
}
