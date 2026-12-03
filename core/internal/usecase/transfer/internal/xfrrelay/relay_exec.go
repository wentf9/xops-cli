package xfrrelay

import (
	"cmp"
	"context"
	"errors"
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
	"github.com/wentf9/xops-cli/core/internal/usecase/transfer/internal/xfrcore"
	"github.com/wentf9/xops-cli/core/internal/usecase/transfer/remotecanon"
	"github.com/wentf9/xops-cli/core/ports"
)

const defaultRemoteFilePerm fs.FileMode = 0o644

// RelayRemoteTransferRequest 描述远端到远端纯内存流式直转（scp src_host:p1 dst_host:p2）的强类型输入（ADR-020）。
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
	PreserveMode    bool
	PreserveTimes   bool
	SymlinkPolicy   pathalg.SymlinkPolicy
	ChunkSize       int64
	MaxFiles        int
	MaxTotalBytes   uint64
	ExpectedDigest  algebraic.Option[security.Digest]
	Risk            algebraic.Option[security.RiskLevel]
	Approval        algebraic.Option[gate.ApprovalSubmission]
	OperationStream *events.OperationStream
}

// RelayRemoteTransferResult 描述远端到远端流式直转的汇总结果。
type RelayRemoteTransferResult struct {
	SrcPath          pathalg.RemotePath
	DstPath          pathalg.RemotePath
	FilesTransferred int
	DirsCreated      int
	BytesTransferred int64
	Digest           algebraic.Option[security.Digest]
	ModTimePreserved bool
}

// CopyRemoteFileResult 描述同主机远端文件拷贝的原子提交结果。
type CopyRemoteFileResult struct {
	SrcPath          pathalg.RemotePath
	DstPath          pathalg.RemotePath
	Stat             ports.RemoteFileStat
	BytesCopied      int64
	Digest           security.Digest
	ModTimePreserved bool
}

// PreparedRelay 保存校验后的远端直转规划快照。
type PreparedRelay struct {
	SrcHop, DstHop       plan.HopSpec
	SrcNodeID, DstNodeID string
	SrcPriv, DstPriv     xfrcore.ResolvedTransferPrivilege
	ChunkSize            int64
	MaxFiles             int
	MaxBytes             uint64
	RenameSpec           ports.RemoteRenameSpec
	SameHost             bool
	SharedHop            bool
}

// ValidateRelayRequest 校验双端连接计划、路径、软链策略、块大小与双端提权选项。
func ValidateRelayRequest(pp xfrcore.PrivilegePorts, req RelayRemoteTransferRequest) (PreparedRelay, error) {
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
	if req.Recursive && req.SymlinkPolicy.IsValid() && req.SymlinkPolicy != pathalg.SymlinkReject {
		return PreparedRelay{}, domi18n.WrapS(xfrcore.ErrSymlinkPolicyDenied, ports.ErrSymlinkRejected, domi18n.KeyUCTransferSymlinkPol, domi18n.Str("policy", req.SymlinkPolicy.String()), domi18n.BoundStr("path", req.SrcPath.String()))
	}
	cs, e1 := xfrcore.ResolveRelayChunkSize(req.ChunkSize)
	maxFiles, maxBytes, e2 := xfrcore.ResolveRecursiveLimits(req.MaxFiles, req.MaxTotalBytes)
	srcPriv, e3 := xfrcore.ResolveTransferPrivilege(pp, req.SrcPrivilege)
	dstPriv, e4 := xfrcore.ResolveTransferPrivilege(pp, req.DstPrivilege)
	renameSpec, e5 := ports.NewRemoteRenameSpec(ports.RemoteRenameSpecInput{NoClobber: req.NoClobber})
	if err := xfrcore.FirstErr(e1, e2, e3, e4, e5); err != nil {
		return PreparedRelay{}, err
	}
	return PreparedRelay{
		SrcHop: srcHop, DstHop: dstHop,
		SrcNodeID: xfrcore.PickIf(req.SrcNodeID != "", req.SrcNodeID, srcHop.NodeID()),
		DstNodeID: xfrcore.PickIf(req.DstNodeID != "", req.DstNodeID, dstHop.NodeID()),
		SrcPriv:   srcPriv, DstPriv: dstPriv, ChunkSize: cs, MaxFiles: maxFiles, MaxBytes: maxBytes, RenameSpec: renameSpec,
		SameHost:  req.SrcPlan.PlanDigest().Equal(req.DstPlan.PlanDigest()) || srcHop.Endpoint().Equal(dstHop.Endpoint()),
		SharedHop: xfrcore.PlansShareIntermediateHop(req.SrcPlan, req.DstPlan),
	}, nil
}

// BuildRelayGateReq 构造双端计划 OperationBinding 与可选双端 Round-2 规范化门控请求。
func BuildRelayGateReq(
	req RelayRemoteTransferRequest,
	prep PreparedRelay,
	strictPaths bool,
	canonFnFactory func(mkBinding func(cp, rp []string) (security.OperationBinding, error)) gate.CanonicalizeFunc,
) (gate.GateRequest[security.CapTransfer], error) {
	srcBind, e1 := plan.DeriveTargetPolicyBinding(prep.SrcNodeID, req.SrcPlan)
	dstBind, e2 := plan.DeriveTargetPolicyBinding(prep.DstNodeID, req.DstPlan)
	nodeIDs, e3 := plan.MergePolicySubjects(srcBind, dstBind)
	if err := xfrcore.FirstErr(e1, e2, e3); err != nil {
		return xfrcore.ZeroVal[gate.GateRequest[security.CapTransfer]](), domi18n.WrapSentinel(xfrcore.ErrInvalidRequest, err)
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
	cp := xfrcore.PickIf(req.Recursive, nil, rawPaths)
	rp := xfrcore.PickIf(req.Recursive, rawPaths, nil)
	mkBinding := func(canPaths, recPaths []string) (security.OperationBinding, error) {
		return security.NewOperationBinding(security.OperationBindingSpec{
			Capability: security.CapabilityTransfer, Tool: "scp", Action: "relay",
			NodeIDs: nodeIDs, CanonicalPaths: canPaths, RecursivePaths: recPaths,
			PlanDigest: algebraic.Some(planDig), Parameters: params,
		})
	}
	binding, err := mkBinding(cp, rp)
	if err != nil {
		return xfrcore.ZeroVal[gate.GateRequest[security.CapTransfer]](), err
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
		Paths:        cp, RecursivePaths: rp, Canonicalize: canonFn, Approval: req.Approval, OperationStream: req.OperationStream,
	})
}

// RelayExecDeps 封装远端直转执行期所需的纯回调依赖。
type RelayExecDeps struct {
	StrictPaths    bool
	BuildStagePath func(finalDest pathalg.RemotePath) (pathalg.RemotePath, error)
}

// ExecuteRelayOnRFS 在双端已借用 RemoteFSPort 上执行单文件或两阶段递归目录流式直转（0 本地临时文件）。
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
	srcStat, err := srcRFS.Lstat(ctx, req.SrcPath)
	if err != nil {
		return RelayRemoteTransferResult{}, err
	}
	if srcStat.IsSymlink() {
		return RelayRemoteTransferResult{}, domi18n.WrapS(xfrcore.ErrSymlinkPolicyDenied, ports.ErrSymlinkRejected, domi18n.KeyUCTransferSymlinkPol, domi18n.Str("policy", pathalg.SymlinkReject.String()), domi18n.BoundStr("path", req.SrcPath.String()))
	}
	if srcStat.IsDir() {
		if !req.Recursive {
			return RelayRemoteTransferResult{}, domi18n.EF(ports.ErrRemoteIsDir, domi18n.KeyCommonPathForbidden, domi18n.BoundStr("path", req.SrcPath.String()), domi18n.Msg("reason", domi18n.NewMessage(domi18n.KeyUCTransferReasonRecursiveReq)))
		}
		return relayRemoteDirectory(ctx, deps, req, prep, binding, transferID, startedAt, srcStat, srcRFS, dstRFS, emitter, sent)
	}
	if !srcStat.IsRegular() {
		return RelayRemoteTransferResult{}, domi18n.EF(ports.ErrNotRegularFile, domi18n.KeyCommonPathForbidden, domi18n.BoundStr("path", req.SrcPath.String()), domi18n.Msg("reason", domi18n.NewMessage(domi18n.KeyUCTransferReasonNotRegular)))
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
	srcBase := ""
	if b, ok := req.SrcPath.Base(); ok {
		srcBase = b.String()
	}
	finalDst, err := remotecanon.ResolveUploadTarget(ctx, dstRFS, req.DstPath, srcBase, req.ExpandIntoDir, req.NoClobber, false, xfrcore.ErrInvalidRequest)
	if err == nil {
		err = remotecanon.VerifyPathAuthorized(ctx, deps.StrictPaths, srcRFS, binding, req.SrcPath, sent)
	}
	if err == nil {
		err = remotecanon.VerifyPathAuthorized(ctx, deps.StrictPaths, dstRFS, binding, finalDst, sent)
	}
	if err == nil && prep.SameHost {
		err = CheckSameHostSelfCopy(ctx, srcRFS, dstRFS, req.SrcPath, finalDst, srcStat, sent)
	}
	if err != nil {
		return RelayRemoteTransferResult{}, err
	}
	stagePath, err := deps.BuildStagePath(finalDst)
	if err != nil {
		return RelayRemoteTransferResult{}, err
	}
	perm := xfrcore.PickIf(req.PreserveMode && srcStat.Perm() != 0, srcStat.Perm(), defaultRemoteFilePerm)
	dig, preserved, err := xfrcore.StreamRemoteToRemoteFile(ctx, srcRFS, dstRFS, emitter, xfrcore.RelayFileStreamParams{
		SrcPath: req.SrcPath, DstPath: finalDst, StagePath: stagePath, Size: srcStat.Size(), ChunkSize: prep.ChunkSize,
		Perm: perm, ApplyPerm: req.PreserveMode, PreserveTimes: req.PreserveTimes, ModTime: srcStat.ModTime(),
		RenameSpec: prep.RenameSpec, ExpectedDigest: req.ExpectedDigest, TransferID: transferID, StartedAt: startedAt,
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
	srcBase := ""
	if b, ok := req.SrcPath.Base(); ok {
		srcBase = b.String()
	}
	rootDst, err := remotecanon.ResolveUploadTarget(ctx, dstRFS, req.DstPath, srcBase, req.ExpandIntoDir, req.NoClobber, true, xfrcore.ErrInvalidRequest)
	if err != nil {
		return RelayRemoteTransferResult{}, err
	}
	if prep.SameHost {
		srcCanon, e1 := remotecanon.ResolveCanonicalPath(ctx, srcRFS, req.SrcPath, sent)
		dstCanon, e2 := remotecanon.ResolveCanonicalPath(ctx, dstRFS, rootDst, sent)
		if err := xfrcore.FirstErr(e1, e2); err != nil {
			return RelayRemoteTransferResult{}, err
		}
		if xfrcore.IsRemoteSubtreeOverlap(srcCanon, dstCanon) {
			return RelayRemoteTransferResult{}, domi18n.EF(xfrcore.ErrInvalidRequest, domi18n.KeyUCTransferSubtreeOverlap, domi18n.BoundStr("src", srcCanon.String()), domi18n.BoundStr("dst", dstCanon.String()))
		}
	}
	if err := remotecanon.VerifyPathAuthorized(ctx, deps.StrictPaths, srcRFS, binding, req.SrcPath, sent); err != nil {
		return RelayRemoteTransferResult{}, err
	}
	treePlan := &xfrcore.RelayTreePlan{MaxFiles: prep.MaxFiles, MaxBytes: prep.MaxBytes}
	if err := xfrcore.WalkRemoteSourceTree(ctx, srcRFS, req.SrcPath, srcStat, rootDst, req.PreserveMode, treePlan); err != nil {
		return RelayRemoteTransferResult{}, err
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
	out := RelayRemoteTransferResult{SrcPath: req.SrcPath, DstPath: rootDst}
	if err := commitRelayDirs(ctx, deps, binding, pl.Dirs, dstRFS, sent, &out); err != nil {
		return out, err
	}
	if err := commitRelayFiles(ctx, deps, req, prep, binding, transferID, startedAt, pl.Files, srcRFS, dstRFS, emitter, sent, &out); err != nil {
		return out, err
	}
	if req.PreserveTimes {
		if err := xfrcore.ApplyDirTimesOrdered(pl.Dirs, func(a, b xfrcore.PlannedRelayDir) int {
			return cmp.Or(cmp.Compare(strings.Count(b.Dst.String(), "/"), strings.Count(a.Dst.String(), "/")), a.Dst.Compare(b.Dst))
		}, func(d xfrcore.PlannedRelayDir) time.Time { return d.ModTime }, func(d xfrcore.PlannedRelayDir, mt time.Time) error { return dstRFS.Chtimes(ctx, d.Dst, mt, mt) }, &out.ModTimePreserved); err != nil {
			return out, err
		}
	}
	return out, nil
}

func commitRelayDirs(
	ctx context.Context,
	deps RelayExecDeps,
	binding security.OperationBinding,
	dirs []xfrcore.PlannedRelayDir,
	dstRFS ports.RemoteFSPort,
	sent remotecanon.Sentinels,
	out *RelayRemoteTransferResult,
) error {
	for _, d := range dirs {
		if err := remotecanon.VerifyPathAuthorized(ctx, deps.StrictPaths, dstRFS, binding, d.Dst, sent); err != nil {
			return err
		}
		if err := dstRFS.MkdirAll(ctx, d.Dst, d.Perm); err != nil {
			return err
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
	for _, f := range files {
		if err := remotecanon.VerifyPathAuthorized(ctx, deps.StrictPaths, srcRFS, binding, f.Src, sent); err != nil {
			return err
		}
		if err := remotecanon.VerifyPathAuthorized(ctx, deps.StrictPaths, dstRFS, binding, f.Dst, sent); err != nil {
			return err
		}
		stagePath, err := deps.BuildStagePath(f.Dst)
		if err != nil {
			return err
		}
		_, preserved, err := xfrcore.StreamRemoteToRemoteFile(ctx, srcRFS, dstRFS, emitter, xfrcore.RelayFileStreamParams{
			SrcPath: f.Src, DstPath: f.Dst, StagePath: stagePath, Size: f.Size, ChunkSize: prep.ChunkSize,
			Perm: f.Perm, ApplyPerm: req.PreserveMode, PreserveTimes: req.PreserveTimes, ModTime: f.ModTime,
			RenameSpec: prep.RenameSpec, TransferID: transferID, StartedAt: startedAt,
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

// CheckSameHostSelfCopy 拒绝同主机上规范化路径相同或 (dev, ino) 锚点相同的原地自拷贝。
func CheckSameHostSelfCopy(
	ctx context.Context,
	srcRFS, dstRFS ports.RemoteFSPort,
	srcPath, dstPath pathalg.RemotePath,
	srcStat ports.RemoteFileStat,
	sent remotecanon.Sentinels,
) error {
	srcCanon, e1 := remotecanon.ResolveCanonicalPath(ctx, srcRFS, srcPath, sent)
	dstCanon, e2 := remotecanon.ResolveCanonicalPath(ctx, dstRFS, dstPath, sent)
	if err := xfrcore.FirstErr(e1, e2); err != nil {
		return err
	}
	if srcCanon.Equal(dstCanon) {
		return domi18n.EF(xfrcore.ErrInvalidRequest, domi18n.KeyUCTransferSelfCopyForbidden, domi18n.BoundStr("src", srcPath.String()), domi18n.BoundStr("dst", dstPath.String()))
	}
	dstStat, err := dstRFS.Stat(ctx, dstPath)
	if errors.Is(err, ports.ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	if xfrcore.IsSameRemoteAnchor(srcStat, dstStat) {
		return domi18n.EF(xfrcore.ErrInvalidRequest, domi18n.KeyUCTransferSelfCopyForbidden, domi18n.BoundStr("src", srcPath.String()), domi18n.BoundStr("dst", dstPath.String()))
	}
	return nil
}

// ExecuteCopyRemoteFile 在单条 RemoteFSPort 上执行同主机流式拷贝、严路径二次核验、自拷贝校验与 FSTAT 原子提交。
func ExecuteCopyRemoteFile(
	ctx context.Context,
	strictPaths bool,
	binding security.OperationBinding,
	srcPath, dstPath pathalg.RemotePath,
	preserveMode, preserveTimes bool,
	chunkSize int64,
	renameSpec ports.RemoteRenameSpec,
	opID security.OperationID,
	startedAt time.Time,
	buildStagePath func(pathalg.RemotePath) (pathalg.RemotePath, error),
	rfs ports.RemoteFSPort,
	emitter *xfrcore.Emitter,
) (CopyRemoteFileResult, error) {
	sent := remotecanon.Sentinels{Invalid: xfrcore.ErrInvalidRequest, Symlink: xfrcore.ErrSymlinkPolicyDenied}
	if err := remotecanon.VerifyPathAuthorized(ctx, strictPaths, rfs, binding, srcPath, sent); err != nil {
		return CopyRemoteFileResult{}, err
	}
	if err := remotecanon.VerifyPathAuthorized(ctx, strictPaths, rfs, binding, dstPath, sent); err != nil {
		return CopyRemoteFileResult{}, err
	}
	srcStat, err := rfs.Lstat(ctx, srcPath)
	if err != nil {
		return CopyRemoteFileResult{}, err
	}
	if !srcStat.IsRegular() {
		return CopyRemoteFileResult{}, xfrcore.PickIf[error](srcStat.IsDir(), ports.ErrRemoteIsDir, xfrcore.PickIf[error](srcStat.IsSymlink(), ports.ErrSymlinkRejected, ports.ErrNotRegularFile))
	}
	if err := CheckSameHostSelfCopy(ctx, rfs, rfs, srcPath, dstPath, srcStat, sent); err != nil {
		return CopyRemoteFileResult{}, err
	}
	stagePath, err := buildStagePath(dstPath)
	if err != nil {
		return CopyRemoteFileResult{}, err
	}
	perm := xfrcore.PickIf(preserveMode && srcStat.Perm() != 0, srcStat.Perm(), defaultRemoteFilePerm)
	dig, preserved, err := xfrcore.StreamRemoteToRemoteFile(ctx, rfs, rfs, emitter, xfrcore.RelayFileStreamParams{
		SrcPath: srcPath, DstPath: dstPath, StagePath: stagePath, Size: srcStat.Size(), ChunkSize: chunkSize,
		Perm: perm, ApplyPerm: preserveMode, PreserveTimes: preserveTimes, ModTime: srcStat.ModTime(),
		RenameSpec: renameSpec, TransferID: opID, StartedAt: startedAt,
	})
	if err != nil {
		return CopyRemoteFileResult{}, err
	}
	afterStat, err := rfs.Stat(ctx, dstPath)
	if err != nil {
		return CopyRemoteFileResult{}, err
	}
	return CopyRemoteFileResult{
		SrcPath: srcPath, DstPath: dstPath, Stat: afterStat,
		BytesCopied: srcStat.Size(), Digest: dig, ModTimePreserved: preserved,
	}, nil
}
