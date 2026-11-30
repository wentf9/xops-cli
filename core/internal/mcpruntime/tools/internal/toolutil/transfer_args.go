package toolutil

import (
	"strconv"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/fsm"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime/protocol"
	uctrans "github.com/wentf9/xops-cli/core/internal/usecase/transfer"
	"github.com/wentf9/xops-cli/core/ports"
)

// TransferArgs 是 MCP transfer 工具的强类型入参 DTO（经 DecodeToolArgs 严格解码，未知字段拒绝）。
type TransferArgs struct {
	Action          string                                                  `json:"action"`
	Target          string                                                  `json:"target,omitzero"`
	Direction       string                                                  `json:"direction,omitzero"`
	TransferID      string                                                  `json:"transfer_id,omitzero"`
	Handle          algebraic.Option[plan.ManagedHandle[plan.KindTransfer]] `json:"handle,omitzero"`
	HandleToken     string                                                  `json:"handle_token,omitzero"`
	RemotePath      string                                                  `json:"remote_path,omitzero"`
	LocalDest       string                                                  `json:"local_dest,omitzero"`
	TotalBytes      uint64                                                  `json:"total_bytes,omitzero"`
	ExpectedDigest  string                                                  `json:"expected_digest,omitzero"`
	Offset          uint64                                                  `json:"offset,omitzero"`
	DataB64         string                                                  `json:"data_b64,omitzero"`
	MaxChunkBytes   uint64                                                  `json:"max_chunk_bytes,omitzero"`
	Reason          string                                                  `json:"reason,omitzero"`
	StartNextGen    bool                                                    `json:"start_next_gen,omitzero"`
	PruneSuperseded bool                                                    `json:"prune_superseded,omitzero"`
	All             bool                                                    `json:"all,omitzero"`
	NoClobber       bool                                                    `json:"no_clobber,omitzero"`
	PreserveTimes   bool                                                    `json:"preserve_times,omitzero"`
	Perm            algebraic.Option[uint32]                                `json:"perm,omitzero"`
	ExpectedAnchor  algebraic.Option[ports.RemoteFileAnchor]                `json:"expected_anchor,omitzero"`
	Risk            algebraic.Option[security.RiskLevel]                    `json:"risk,omitzero"`
	Approval        algebraic.Option[protocol.ApprovalSubmissionDTO]        `json:"approval,omitzero"`
}

// BuildResumeSessionOptions 解析 transfer.resume 的可选权限位与远端源路径，并编译严格限定于 TransferRoot 的续传会话选项。
func BuildResumeSessionOptions(args TransferArgs, transferRoot algebraic.Option[pathalg.LocalDir]) (uctrans.TransferSessionOptions, error) {
	permOpt, err := ParseOptionalPerm(args.Perm)
	if err != nil {
		return uctrans.TransferSessionOptions{}, err
	}
	var remoteSrc algebraic.Option[pathalg.RemotePath]
	if args.RemotePath != "" {
		rp, pErr := ParseRemotePathParam("remote_path", args.RemotePath)
		if pErr != nil {
			return uctrans.TransferSessionOptions{}, pErr
		}
		remoteSrc = algebraic.Some(rp)
	}
	return uctrans.TransferSessionOptions{
		LocalRoot: transferRoot, RemoteSource: remoteSrc, NoClobber: args.NoClobber,
		PreserveTimes: args.PreserveTimes, ExpectedAnchor: args.ExpectedAnchor, Perm: permOpt,
	}, nil
}

// BuildRecoverAllGateRequest 编译 transfer.recover(all) 的 CapTransfer 门控请求：
// 只读扫描基准风险为 RiskSafe，开启 prune_superseded 裁剪旧世代日志时基准风险升至 RiskModerate（与调用方 risk 取格并）。
func BuildRecoverAllGateRequest(
	riskOpt algebraic.Option[security.RiskLevel],
	approval algebraic.Option[gate.ApprovalSubmission],
	pruneSuperseded bool,
) (gate.GateRequest[security.CapTransfer], error) {
	effRisk := security.RiskSafe
	summary := "recover all transfer journals"
	if pruneSuperseded {
		effRisk = security.RiskModerate
		summary = "recover and prune superseded transfer journals"
	}
	if rv, ok := riskOpt.Get(); ok {
		effRisk = security.FoldRisks(effRisk, rv)
	}
	binding, err := security.NewOperationBinding(security.OperationBindingSpec{
		Capability: security.CapabilityKindOf[security.CapTransfer](),
		Tool:       protocol.ToolNameTransfer,
		Action:     "recover_all",
		Parameters: map[string]string{"prune_superseded": strconv.FormatBool(pruneSuperseded)},
	})
	if err != nil {
		return ZeroVal[gate.GateRequest[security.CapTransfer]](), domi18n.WrapSentinel(protocol.ErrInvalidParams, err)
	}
	gReq, err := gate.NewGateRequest[security.CapTransfer](gate.GateRequestSpec[security.CapTransfer]{
		Binding: binding, Risk: effRisk, ScopeSummary: summary, Approval: approval,
	})
	if err != nil {
		return ZeroVal[gate.GateRequest[security.CapTransfer]](), domi18n.WrapSentinel(protocol.ErrInvalidParams, err)
	}
	return gReq, nil
}

// EncodeTransferHandleResult 将新建或续传得到的传输句柄信息编码为规范 MCP CallToolResult（含 HTTP 流式端点路径）。
func EncodeTransferHandleResult(info uctrans.TransferHandleInfo) (protocol.CallToolResult, error) {
	return protocol.NewToolSuccessResult(struct {
		TransferID     security.OperationID                  `json:"transfer_id"`
		Handle         plan.ManagedHandle[plan.KindTransfer] `json:"handle"`
		HandleToken    string                                `json:"handle_token"`
		Direction      fsm.TransferDirection                 `json:"direction"`
		Generation     uint64                                `json:"generation"`
		TotalBytes     uint64                                `json:"total_bytes"`
		StateKind      fsm.TransferStateKind                 `json:"state_kind"`
		HTTPStreamPath string                                `json:"http_stream_path"`
	}{
		info.TransferID, info.Handle, info.Handle.String(), info.Meta.Direction(),
		info.Meta.Generation(), info.Meta.TotalBytes(), info.State.Kind(), "/transfers/" + info.TransferID.String() + "/stream",
	})
}

// EncodeTransferChunkResult 将上传分片写入结果编码为规范 MCP CallToolResult。
func EncodeTransferChunkResult(res uctrans.WriteTransferChunkResult) (protocol.CallToolResult, error) {
	return protocol.NewToolSuccessResult(struct {
		TransferID  security.OperationID  `json:"transfer_id"`
		NextOffset  uint64                `json:"next_offset"`
		TotalBytes  uint64                `json:"total_bytes"`
		ChunkDigest security.Digest       `json:"chunk_digest"`
		StateKind   fsm.TransferStateKind `json:"state_kind"`
	}{res.TransferID, res.NextOffset, res.TotalBytes, res.ChunkDigest, res.StateKind})
}

// EncodeTransferPullResult 将下载分片拉取结果编码为规范 MCP CallToolResult。
func EncodeTransferPullResult(res uctrans.PullTransferChunkResult) (protocol.CallToolResult, error) {
	return protocol.NewToolSuccessResult(struct {
		TransferID  security.OperationID  `json:"transfer_id"`
		Offset      uint64                `json:"offset"`
		BytesPulled uint64                `json:"bytes_pulled"`
		NextOffset  uint64                `json:"next_offset"`
		TotalBytes  uint64                `json:"total_bytes"`
		ChunkDigest security.Digest       `json:"chunk_digest"`
		StateKind   fsm.TransferStateKind `json:"state_kind"`
	}{res.TransferID, res.Offset, res.BytesPulled, res.NextOffset, res.TotalBytes, res.ChunkDigest, res.StateKind})
}

// EncodeTransferCommitResult 将传输提交结果编码为规范 MCP CallToolResult。
func EncodeTransferCommitResult(res uctrans.CommitTransferResult) (protocol.CallToolResult, error) {
	return protocol.NewToolSuccessResult(struct {
		TransferID   security.OperationID              `json:"transfer_id"`
		StateKind    fsm.TransferStateKind             `json:"state_kind"`
		ActualDigest algebraic.Option[security.Digest] `json:"actual_digest,omitzero"`
		Generation   uint64                            `json:"generation"`
	}{res.TransferID, res.State.Kind(), res.ActualDigest, res.Generation})
}

// EncodeTransferInspectResult 将传输只读状态快照编码为规范 MCP CallToolResult。
func EncodeTransferInspectResult(snap uctrans.TransferStatusSnapshot) (protocol.CallToolResult, error) {
	return protocol.NewToolSuccessResult(struct {
		TransferID security.OperationID  `json:"transfer_id"`
		LiveHandle bool                  `json:"live_handle"`
		IsTerminal bool                  `json:"is_terminal"`
		Direction  fsm.TransferDirection `json:"direction,omitzero"`
		Generation uint64                `json:"generation"`
		TotalBytes uint64                `json:"total_bytes"`
		StateKind  fsm.TransferStateKind `json:"state_kind"`
		Offset     uint64                `json:"offset"`
		ChunkCount uint64                `json:"chunk_count"`
	}{
		snap.TransferID, snap.LiveHandle, snap.IsTerminal, snap.Meta.Direction(),
		snap.Meta.Generation(), snap.Meta.TotalBytes(), snap.StateKind, snap.Offset, snap.ChunkCount,
	})
}
