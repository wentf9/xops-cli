package wirecodec

import (
	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/fsm"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime/protocol"
	uctrans "github.com/wentf9/xops-cli/core/internal/usecase/transfer"
)

func EncodeTransferHandleResult(info uctrans.TransferHandleInfo, includeHTTPStreamPath bool) (protocol.CallToolResult, error) {
	httpPath := ""
	if includeHTTPStreamPath {
		httpPath = "/transfers/" + info.TransferID.String() + "/stream"
	}
	return protocol.NewToolSuccessResult(struct {
		TransferID     security.OperationID                  `json:"transfer_id"`
		Handle         plan.ManagedHandle[plan.KindTransfer] `json:"handle"`
		HandleToken    string                                `json:"handle_token"`
		Direction      fsm.TransferDirection                 `json:"direction"`
		Generation     uint64                                `json:"generation"`
		TotalBytes     uint64                                `json:"total_bytes"`
		StateKind      fsm.TransferStateKind                 `json:"state_kind"`
		HTTPStreamPath string                                `json:"http_stream_path,omitzero"`
	}{
		info.TransferID, info.Handle, info.Handle.String(), info.Meta.Direction(),
		info.Meta.Generation(), info.Meta.TotalBytes(), info.State.Kind(), httpPath,
	})
}

func EncodeTransferChunkResult(res uctrans.WriteTransferChunkResult) (protocol.CallToolResult, error) {
	return protocol.NewToolSuccessResult(struct {
		TransferID  security.OperationID  `json:"transfer_id"`
		NextOffset  uint64                `json:"next_offset"`
		TotalBytes  uint64                `json:"total_bytes"`
		ChunkDigest security.Digest       `json:"chunk_digest"`
		StateKind   fsm.TransferStateKind `json:"state_kind"`
	}{res.TransferID, res.NextOffset, res.TotalBytes, res.ChunkDigest, res.StateKind})
}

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

func EncodeTransferCommitResult(res uctrans.CommitTransferResult) (protocol.CallToolResult, error) {
	return protocol.NewToolSuccessResult(struct {
		TransferID   security.OperationID              `json:"transfer_id"`
		StateKind    fsm.TransferStateKind             `json:"state_kind"`
		ActualDigest algebraic.Option[security.Digest] `json:"actual_digest,omitzero"`
		Generation   uint64                            `json:"generation"`
	}{res.TransferID, res.State.Kind(), res.ActualDigest, res.Generation})
}

func EncodeTransferAbortResult(tok string) (protocol.CallToolResult, error) {
	return protocol.NewToolSuccessResult(struct {
		Aborted     bool   `json:"aborted"`
		HandleToken string `json:"handle_token"`
	}{true, tok})
}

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

func EncodeSCPUploadResult(res uctrans.SCPUploadResult) (protocol.CallToolResult, error) {
	return protocol.NewToolSuccessResult(struct {
		RemotePath        pathalg.RemotePath `json:"remote_path"`
		FilesUploaded     int                `json:"files_uploaded"`
		DirsCreated       int                `json:"dirs_created"`
		BytesTransferred  int64              `json:"bytes_transferred"`
		ResumedBytes      int64              `json:"resumed_bytes,omitzero"`
		ChunksTransferred int64              `json:"chunks_transferred"`
		Digest            security.Digest    `json:"digest,omitzero"`
		ModTimePreserved  bool               `json:"mod_time_preserved,omitzero"`
	}{
		RemotePath: res.RemotePath, FilesUploaded: res.FilesUploaded, DirsCreated: res.DirsCreated,
		BytesTransferred: res.BytesTransferred, ResumedBytes: res.ResumedBytes,
		ChunksTransferred: res.ChunksTransferred, Digest: res.Digest, ModTimePreserved: res.ModTimePreserved,
	})
}

func EncodeSCPDownloadResult(res uctrans.SCPDownloadResult) (protocol.CallToolResult, error) {
	return protocol.NewToolSuccessResult(struct {
		LocalDest         pathalg.LocalRootedDest           `json:"local_dest"`
		FilesDownloaded   int                               `json:"files_downloaded"`
		DirsCreated       int                               `json:"dirs_created"`
		SymlinksCreated   int                               `json:"symlinks_created,omitzero"`
		BytesTransferred  int64                             `json:"bytes_transferred"`
		ResumedBytes      int64                             `json:"resumed_bytes,omitzero"`
		ChunksTransferred int64                             `json:"chunks_transferred"`
		Digest            algebraic.Option[security.Digest] `json:"digest,omitzero"`
		ModTimePreserved  bool                              `json:"mod_time_preserved,omitzero"`
	}{
		LocalDest: res.LocalDest, FilesDownloaded: res.FilesDownloaded, DirsCreated: res.DirsCreated,
		SymlinksCreated: res.SymlinksCreated, BytesTransferred: res.BytesTransferred, ResumedBytes: res.ResumedBytes,
		ChunksTransferred: res.ChunksTransferred, Digest: res.Digest, ModTimePreserved: res.ModTimePreserved,
	})
}
