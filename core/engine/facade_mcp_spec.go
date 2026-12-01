package engine

import (
	"github.com/wentf9/xops-cli/core/engine/internal/engineutil"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime"
)

// MCP 运行时公开报告别名及面向跨用例门面扩展的公开请求 DTO（零明文、零裸 time.Duration）；
// 请求 DTO 定义下沉至 internal/engineutil，此处类型别名零拷贝重导出（字段与嵌入结构完全一致）。
type (
	TransferRecSummary = mcpruntime.TransferRecoverySummary
	MCPStartupReport   = mcpruntime.StartupReport

	RemoteCall                    = engineutil.RemoteCall
	TargetInput                   = engineutil.TargetInput
	CallOptions                   = engineutil.CallOptions
	DeleteAssetRequest            = engineutil.DeleteAssetRequest
	ImportRequest                 = engineutil.ImportRequest
	ProbePendingEnrollmentRequest = engineutil.ProbePendingEnrollmentRequest
	PrivilegeExecRequest          = engineutil.PrivilegeExecRequest
	ActivateSSHForwardsRequest    = engineutil.ActivateSSHForwardsRequest
	ProbeShellRequest             = engineutil.ProbeShellRequest
	OpenPTYRequest                = engineutil.OpenPTYRequest
	StartForwardRequest           = engineutil.StartForwardRequest
	ControlMasterRequest          = engineutil.ControlMasterRequest
	MuxControlRequest             = engineutil.MuxControlRequest
	// StdioForwardRequest 描述 `-W host:port` 标准输入输出转发请求（ADR-019 A3）。
	StdioForwardRequest = engineutil.StdioForwardRequest
	// SubsystemRequest 描述 `-s subsystem` 远端 SSH 子系统请求（ADR-019 C1）。
	SubsystemRequest = engineutil.SubsystemRequest
	// LocalCommandRequest 描述显式 CLI ssh 受控零 Shell 执行 LocalCommand 请求（ADR-019 C2）。
	LocalCommandRequest         = engineutil.LocalCommandRequest
	SCPUploadRequest            = engineutil.SCPUploadRequest
	SCPDownloadRequest          = engineutil.SCPDownloadRequest
	BatchSCPTarget              = engineutil.BatchSCPTarget
	BatchSCPUploadRequest       = engineutil.BatchSCPUploadRequest
	RelayRemoteTransferRequest  = engineutil.RelayRemoteTransferRequest
	CopyRemoteFileRequest       = engineutil.CopyRemoteFileRequest
	RemoteStatTreeRequest       = engineutil.RemoteStatTreeRequest
	RemoteFileReadRequest       = engineutil.RemoteFileReadRequest
	RemoteFileWriteRequest      = engineutil.RemoteFileWriteRequest
	RemoteFilePatchRequest      = engineutil.RemoteFilePatchRequest
	RemoteStatRequest           = engineutil.RemoteStatRequest
	RemoteRenameRequest         = engineutil.RemoteRenameRequest
	RemotePathOpRequest         = engineutil.RemotePathOpRequest
	StartTransferRequest        = engineutil.StartTransferRequest
	WriteTransferChunkRequest   = engineutil.WriteTransferChunkRequest
	PullTransferChunkRequest    = engineutil.PullTransferChunkRequest
	TransferHandleOpRequest     = engineutil.TransferHandleOpRequest
	ResumeTransferRequest       = engineutil.ResumeTransferRequest
	RecoverTransferRequest      = engineutil.RecoverTransferRequest
	InspectTransferRequest      = engineutil.InspectTransferRequest
	BatchExecRequest            = engineutil.BatchExecRequest
	PlaybookRequest             = engineutil.PlaybookRequest
	MetricsStreamRequest        = engineutil.MetricsStreamRequest
	LogStreamRequest            = engineutil.LogStreamRequest
	GUIExecRequest              = engineutil.GUIExecRequest
	OpenGUISessionRequest       = engineutil.OpenGUISessionRequest
	ListDockerContainersRequest = engineutil.ListDockerContainersRequest
)
