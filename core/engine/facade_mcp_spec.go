package engine

import (
	"github.com/wentf9/xops-cli/core/engine/internal/engineutil"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime"
)

type (
	TransferRecSummary = mcpruntime.TransferRecoverySummary
	MCPStartupReport   = mcpruntime.StartupReport

	RemoteCall                    = engineutil.RemoteCall
	TargetInput                   = engineutil.TargetInput
	CallOptions                   = engineutil.CallOptions
	DeleteAssetRequest            = engineutil.DeleteAssetRequest
	BatchDeleteNodesRequest       = engineutil.BatchDeleteNodesRequest
	ImportRequest                 = engineutil.ImportRequest
	ProbePendingEnrollmentRequest = engineutil.ProbePendingEnrollmentRequest
	PrivilegeExecRequest          = engineutil.PrivilegeExecRequest
	ActivateSSHForwardsRequest    = engineutil.ActivateSSHForwardsRequest
	ProbeShellRequest             = engineutil.ProbeShellRequest
	OpenPTYRequest                = engineutil.OpenPTYRequest
	StartForwardRequest           = engineutil.StartForwardRequest
	ControlMasterRequest          = engineutil.ControlMasterRequest
	MuxControlRequest             = engineutil.MuxControlRequest
	StdioForwardRequest           = engineutil.StdioForwardRequest
	SubsystemRequest              = engineutil.SubsystemRequest
	LocalCommandRequest           = engineutil.LocalCommandRequest
	SCPUploadRequest              = engineutil.SCPUploadRequest
	SCPDownloadRequest            = engineutil.SCPDownloadRequest
	BatchSCPTarget                = engineutil.BatchSCPTarget
	BatchSCPUploadRequest         = engineutil.BatchSCPUploadRequest
	RelayRemoteTransferRequest    = engineutil.RelayRemoteTransferRequest
	CopyRemoteFileRequest         = engineutil.CopyRemoteFileRequest
	RemoveRemoteTreeRequest       = engineutil.RemoveRemoteTreeRequest
	CopyRemoteTreeRequest         = engineutil.CopyRemoteTreeRequest
	OpenSFTPSessionRequest        = engineutil.OpenSFTPSessionRequest
	RemoteStatTreeRequest         = engineutil.RemoteStatTreeRequest
	RemoteFileReadRequest         = engineutil.RemoteFileReadRequest
	RemoteFileWriteRequest        = engineutil.RemoteFileWriteRequest
	RemoteFilePatchRequest        = engineutil.RemoteFilePatchRequest
	RemoteStatRequest             = engineutil.RemoteStatRequest
	RemoteRenameRequest           = engineutil.RemoteRenameRequest
	RemotePathOpRequest           = engineutil.RemotePathOpRequest
	StartTransferRequest          = engineutil.StartTransferRequest
	WriteTransferChunkRequest     = engineutil.WriteTransferChunkRequest
	PullTransferChunkRequest      = engineutil.PullTransferChunkRequest
	TransferHandleOpRequest       = engineutil.TransferHandleOpRequest
	ResumeTransferRequest         = engineutil.ResumeTransferRequest
	RecoverTransferRequest        = engineutil.RecoverTransferRequest
	InspectTransferRequest        = engineutil.InspectTransferRequest
	BatchExecRequest              = engineutil.BatchExecRequest
	OutputEncoding                = engineutil.OutputEncoding
	PlaybookRequest               = engineutil.PlaybookRequest
	MetricsStreamRequest          = engineutil.MetricsStreamRequest
	LogStreamRequest              = engineutil.LogStreamRequest
	GUIExecRequest                = engineutil.GUIExecRequest
	OpenGUISessionRequest         = engineutil.OpenGUISessionRequest
	ListDockerContainersRequest   = engineutil.ListDockerContainersRequest
)
