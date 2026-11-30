package engineutil

import (
	"io"
	"io/fs"
	"time"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/domain/fsm"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/domain/playbook"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/events"
	ucauto "github.com/wentf9/xops-cli/core/internal/usecase/automation"
	ucinv "github.com/wentf9/xops-cli/core/internal/usecase/inventory"
	ucobs "github.com/wentf9/xops-cli/core/internal/usecase/observability"
	uctrans "github.com/wentf9/xops-cli/core/internal/usecase/transfer"
	"github.com/wentf9/xops-cli/core/ports"
)

// 面向远端文件传输、批量自动化与可观测性的公开请求 DTO（零明文、零裸 time.Duration），
// 由父包 core/engine 以类型别名零拷贝重导出。
type (
	// SCPUploadRequest 描述并行分片 SCP 上传请求（显式双模态本地源）。
	SCPUploadRequest struct {
		RemoteCall
		Source                                                                   uctrans.LocalUploadSource
		RemoteDest                                                               pathalg.RemotePath
		Recursive, ExpandIntoDir, NoClobber, Resume, PreserveMode, PreserveTimes bool
		SymlinkPolicy                                                            pathalg.SymlinkPolicy
		Perm                                                                     algebraic.Option[fs.FileMode]
		ModTime                                                                  algebraic.Option[time.Time]
		ChunkSize                                                                int64
		Concurrency, MaxFiles                                                    int
		MaxTotalBytes                                                            uint64
		ExpectedDigest                                                           algebraic.Option[security.Digest]
	}
	// SCPDownloadRequest 描述并行分片 SCP 下载请求（ScopedRootFS 隔离本地目标）。
	SCPDownloadRequest struct {
		RemoteCall
		RemoteSource                                pathalg.RemotePath
		LocalRoot                                   pathalg.LocalDir
		LocalDest                                   pathalg.LocalRootedDest
		Recursive, NoClobber, Resume, PreserveTimes bool
		SymlinkPolicy                               pathalg.SymlinkPolicy
		ChunkSize                                   int64
		Concurrency, MaxFiles                       int
		MaxTotalBytes                               uint64
		ExpectedDigest                              algebraic.Option[security.Digest]
	}
	// RemoteFileReadRequest 描述远端文件有界读取请求。
	RemoteFileReadRequest struct {
		RemoteCall
		Path     pathalg.RemotePath
		MaxBytes int64
	}
	// RemoteFileWriteRequest 描述远端文件原子写入请求。
	RemoteFileWriteRequest struct {
		RemoteCall
		Path                     pathalg.RemotePath
		Content                  []byte
		Perm                     algebraic.Option[fs.FileMode]
		NoClobber, CreateParents bool
		ExpectedAnchor           algebraic.Option[ports.RemoteFileAnchor]
	}
	// RemoteFilePatchRequest 描述远端文本文件补丁请求。
	RemoteFilePatchRequest struct {
		RemoteCall
		Path           pathalg.RemotePath
		Edits          []uctrans.TextEdit
		ExpectedAnchor algebraic.Option[ports.RemoteFileAnchor]
		ExpectedDigest algebraic.Option[security.Digest]
		MaxBytes       int64
	}
	// RemoteStatRequest 描述远端文件元数据查询请求。
	RemoteStatRequest struct {
		RemoteCall
		Path           pathalg.RemotePath
		FollowSymlinks bool
	}
	// RemoteRenameRequest 描述远端文件原子重命名请求。
	RemoteRenameRequest struct {
		RemoteCall
		OldPath, NewPath pathalg.RemotePath
		NoClobber        bool
		ExpectedAnchor   algebraic.Option[ports.RemoteFileAnchor]
	}
	// RemotePathOpRequest 描述单路径远端文件系统操作请求（列目录/建目录/删除/改权限/改时间等）。
	RemotePathOpRequest struct {
		RemoteCall
		Path         pathalg.RemotePath
		Perm         algebraic.Option[fs.FileMode]
		Atime, Mtime time.Time
	}
	// StartTransferRequest 描述可恢复分片传输启动请求。
	StartTransferRequest struct {
		RemoteCall
		uctrans.TransferSessionOptions
		TransferID     algebraic.Option[security.OperationID]
		Dest           fsm.TransferDest
		TotalBytes     uint64
		ExpectedDigest algebraic.Option[security.Digest]
	}
	// WriteTransferChunkRequest 描述上传分片写入请求。
	WriteTransferChunkRequest struct {
		RemoteCall
		Handle plan.ManagedHandle[plan.KindTransfer]
		Offset uint64
		Data   []byte
	}
	// PullTransferChunkRequest 描述下载分片拉取请求。
	PullTransferChunkRequest struct {
		RemoteCall
		Handle        plan.ManagedHandle[plan.KindTransfer]
		MaxChunkBytes uint64
	}
	// TransferHandleOpRequest 描述基于传输句柄的提交/中止请求。
	TransferHandleOpRequest struct {
		RemoteCall
		Handle plan.ManagedHandle[plan.KindTransfer]
		Reason string
	}
	// ResumeTransferRequest 描述可恢复传输续传请求。
	ResumeTransferRequest struct {
		RemoteCall
		uctrans.TransferSessionOptions
		TransferID   security.OperationID
		StartNextGen bool
	}
	// RecoverTransferRequest 描述单条传输日志恢复请求。
	RecoverTransferRequest struct {
		RemoteCall
		TransferID        security.OperationID
		PruneSuperseded   bool
		LocalRootForClean algebraic.Option[pathalg.LocalDir]
	}
	// InspectTransferRequest 描述传输状态快照查询请求。
	InspectTransferRequest struct {
		RemoteCall
		TransferID security.OperationID
		Handle     algebraic.Option[plan.ManagedHandle[plan.KindTransfer]]
	}
	// BatchExecRequest 描述多节点批量命令执行请求。
	BatchExecRequest struct {
		CallOptions
		Targets             []ucinv.ResolvedTarget
		Selector            algebraic.Option[playbook.TargetSelector]
		CLIOptions          option.OptionLayer
		AllowDNSResolve     bool // 可选：允许经 CanonicalResolverPort 执行主机名规范化（零值 false）
		AllowFullAdHocTier4 bool // 可选：允许非 IP AdHoc 受 OpenSSH 全量 Tier-4 升级（零值 false）
		ExcludeNodes        []inventory.NodeID
		ExcludeTags         []inventory.Tag
		Command             execution.CommandPlan
		ExecutionOverride   algebraic.Option[execution.LaunchProfile]
		Concurrency         int
		MaxOutputBytes      uint64
		OutputDir           algebraic.Option[pathalg.LocalDir]
		FailFast            bool
		NodeStreams         map[inventory.NodeID]*events.OperationStream
		NodeStreamFactory   ucauto.NodeStreamFactory
	}
	// PlaybookRequest 描述 Playbook 多节点编排执行请求。
	PlaybookRequest struct {
		CallOptions
		Playbook                playbook.Playbook
		Targets                 []ucinv.ResolvedTarget
		CLIOptions              option.OptionLayer
		AllowDNSResolve         bool // 可选：允许经 CanonicalResolverPort 执行主机名规范化（零值 false）
		AllowFullAdHocTier4     bool // 可选：允许非 IP AdHoc 受 OpenSSH 全量 Tier-4 升级（零值 false）
		DefaultProfile          algebraic.Option[execution.LaunchProfile]
		Privilege               algebraic.Option[inventory.PrivilegePolicy]
		PrivilegePasswordRef    algebraic.Option[secret.Ref]
		PrivilegeTargetUser     algebraic.Option[option.Username]
		PromptPrivilegePassword bool
		ScopedSourceRoot        algebraic.Option[pathalg.LocalDir]
		Concurrency             int
		Timeout                 algebraic.Option[algebraic.Duration]
		ExtraVars               map[string]string
		NodeStreams             map[inventory.NodeID]*events.OperationStream
		NodeStreamFactory       ucauto.NodeStreamFactory
	}
	// MetricsStreamRequest 描述远端主机指标流采集请求。
	MetricsStreamRequest struct {
		RemoteCall
		Profile                  algebraic.Option[execution.LaunchProfile]
		Interval, Timeout        algebraic.Option[algebraic.Duration]
		MaxSamples, TopProcesses int
		SortBy                   algebraic.Option[ucobs.ProcessSortBy]
		OnFrame                  func(ucobs.HostMetricsFrame)
	}
	// LogStreamRequest 描述远端日志流读取请求。
	LogStreamRequest struct {
		RemoteCall
		Profile   algebraic.Option[execution.LaunchProfile]
		Target    ucobs.LogTarget
		TailLines int
		Follow    bool
		MaxBytes  uint64
		Timeout   algebraic.Option[algebraic.Duration]
		Output    io.Writer
	}
	// GUIExecRequest 描述远端 GUI 单步动作执行请求。
	GUIExecRequest struct {
		RemoteCall
		Profile  algebraic.Option[execution.LaunchProfile]
		Spec     ucobs.GUIActionSpec
		Artifact algebraic.Option[ucobs.GUIArtifactDest]
		Timeout  algebraic.Option[algebraic.Duration]
	}
	// OpenGUISessionRequest 描述远端 GUI 会话打开请求。
	OpenGUISessionRequest struct {
		RemoteCall
		Spec ucobs.GUISessionSpec
	}
)
