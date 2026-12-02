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
	"github.com/wentf9/xops-cli/core/internal/usecase/resolver"
	uctrans "github.com/wentf9/xops-cli/core/internal/usecase/transfer"
	"github.com/wentf9/xops-cli/core/ports"
)

// 面向远端文件传输、批量自动化与可观测性的公开请求 DTO（零明文、零裸 time.Duration），
// 由父包 core/engine 以类型别名零拷贝重导出。
type (
	// SCPUploadRequest 描述并行分片 SCP 上传请求（显式双模态本地源）。
	SCPUploadRequest struct {
		RemoteCall
		Privilege                                                                uctrans.PrivilegeOptions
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
		Privilege                                   uctrans.PrivilegeOptions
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
	// BatchSCPTarget 描述多目标批量 SCP 上传的单目标解析结果、可选槽位 NodeID 与可选提权覆写（ADR-020）。
	// 若上层已通过多目标选择消歧出合法 SlotNodeID（例如多用户非持久化目标），转换层优先沿用该槽位 ID。
	BatchSCPTarget struct {
		Target     ucinv.ResolvedTarget
		SlotNodeID inventory.NodeID
		Privilege  uctrans.PrivilegeOptions
	}
	// BatchSCPUploadRequest 描述多目标批量 SCP 上传请求（ADR-020）。
	BatchSCPUploadRequest struct {
		CallOptions
		Targets                                                                  []BatchSCPTarget
		Source                                                                   uctrans.LocalUploadSource
		RemoteDest                                                               pathalg.RemotePath
		Recursive, ExpandIntoDir, NoClobber, Resume, PreserveMode, PreserveTimes bool
		SymlinkPolicy                                                            pathalg.SymlinkPolicy
		Perm                                                                     algebraic.Option[fs.FileMode]
		ModTime                                                                  algebraic.Option[time.Time]
		ChunkSize                                                                int64
		Concurrency, NodeConcurrency, MaxFiles                                   int
		MaxTotalBytes                                                            uint64
		ExpectedDigest                                                           algebraic.Option[security.Digest]
		FailFast                                                                 bool
		Privilege                                                                uctrans.PrivilegeOptions
		NodeStreams                                                              map[inventory.NodeID]*events.OperationStream
	}
	// RelayRemoteTransferRequest 描述远端到远端零临时文件纯内存流式直转请求（ADR-020）。
	RelayRemoteTransferRequest struct {
		CallOptions
		SrcTarget      TargetInput
		SrcPath        pathalg.RemotePath
		SrcPrivilege   uctrans.PrivilegeOptions
		DstTarget      TargetInput
		DstPath        pathalg.RemotePath
		DstPrivilege   uctrans.PrivilegeOptions
		Recursive      bool
		ExpandIntoDir  bool
		NoClobber      bool
		PreserveMode   bool
		PreserveTimes  bool
		SymlinkPolicy  pathalg.SymlinkPolicy
		ChunkSize      int64
		MaxFiles       int
		MaxTotalBytes  uint64
		ExpectedDigest algebraic.Option[security.Digest]
	}
	// CopyRemoteFileRequest 描述同主机远端到远端原子文件拷贝请求（ADR-020）。
	CopyRemoteFileRequest struct {
		RemoteCall
		Privilege      uctrans.PrivilegeOptions
		SrcPath        pathalg.RemotePath
		DstPath        pathalg.RemotePath
		NoClobber      bool
		PreserveMode   bool
		PreserveTimes  bool
		ChunkSize      int64
		ExpectedAnchor algebraic.Option[ports.RemoteFileAnchor]
	}
	// RemoteStatTreeRequest 描述单租约有界过滤目录树遍历请求（ADR-020）。
	RemoteStatTreeRequest struct {
		RemoteCall
		Privilege      uctrans.PrivilegeOptions
		Path           pathalg.RemotePath
		FollowSymlinks bool
		TreeDepth      int
		MaxEntries     int
		IgnorePatterns []string
	}
	// RemoteFileReadRequest 描述远端文件有界读取请求。
	RemoteFileReadRequest struct {
		RemoteCall
		Privilege uctrans.PrivilegeOptions
		Path      pathalg.RemotePath
		MaxBytes  int64
	}
	// RemoteFileWriteRequest 描述远端文件原子写入请求。
	RemoteFileWriteRequest struct {
		RemoteCall
		Privilege                uctrans.PrivilegeOptions
		Path                     pathalg.RemotePath
		Content                  []byte
		Perm                     algebraic.Option[fs.FileMode]
		NoClobber, CreateParents bool
		ExpectedAnchor           algebraic.Option[ports.RemoteFileAnchor]
	}
	// RemoteFilePatchRequest 描述远端文本文件补丁请求。
	RemoteFilePatchRequest struct {
		RemoteCall
		Privilege      uctrans.PrivilegeOptions
		Path           pathalg.RemotePath
		Edits          []uctrans.TextEdit
		ExpectedAnchor algebraic.Option[ports.RemoteFileAnchor]
		ExpectedDigest algebraic.Option[security.Digest]
		MaxBytes       int64
	}
	// RemoteStatRequest 描述远端文件元数据查询请求。
	RemoteStatRequest struct {
		RemoteCall
		Privilege      uctrans.PrivilegeOptions
		Path           pathalg.RemotePath
		FollowSymlinks bool
	}
	// RemoteRenameRequest 描述远端文件原子重命名请求。
	RemoteRenameRequest struct {
		RemoteCall
		Privilege        uctrans.PrivilegeOptions
		OldPath, NewPath pathalg.RemotePath
		NoClobber        bool
		ExpectedAnchor   algebraic.Option[ports.RemoteFileAnchor]
	}
	// RemotePathOpRequest 描述单路径远端文件系统操作请求（列目录/建目录/删除/改权限/改时间等）。
	RemotePathOpRequest struct {
		RemoteCall
		Privilege    uctrans.PrivilegeOptions
		Path         pathalg.RemotePath
		Perm         algebraic.Option[fs.FileMode]
		Atime, Mtime time.Time
	}
	// StartTransferRequest 描述可恢复分片传输启动请求。
	StartTransferRequest struct {
		RemoteCall
		Privilege uctrans.PrivilegeOptions
		uctrans.TransferSessionOptions
		TransferID     algebraic.Option[security.OperationID]
		Dest           fsm.TransferDest
		TotalBytes     uint64
		ExpectedDigest algebraic.Option[security.Digest]
	}
	// WriteTransferChunkRequest 描述上传分片写入请求。
	WriteTransferChunkRequest struct {
		RemoteCall
		Privilege uctrans.PrivilegeOptions
		Handle    plan.ManagedHandle[plan.KindTransfer]
		Offset    uint64
		Data      []byte
	}
	// PullTransferChunkRequest 描述下载分片拉取请求。
	PullTransferChunkRequest struct {
		RemoteCall
		Privilege     uctrans.PrivilegeOptions
		Handle        plan.ManagedHandle[plan.KindTransfer]
		MaxChunkBytes uint64
	}
	// TransferHandleOpRequest 描述基于传输句柄的提交/中止请求。
	TransferHandleOpRequest struct {
		RemoteCall
		Privilege uctrans.PrivilegeOptions
		Handle    plan.ManagedHandle[plan.KindTransfer]
		Reason    string
	}
	// ResumeTransferRequest 描述可恢复传输续传请求。
	ResumeTransferRequest struct {
		RemoteCall
		Privilege uctrans.PrivilegeOptions
		uctrans.TransferSessionOptions
		TransferID   security.OperationID
		StartNextGen bool
	}
	// RecoverTransferRequest 描述单条传输日志恢复请求。
	RecoverTransferRequest struct {
		RemoteCall
		Privilege         uctrans.PrivilegeOptions
		TransferID        security.OperationID
		PruneSuperseded   bool
		LocalRootForClean algebraic.Option[pathalg.LocalDir]
	}
	// InspectTransferRequest 描述传输状态快照查询请求。
	InspectTransferRequest struct {
		RemoteCall
		Privilege  uctrans.PrivilegeOptions
		TransferID security.OperationID
		Handle     algebraic.Option[plan.ManagedHandle[plan.KindTransfer]]
	}
	// BatchExecRequest 描述多节点批量命令执行请求。
	BatchExecRequest struct {
		CallOptions
		Targets                 []ucinv.ResolvedTarget
		Selector                algebraic.Option[playbook.TargetSelector]
		Selection               algebraic.Option[resolver.SelectionRequest]
		CLIOptions              option.OptionLayer
		AllowDNSResolve         bool // 可选：允许经 ports.DNSResolverPort 执行网络 DNS 解析（零值 false）
		AllowAdHocRules         bool // 可选：正向失败关闭开关，允许 CLI 末跳 AdHoc 命中顶层只读 adhoc_rules（零值 false，ADR-021 R-B4）
		ExcludeNodes            []inventory.NodeID
		ExcludeTags             []inventory.Tag
		Command                 execution.CommandPlan
		ExecutionOverride       algebraic.Option[execution.LaunchProfile]
		Privilege               algebraic.Option[inventory.PrivilegePolicy]
		PrivilegeTargetUser     algebraic.Option[option.Username]
		PrivilegePasswordRef    algebraic.Option[secret.Ref]
		PromptPrivilegePassword bool
		Concurrency             int
		MaxOutputBytes          uint64
		OutputDir               algebraic.Option[pathalg.LocalDir]
		FailFast                bool
		NodeStreams             map[inventory.NodeID]*events.OperationStream
		NodeStreamFactory       ucauto.NodeStreamFactory
	}
	// PlaybookRequest 描述 Playbook 多节点编排执行请求。
	PlaybookRequest struct {
		CallOptions
		Playbook                playbook.Playbook
		Targets                 []ucinv.ResolvedTarget
		Selection               algebraic.Option[resolver.SelectionRequest]
		CLIOptions              option.OptionLayer
		AllowDNSResolve         bool // 可选：允许经 ports.DNSResolverPort 执行网络 DNS 解析（零值 false）
		AllowAdHocRules         bool // 可选：正向失败关闭开关，允许 CLI 末跳 AdHoc 命中顶层只读 adhoc_rules（零值 false，ADR-021 R-B4）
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
	// ListDockerContainersRequest 描述只读列举远端 Docker 容器列表请求（ADR-020）。
	ListDockerContainersRequest struct {
		RemoteCall
		IncludeStopped bool
		MaxContainers  int
		Profile        algebraic.Option[execution.LaunchProfile]
		Timeout        algebraic.Option[algebraic.Duration]
	}
)
