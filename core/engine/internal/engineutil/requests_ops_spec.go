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

type (
	SCPUploadRequest struct {
		RemoteCall
		Privilege                                                                uctrans.PrivilegeOptions
		Source                                                                   uctrans.LocalUploadSource
		RemoteDest                                                               pathalg.RemotePath
		Recursive, ExpandIntoDir, NoClobber, Resume, PreserveMode, PreserveTimes bool
		OverwritePolicy                                                          uctrans.OverwritePolicy
		OverwritePrompt                                                          uctrans.OverwritePromptFunc
		SymlinkPolicy                                                            pathalg.SymlinkPolicy
		Perm                                                                     algebraic.Option[fs.FileMode]
		ModTime                                                                  algebraic.Option[time.Time]
		ChunkSize                                                                int64
		Concurrency, MaxFiles                                                    int
		MaxTotalBytes                                                            uint64
		ExpectedDigest                                                           algebraic.Option[security.Digest]
	}
	SCPDownloadRequest struct {
		RemoteCall
		Privilege                                   uctrans.PrivilegeOptions
		RemoteSource                                pathalg.RemotePath
		LocalRoot                                   pathalg.LocalDir
		LocalDest                                   pathalg.LocalRootedDest
		Recursive, NoClobber, Resume, PreserveTimes bool
		OverwritePolicy                             uctrans.OverwritePolicy
		OverwritePrompt                             uctrans.OverwritePromptFunc
		SymlinkPolicy                               pathalg.SymlinkPolicy
		ChunkSize                                   int64
		Concurrency, MaxFiles                       int
		MaxTotalBytes                               uint64
		ExpectedDigest                              algebraic.Option[security.Digest]
	}
	BatchSCPTarget struct {
		Target     ucinv.ResolvedTarget
		SlotNodeID inventory.NodeID
		Privilege  uctrans.PrivilegeOptions
	}
	BatchSCPUploadRequest struct {
		CallOptions
		Targets                                                                  []BatchSCPTarget
		Source                                                                   uctrans.LocalUploadSource
		RemoteDest                                                               pathalg.RemotePath
		Recursive, ExpandIntoDir, NoClobber, Resume, PreserveMode, PreserveTimes bool
		OverwritePolicy                                                          uctrans.OverwritePolicy
		OverwritePrompt                                                          uctrans.OverwritePromptFunc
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
	RelayRemoteTransferRequest struct {
		CallOptions
		SrcTarget       TargetInput
		SrcPath         pathalg.RemotePath
		SrcPrivilege    uctrans.PrivilegeOptions
		DstTarget       TargetInput
		DstPath         pathalg.RemotePath
		DstPrivilege    uctrans.PrivilegeOptions
		Recursive       bool
		ExpandIntoDir   bool
		NoClobber       bool
		OverwritePolicy uctrans.OverwritePolicy
		OverwritePrompt uctrans.OverwritePromptFunc
		PreserveMode    bool
		PreserveTimes   bool
		SymlinkPolicy   pathalg.SymlinkPolicy
		ChunkSize       int64
		MaxFiles        int
		MaxTotalBytes   uint64
		ExpectedDigest  algebraic.Option[security.Digest]
	}
	CopyRemoteFileRequest struct {
		RemoteCall
		Privilege       uctrans.PrivilegeOptions
		SrcPath         pathalg.RemotePath
		DstPath         pathalg.RemotePath
		NoClobber       bool
		OverwritePolicy uctrans.OverwritePolicy
		OverwritePrompt uctrans.OverwritePromptFunc
		PreserveMode    bool
		PreserveTimes   bool
		ChunkSize       int64
		ExpectedAnchor  algebraic.Option[ports.RemoteFileAnchor]
	}
	RemoveRemoteTreeRequest struct {
		RemoteCall
		Privilege  uctrans.PrivilegeOptions
		Path       pathalg.RemotePath
		MaxEntries int
	}
	CopyRemoteTreeRequest struct {
		RemoteCall
		Privilege       uctrans.PrivilegeOptions
		SrcPath         pathalg.RemotePath
		DstPath         pathalg.RemotePath
		ExpandIntoDir   bool
		NoClobber       bool
		OverwritePolicy uctrans.OverwritePolicy
		OverwritePrompt uctrans.OverwritePromptFunc
		PreserveMode    bool
		PreserveTimes   bool
		SymlinkPolicy   pathalg.SymlinkPolicy
		ChunkSize       int64
		MaxFiles        int
		MaxTotalBytes   uint64
		ExpectedAnchor  algebraic.Option[ports.RemoteFileAnchor]
	}
	OpenSFTPSessionRequest struct {
		RemoteCall
		Privilege         uctrans.PrivilegeOptions
		ExplicitCLI       bool
		KeepAliveInterval algebraic.Option[algebraic.Duration]
		KeepAliveCountMax uint32
	}
	RemoteStatTreeRequest struct {
		RemoteCall
		Privilege      uctrans.PrivilegeOptions
		Path           pathalg.RemotePath
		FollowSymlinks bool
		TreeDepth      int
		MaxEntries     int
		IgnorePatterns []string
	}
	RemoteFileReadRequest struct {
		RemoteCall
		Privilege uctrans.PrivilegeOptions
		Path      pathalg.RemotePath
		MaxBytes  int64
	}
	RemoteFileWriteRequest struct {
		RemoteCall
		Privilege                uctrans.PrivilegeOptions
		Path                     pathalg.RemotePath
		Content                  []byte
		Perm                     algebraic.Option[fs.FileMode]
		NoClobber, CreateParents bool
		OverwritePolicy          uctrans.OverwritePolicy
		OverwritePrompt          uctrans.OverwritePromptFunc
		ExpectedAnchor           algebraic.Option[ports.RemoteFileAnchor]
	}
	RemoteFilePatchRequest struct {
		RemoteCall
		Privilege      uctrans.PrivilegeOptions
		Path           pathalg.RemotePath
		Edits          []uctrans.TextEdit
		ExpectedAnchor algebraic.Option[ports.RemoteFileAnchor]
		ExpectedDigest algebraic.Option[security.Digest]
		MaxBytes       int64
	}
	RemoteStatRequest struct {
		RemoteCall
		Privilege      uctrans.PrivilegeOptions
		Path           pathalg.RemotePath
		FollowSymlinks bool
	}
	RemoteRenameRequest struct {
		RemoteCall
		Privilege        uctrans.PrivilegeOptions
		OldPath, NewPath pathalg.RemotePath
		NoClobber        bool
		OverwritePolicy  uctrans.OverwritePolicy
		OverwritePrompt  uctrans.OverwritePromptFunc
		ExpectedAnchor   algebraic.Option[ports.RemoteFileAnchor]
	}
	RemotePathOpRequest struct {
		RemoteCall
		Privilege    uctrans.PrivilegeOptions
		Path         pathalg.RemotePath
		Perm         algebraic.Option[fs.FileMode]
		Atime, Mtime time.Time
	}
	StartTransferRequest struct {
		RemoteCall
		Privilege uctrans.PrivilegeOptions
		uctrans.TransferSessionOptions
		TransferID     algebraic.Option[security.OperationID]
		Dest           fsm.TransferDest
		TotalBytes     uint64
		ExpectedDigest algebraic.Option[security.Digest]
	}
	WriteTransferChunkRequest struct {
		RemoteCall
		Privilege uctrans.PrivilegeOptions
		Handle    plan.ManagedHandle[plan.KindTransfer]
		Offset    uint64
		Data      []byte
	}
	PullTransferChunkRequest struct {
		RemoteCall
		Privilege     uctrans.PrivilegeOptions
		Handle        plan.ManagedHandle[plan.KindTransfer]
		MaxChunkBytes uint64
	}
	TransferHandleOpRequest struct {
		RemoteCall
		Privilege uctrans.PrivilegeOptions
		Handle    plan.ManagedHandle[plan.KindTransfer]
		Reason    string
	}
	ResumeTransferRequest struct {
		RemoteCall
		Privilege uctrans.PrivilegeOptions
		uctrans.TransferSessionOptions
		TransferID   security.OperationID
		StartNextGen bool
	}
	RecoverTransferRequest struct {
		RemoteCall
		Privilege         uctrans.PrivilegeOptions
		TransferID        security.OperationID
		PruneSuperseded   bool
		LocalRootForClean algebraic.Option[pathalg.LocalDir]
	}
	InspectTransferRequest struct {
		RemoteCall
		Privilege  uctrans.PrivilegeOptions
		TransferID security.OperationID
		Handle     algebraic.Option[plan.ManagedHandle[plan.KindTransfer]]
	}
	BatchExecRequest struct {
		CallOptions
		Targets                  []ucinv.ResolvedTarget
		Selector                 algebraic.Option[playbook.TargetSelector]
		Selection                algebraic.Option[resolver.SelectionRequest]
		CLIOptions               option.OptionLayer
		AllowDNSResolve          bool
		AllowAdHocRules          bool
		ExcludeNodes             []inventory.NodeID
		ExcludeTags              []inventory.Tag
		Command                  execution.CommandPlan
		CommandIntent            algebraic.Option[execution.CommandIntent]
		ExecutionOverride        algebraic.Option[execution.LaunchProfile]
		Privilege                algebraic.Option[inventory.PrivilegePolicy]
		UseNodePrivilegeFallback bool
		PrivilegeTargetUser      algebraic.Option[option.Username]
		PrivilegePasswordRef     algebraic.Option[secret.Ref]
		PrivilegePromptMode      ports.PrivilegePromptMode
		Concurrency              int
		MaxOutputBytes           uint64
		OutputDir                algebraic.Option[pathalg.LocalDir]
		FailFast                 bool
		NodeStreams              map[inventory.NodeID]*events.OperationStream
		NodeStreamFactory        ucauto.NodeStreamFactory
		OutputTransform          func([]byte) []byte
		OnTargetsResolved        func(labels map[inventory.NodeID]string)
	}
	PlaybookRequest struct {
		CallOptions
		Playbook                 playbook.Playbook
		Targets                  []ucinv.ResolvedTarget
		Selection                algebraic.Option[resolver.SelectionRequest]
		CLIOptions               option.OptionLayer
		AllowDNSResolve          bool
		AllowAdHocRules          bool
		DefaultProfile           algebraic.Option[execution.LaunchProfile]
		Privilege                algebraic.Option[inventory.PrivilegePolicy]
		UseNodePrivilegeFallback bool
		PrivilegePasswordRef     algebraic.Option[secret.Ref]
		PrivilegeTargetUser      algebraic.Option[option.Username]
		PrivilegePromptMode      ports.PrivilegePromptMode
		ScopedSourceRoot         algebraic.Option[pathalg.LocalDir]
		Concurrency              int
		Timeout                  algebraic.Option[algebraic.Duration]
		ExtraVars                map[string]string
		NodeStreams              map[inventory.NodeID]*events.OperationStream
		NodeStreamFactory        ucauto.NodeStreamFactory
	}
	MetricsStreamRequest struct {
		RemoteCall
		Profile                  algebraic.Option[execution.LaunchProfile]
		Interval, Timeout        algebraic.Option[algebraic.Duration]
		MaxSamples, TopProcesses int
		SortBy                   algebraic.Option[ucobs.ProcessSortBy]
		OnFrame                  func(ucobs.HostMetricsFrame)
	}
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
	GUIExecRequest struct {
		RemoteCall
		Profile  algebraic.Option[execution.LaunchProfile]
		Spec     ucobs.GUIActionSpec
		Artifact algebraic.Option[ucobs.GUIArtifactDest]
		Timeout  algebraic.Option[algebraic.Duration]
	}
	OpenGUISessionRequest struct {
		RemoteCall
		Spec ucobs.GUISessionSpec
	}
	ListDockerContainersRequest struct {
		RemoteCall
		IncludeStopped bool
		MaxContainers  int
		Profile        algebraic.Option[execution.LaunchProfile]
		Timeout        algebraic.Option[algebraic.Duration]
	}
)
