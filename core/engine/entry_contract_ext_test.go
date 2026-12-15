package engine_test

import (
	"context"
	"errors"
	"io/fs"
	"testing"
	"time"

	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/domain/fsm"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/domain/playbook"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/core/events"
)

type entryRootEngineContract interface {
	Close(context.Context) error
	IsClosed() bool
	IsHalted() bool
	HaltInfo() (engine.HaltInfo, bool)
	SystemBus() *events.SystemBus
	NewOperationStream(context.Context, int) (*events.OperationStream, error)
	NewProjection(context.Context, engine.ProjectionConfig) (*engine.Projection, error)
	ReconcileCrashedAudits(context.Context) (engine.ReconcileReport, error)
	NewMCPServer(engine.MCPConfig) (*engine.MCPServer, error)
	Inventory() *engine.InventoryFacade
	Vault() *engine.VaultFacade
	Session() *engine.SessionFacade
	Transfer() *engine.TransferFacade
	Automation() *engine.AutomationFacade
	Observability() *engine.ObservabilityFacade
}

type entryInventoryFacadeContract interface {
	LookupHost(context.Context, string, engine.InventoryQueryRequest) (inventory.Host, engine.Revision, error)
	ResolvePendingEnrollmentTarget(context.Context, *engine.PendingEnrollmentLease, option.OptionLayer) (engine.ResolvedTarget, error)
	ProbePendingEnrollmentTarget(context.Context, *engine.PendingEnrollmentLease, engine.ProbePendingEnrollmentRequest) (inventory.KeyFingerprint, error)
	CheckSecretReferences(context.Context, engine.SecretRefCheckRequest) ([]inventory.SecretReference, error)
	WithPendingEnrollment(context.Context, engine.PendingEnrollmentRequest, func(context.Context, *engine.PendingEnrollmentLease) error) (engine.PendingEnrollmentResult, error)
	UpsertManagedNodeBundle(context.Context, engine.UpsertManagedNodeBundleRequest) (engine.MutationResult, error)
	RememberTarget(context.Context, engine.RememberTargetRequest) (engine.RememberTargetResult, error)
}

type entryVaultFacadeContract interface {
	DefaultVaultStore() string
	ControlledStores() []string
	FindSecretReferences(context.Context, engine.FindSecretReferencesRequest) ([]inventory.SecretReference, error)
	RotateSecret(context.Context, engine.RotateSecretRequest, *secret.SecretBox) (engine.SagaResult, error)
	DoctorFix(context.Context, engine.DoctorFixRequest) (engine.DoctorFixReport, error)
	EnrollTOTP(context.Context, engine.EnrollTOTPRequest, *secret.SecretBox) (engine.EnrollTOTPResult, error)
	EnrollChallenge(context.Context, engine.EnrollChallengeRequest) (engine.EnrollChallengeResult, error)
	EnsureVaultStoreUnlockedInteractive(context.Context, string) error
}

type entrySessionFacadeContract interface {
	ResolveTarget(context.Context, engine.ResolveTargetRequest) (engine.ResolvedTarget, error)
	ResolveExecutionProfile(engine.ExecutionInheritanceSpec) (execution.LaunchProfile, error)
	CanSuspendProcessGroup() (security.Verdict, error)
	Exec(context.Context, engine.ExecRequest) (execution.ExecutionOutcome, error)
	ExecPrivileged(context.Context, engine.PrivilegeExecRequest) (execution.ExecutionOutcome, error)
	RunLocalShellCommand(context.Context, engine.InteractiveLocalShellCommandRequest) (execution.ExitStatus, error)
	RunInteractiveLocalShell(context.Context, engine.InteractiveLocalShellRequest) (execution.ExitStatus, error)
	ProbePrivilegeMethod(context.Context, engine.ProbeShellRequest) (engine.PrivilegeMethod, error)
	PlanSSHPolicyActivation(option.EffectivePolicy, bool) (engine.SSHPolicyPlan, error)
	ActivateSSHPolicyForwards(context.Context, engine.ActivateSSHForwardsRequest) (engine.SSHForwardsActivationResult, error)
	RunExplicitSSHSession(context.Context, engine.ExplicitSSHSessionRequest) (execution.ExecutionOutcome, error)
	RunStdioForward(context.Context, engine.StdioForwardRequest) (execution.ExecutionOutcome, error)
	RunSubsystem(context.Context, engine.SubsystemRequest) (execution.ExecutionOutcome, error)
	ExecuteLocalCommand(context.Context, engine.LocalCommandRequest) (engine.ProcessResult, error)
	StartForward(context.Context, engine.StartForwardRequest) (engine.ForwardInfo, error)
	StartControlMaster(context.Context, engine.ControlMasterRequest) (engine.ControlMasterInfo, error)
	QueryMuxConnInfo(context.Context, engine.MuxControlRequest) (engine.MuxConnInfo, error)
	QueryMuxChannels(context.Context, engine.MuxControlRequest) (engine.ActiveChannelSnapshot, error)
	ControlMux(context.Context, engine.MuxControlRequest) (engine.MuxControlResponse, error)
	InspectPTY(context.Context, plan.ManagedHandle[plan.KindPTY]) (engine.PTYStatus, error)
}

type entryTransferFacadeContract interface {
	RecoverAllTransfers(context.Context, engine.RecoverAllTransfersRequest) (engine.RecoverAllResult, error)
	SCPUpload(context.Context, engine.SCPUploadRequest) (engine.SCPUploadResult, error)
	SCPDownload(context.Context, engine.SCPDownloadRequest) (engine.SCPDownloadResult, error)
	StatRemoteVFS(context.Context, engine.RemotePathOpRequest) (engine.RemoteStatVFS, error)
	RemoveRemoteTree(context.Context, engine.RemoveRemoteTreeRequest) (engine.RemoveTreeResult, error)
	CopyRemoteTree(context.Context, engine.CopyRemoteTreeRequest) (engine.CopyTreeResult, error)
	OpenSFTPSession(context.Context, engine.OpenSFTPSessionRequest) (*engine.SFTPSession, error)
	StartTransfer(context.Context, engine.StartTransferRequest) (engine.TransferHandleInfo, error)
}

type entryAutomationFacadeContract interface {
	BatchExec(context.Context, engine.BatchExecRequest) (engine.BatchExecReport, error)
	RunPlaybook(context.Context, engine.PlaybookRequest) (engine.PlaybookRunResult, error)
}

type entryObservabilityFacadeContract interface {
	StreamMetrics(context.Context, engine.MetricsStreamRequest) (engine.MetricsStreamResult, error)
	StreamLogs(context.Context, engine.LogStreamRequest) (engine.LogStreamResult, error)
	ExecuteGUI(context.Context, engine.GUIExecRequest) (engine.GUIExecResult, error)
	OpenGUISession(context.Context, engine.OpenGUISessionRequest) (engine.GUISessionInfo, error)
	ListDockerContainers(context.Context, engine.ListDockerContainersRequest) (engine.ListDockerContainersResult, error)
}

var (
	_ entryRootEngineContract          = (*engine.Engine)(nil)
	_ entryInventoryFacadeContract     = (*engine.InventoryFacade)(nil)
	_ entryVaultFacadeContract         = (*engine.VaultFacade)(nil)
	_ entrySessionFacadeContract       = (*engine.SessionFacade)(nil)
	_ entryTransferFacadeContract      = (*engine.TransferFacade)(nil)
	_ entryAutomationFacadeContract    = (*engine.AutomationFacade)(nil)
	_ entryObservabilityFacadeContract = (*engine.ObservabilityFacade)(nil)
	_ entrySFTPSessionContract         = (*engine.SFTPSession)(nil)
)

type entrySFTPSessionContract interface {
	Close(context.Context) error
	IsClosed() bool
	IsValid() bool
	IsPrivileged() bool
	Disconnected() <-chan struct{}
	DisconnectErr() error
	NodeID() string
	Target() engine.ResolvedTarget
	Privilege() engine.TransferPrivilegeOptions
	TargetSummary() engine.SFTPSessionSummary
	NewOperationStream(context.Context, int) (*events.OperationStream, error)
	RealPath(context.Context, pathalg.RemotePath) (pathalg.RemotePath, error)
	Stat(context.Context, pathalg.RemotePath, bool) (engine.RemoteFileStat, error)
	StatVFS(context.Context, pathalg.RemotePath) (engine.RemoteStatVFS, error)
	ListDir(context.Context, pathalg.RemotePath) (engine.ListDirResult, error)
	ReadLink(context.Context, pathalg.RemotePath) (string, error)
	ReadFile(context.Context, pathalg.RemotePath, int64) (engine.ReadFileResult, error)
	WriteFile(context.Context, engine.SFTPWriteFileRequest) (engine.WriteFileResult, error)
	MkdirAll(context.Context, pathalg.RemotePath, algebraic.Option[fs.FileMode]) error
	Remove(context.Context, pathalg.RemotePath) error
	RemoveDir(context.Context, pathalg.RemotePath) error
	RemoveTree(context.Context, engine.SFTPRemoveTreeRequest) (engine.RemoveTreeResult, error)
	Rename(context.Context, pathalg.RemotePath, pathalg.RemotePath, bool) error
	CopyFile(context.Context, engine.SFTPCopyFileRequest) (engine.CopyRemoteFileResult, error)
	CopyTree(context.Context, engine.SFTPCopyTreeRequest) (engine.CopyTreeResult, error)
	Chmod(context.Context, pathalg.RemotePath, fs.FileMode) error
	Chtimes(context.Context, pathalg.RemotePath, time.Time, time.Time) error
	Upload(context.Context, engine.SFTPUploadRequest) (engine.SCPUploadResult, error)
	Download(context.Context, engine.SFTPDownloadRequest) (engine.SCPDownloadResult, error)
	Exec(context.Context, engine.SFTPExecRequest) (execution.ExecutionOutcome, error)
	OpenShell(context.Context, engine.SFTPOpenShellRequest) (execution.ExecutionOutcome, error)
	LocalFsOp(context.Context, engine.LocalFsOpRequest) (engine.LocalFsOpResult, error)
	RunLocalShellCommand(context.Context, engine.InteractiveLocalShellCommandRequest) (execution.ExitStatus, error)
	RunInteractiveLocalShell(context.Context, engine.InteractiveLocalShellRequest) (execution.ExitStatus, error)
}

func requireEntryValid[T interface{ IsValid() bool }](t *testing.T, label string, fn func() (T, error)) T {
	t.Helper()
	v, err := fn()
	if err != nil || !v.IsValid() {
		t.Fatalf("%s 失败: val=%+v err=%v", label, v, err)
	}
	return v
}

func requireEntryEq[T comparable](t *testing.T, label string, got T, err error, want T) {
	t.Helper()
	if err != nil || got != want {
		t.Fatalf("%s 失配: got=%v want=%v err=%v", label, got, want, err)
	}
}

func TestEntryContract_PureEngineConstructorsAndEnums(t *testing.T) {
	_ = conc.NewCtxMutex()
	var _ *events.OperationStream

	assertEntryCoreAuthAndTerminalConstructors(t)
	assertEntryPolicyAndAnchorConstructors(t)
	assertEntryForwardAndMuxConstructors(t)
	assertEntryTransferConstructors(t)
	assertEntryObsAndGUIConstructors(t)
	assertEntryCoreEnumSwitches(t)
	assertEntryObsAndGUISwitches(t)
}

func assertEntryCoreAuthAndTerminalConstructors(t *testing.T) {
	t.Helper()
	requireEntryValid(t, "NewSecretPromptRequest", func() (engine.SecretPromptRequest, error) {
		return engine.NewSecretPromptRequest(engine.SecretPromptRequestSpec{Title: "Unlock", Prompt: "Passphrase", Subject: "vault"})
	})
	if _, err := engine.NewSecretPromptRequest(engine.SecretPromptRequestSpec{}); !errors.Is(err, engine.ErrInvalidRequest) {
		t.Fatalf("非法 SecretPromptRequest 期望 ErrInvalidRequest，实际=%v", err)
	}
	vs, err := engine.ParseVaultState("unlocked")
	requireEntryEq(t, "ParseVaultState", vs, err, engine.VaultStateUnlocked)
	pm, err := engine.ParsePrivilegeMethod("sudo")
	requireEntryEq(t, "ParsePrivilegeMethod", pm, err, engine.PrivilegeMethodSudo)
	ppm, err := engine.ParsePrivilegePromptMode("force")
	requireEntryEq(t, "ParsePrivilegePromptMode", ppm, err, engine.PrivilegePromptForce)
	psm, err := engine.ParsePrivilegeStreamMode("command")
	requireEntryEq(t, "ParsePrivilegeStreamMode", psm, err, engine.PrivilegeStreamModeCommand)
	nodeRef := requireEntryValid(t, "ParseRef(node)", func() (secret.Ref, error) { return secret.ParseRef("vault/node-priv") })
	reqRef := requireEntryValid(t, "ParseRef(req)", func() (secret.Ref, error) { return secret.ParseRef("vault/req-priv") })
	if got := engine.ResolveEffectivePrivilegePasswordRef(algebraic.None[secret.Ref](), engine.PrivilegePromptForce, algebraic.Some(nodeRef)); got.IsSome() {
		t.Fatalf("Force 必须压制节点 PrivilegePasswordRef，实际=%+v", got)
	}
	if got, ok := engine.ResolveEffectivePrivilegePasswordRef(algebraic.Some(reqRef), engine.PrivilegePromptForce, algebraic.Some(nodeRef)).Get(); !ok || !got.Equal(reqRef) {
		t.Fatalf("显式 RequestRef 优先级最高，实际=(%+v, %v)", got, ok)
	}
	if got, ok := engine.ResolveEffectivePrivilegePasswordRef(algebraic.None[secret.Ref](), engine.PrivilegePromptDeny, algebraic.Some(nodeRef)).Get(); !ok || !got.Equal(nodeRef) {
		t.Fatalf("Deny 未指定 RequestRef 时应保留节点 PrivilegePasswordRef，实际=(%+v, %v)", got, ok)
	}
	cmd := requireEntryValid(t, "NewCommandPlan", func() (execution.CommandPlan, error) {
		return execution.NewCommandPlan(execution.CommandPlanSpec{Kind: execution.PlanKindCommand, Profile: execution.DefaultServerLaunchProfile(), Command: "id"})
	})
	requireEntryValid(t, "NewPrivilegeRequest", func() (engine.PrivilegeRequest, error) {
		return engine.NewPrivilegeRequest(engine.PrivilegeRequestSpec{Method: pm, Command: cmd})
	})
	requireEntryValid(t, "ParseRevision", func() (engine.Revision, error) { return engine.ParseRevision("rev-001") })
	requireEntryValid(t, "NewTerminalSize", func() (engine.TerminalSize, error) { return engine.NewTerminalSize(120, 40) })
	if _, err := engine.NewTerminalSize(0, 0); !errors.Is(err, engine.ErrInvalidRequest) {
		t.Fatalf("零尺寸 TerminalSize 期望 ErrInvalidRequest，实际=%v", err)
	}
}

func assertEntryPolicyAndAnchorConstructors(t *testing.T) {
	t.Helper()
	rft, err := engine.ParseRemoteFileType("regular")
	requireEntryEq(t, "ParseRemoteFileType", rft, err, engine.RemoteFileRegular)
	requireEntryValid(t, "NewRemoteFileAnchor", func() (engine.RemoteFileAnchor, error) { return engine.NewRemoteFileAnchor(rft, true, 1, 42) })
	sev, err := engine.ParseDoctorSeverity("warn")
	requireEntryEq(t, "ParseDoctorSeverity", sev, err, engine.DoctorSeverityWarn)
	p, err := engine.ParsePolicyProfile("strict_agent")
	requireEntryEq(t, "ParsePolicyProfile", p, err, engine.PolicyProfileStrictAgent)
	tty, err := engine.ParseRequestTTYMode("force")
	requireEntryEq(t, "ParseRequestTTYMode", tty, err, engine.RequestTTYForce)
}

func assertEntryForwardAndMuxConstructors(t *testing.T) {
	t.Helper()
	dir, err := engine.ParseForwardDirection("local")
	requireEntryEq(t, "ParseForwardDirection", dir, err, engine.ForwardLocal)
	ek, err := engine.ParseForwardEndpointKind("tcp")
	requireEntryEq(t, "ParseForwardEndpointKind", ek, err, engine.ForwardEndpointTCP)
	requireEntryValid(t, "NewForwardSpec", func() (engine.ForwardSpec, error) {
		return engine.NewForwardSpec(dir, "127.0.0.1:8080", "127.0.0.1:80")
	})
	requireEntryValid(t, "NewTypedForwardSpec", func() (engine.ForwardSpec, error) {
		return engine.NewTypedForwardSpec(dir, ek, "127.0.0.1:8081", ek, "127.0.0.1:80")
	})
	tm, err := engine.ParseTUNMode("point_to_point")
	requireEntryEq(t, "ParseTUNMode", tm, err, engine.TUNModePointToPoint)
	tun := requireEntryValid(t, "NewTUNSpec", func() (engine.TUNSpec, error) { return engine.NewTUNSpec(tm, engine.TUNUnitAny, 0) })
	requireEntryValid(t, "NewForwardTUNSpec", func() (engine.ForwardSpec, error) { return engine.NewForwardTUNSpec(tun) })
	defBindOpts := engine.DefaultForwardBindOptions()
	if !defBindOpts.IsValid() || defBindOpts.GatewayPorts() != option.GatewayPortsUnset ||
		defBindOpts.StreamLocalBindUnlink().IsSome() || defBindOpts.StreamLocalBindMask().IsSome() {
		t.Fatalf("DefaultForwardBindOptions 失配: %+v", defBindOpts)
	}
	requireEntryValid(t, "NewForwardBindOptions", func() (engine.ForwardBindOptions, error) {
		return engine.NewForwardBindOptions(engine.ForwardBindOptionsSpec{GatewayPorts: option.GatewayPortsYes})
	})
	if _, err := engine.NewForwardBindOptions(engine.ForwardBindOptionsSpec{GatewayPorts: option.GatewayPortsMode(99)}); !errors.Is(err, engine.ErrInvalidRequest) {
		t.Fatalf("非法 ForwardBindOptions 期望 ErrInvalidRequest，实际=%v", err)
	}
	act, err := engine.ParseMuxControlAction("check")
	requireEntryEq(t, "ParseMuxControlAction", act, err, engine.MuxActionCheck)
}

func assertEntryTransferConstructors(t *testing.T) {
	t.Helper()
	requireEntryValid(t, "NewTextEdit", func() (engine.TextEdit, error) { return engine.NewTextEdit("old", "new", false) })
	opPath := requireEntryValid(t, "ParseLocalSourcePath", func() (pathalg.LocalSourcePath, error) { return pathalg.ParseLocalSourcePath("/tmp/source.bin") })
	opSrc := requireEntryValid(t, "NewOperatorUploadSource", func() (engine.LocalUploadSource, error) {
		return engine.NewOperatorUploadSource(opPath, pathalg.SymlinkReject)
	})
	requireEntryEq(t, "opSrc.Kind", opSrc.Kind(), nil, engine.LocalUploadSourceOperator)
	rootDir := requireEntryValid(t, "ParseLocalDir", func() (pathalg.LocalDir, error) { return pathalg.ParseLocalDir("/tmp") })
	relDest := requireEntryValid(t, "ParseLocalRootedDest", func() (pathalg.LocalRootedDest, error) { return pathalg.ParseLocalRootedDest("sub/file.txt") })
	scSrc := requireEntryValid(t, "NewScopedUploadSource", func() (engine.LocalUploadSource, error) {
		return engine.NewScopedUploadSource(rootDir, relDest)
	})
	requireEntryEq(t, "scSrc.Kind", scSrc.Kind(), nil, engine.LocalUploadSourceScoped)
}

func assertEntryObsAndGUIConstructors(t *testing.T) {
	t.Helper()
	lk, err := engine.ParseLogTargetKind("file")
	requireEntryEq(t, "ParseLogTargetKind", lk, err, engine.LogTargetFile)
	rp := requireEntryValid(t, "ParseRemotePath", func() (pathalg.RemotePath, error) { return pathalg.ParseRemotePath("/var/log/app.log") })
	requireEntryValid(t, "NewFileLogTarget", func() (engine.LogTarget, error) { return engine.NewFileLogTarget(rp) })
	requireEntryValid(t, "NewDockerLogTarget", func() (engine.LogTarget, error) { return engine.NewDockerLogTarget("nginx") })
	ga, err := engine.ParseGUIActionKind("click")
	requireEntryEq(t, "ParseGUIActionKind", ga, err, engine.GUIActionClick)
	gs, err := engine.ParseGUISessionKind("vnc")
	requireEntryEq(t, "ParseGUISessionKind", gs, err, engine.GUISessionVNC)
	sd, err := engine.ParseScrollDirection("down")
	requireEntryEq(t, "ParseScrollDirection", sd, err, engine.ScrollDown)
	ps, err := engine.ParseProcessSortBy("cpu")
	requireEntryEq(t, "ParseProcessSortBy", ps, err, engine.ProcessSortCPU)
}

func assertEnumSet[T comparable](t *testing.T, label string, vals ...T) {
	t.Helper()
	seen := make(map[T]bool, len(vals))
	for _, v := range vals {
		if seen[v] {
			t.Fatalf("%s 含重复枚举值: %v", label, v)
		}
		seen[v] = true
	}
}

func assertEntryCoreEnumSwitches(t *testing.T) {
	t.Helper()
	assertEnumSet(t, "VaultState", engine.VaultStateInvalid, engine.VaultStateUninitialized, engine.VaultStateLocked, engine.VaultStateUnlocked)
	assertEnumSet(t, "PrivilegeMethod", engine.PrivilegeMethodInvalid, engine.PrivilegeMethodSudo, engine.PrivilegeMethodSu, engine.PrivilegeMethodDoas)
	assertEnumSet(t, "PrivilegeStreamMode", engine.PrivilegeStreamModeInvalid, engine.PrivilegeStreamModeInteractiveShell, engine.PrivilegeStreamModeSFTPServer, engine.PrivilegeStreamModeCommand)
	assertEnumSet(t, "PrivilegePromptMode", engine.PrivilegePromptUnset, engine.PrivilegePromptOnDemand, engine.PrivilegePromptForce, engine.PrivilegePromptDeny)
	assertEnumSet(t, "ForwardDirection", engine.ForwardDirectionInvalid, engine.ForwardLocal, engine.ForwardRemote, engine.ForwardDynamic, engine.ForwardTUN)
	assertEnumSet(t, "ForwardEndpointKind", engine.ForwardEndpointInvalid, engine.ForwardEndpointTCP, engine.ForwardEndpointUnix)
	assertEnumSet(t, "TUNMode", engine.TUNModeInvalid, engine.TUNModePointToPoint, engine.TUNModeEthernet)
	assertEnumSet(
		t,
		"MuxControlAction",
		engine.MuxActionInvalid,
		engine.MuxActionCheck,
		engine.MuxActionForward,
		engine.MuxActionCancel,
		engine.MuxActionExit,
		engine.MuxActionStop,
		engine.MuxActionProxy,
		engine.MuxActionConnInfo,
		engine.MuxActionChannels,
	)
	assertEnumSet(t, "RemoteFileType", engine.RemoteFileTypeInvalid, engine.RemoteFileRegular, engine.RemoteFileDir, engine.RemoteFileSymlink, engine.RemoteFileOther)
	assertEnumSet(t, "DoctorSeverity", engine.DoctorSeverityInvalid, engine.DoctorSeverityInfo, engine.DoctorSeverityWarn, engine.DoctorSeverityError)
	assertEnumSet(t, "LocalUploadSourceKind", engine.LocalUploadSourceInvalid, engine.LocalUploadSourceOperator, engine.LocalUploadSourceScoped)
}

func assertEntryObsAndGUISwitches(t *testing.T) {
	t.Helper()
	assertEnumSet(t, "LogTargetKind", engine.LogTargetInvalid, engine.LogTargetFile, engine.LogTargetDocker)
	assertEnumSet(t, "ProcessSortBy", engine.ProcessSortInvalid, engine.ProcessSortCPU, engine.ProcessSortMem)
	assertEnumSet(
		t,
		"GUIActionKind",
		engine.GUIActionInvalid,
		engine.GUIActionScreenshot,
		engine.GUIActionClick,
		engine.GUIActionDoubleClick,
		engine.GUIActionRightClick,
		engine.GUIActionMove,
		engine.GUIActionDrag,
		engine.GUIActionScroll,
		engine.GUIActionType,
		engine.GUIActionKey,
	)
	assertEnumSet(t, "ScrollDirection", engine.ScrollDirectionInvalid, engine.ScrollUp, engine.ScrollDown, engine.ScrollLeft, engine.ScrollRight)
	assertEnumSet(t, "GUISessionKind", engine.GUISessionInvalid, engine.GUISessionX11, engine.GUISessionVNC)
}

func TestEntryContract_ReturnSubtypesSentinelsAndEntrySignatures(t *testing.T) {
	var (
		_ engine.Revision
		_ engine.DurabilityOutcome
		_ engine.InventorySnapshot
		_ engine.ReconcileReport
		_ engine.VaultStatus
		_ engine.ShellProbeResult
		_ engine.RemoteFileStat
		_ engine.RemoteDirEntry
		_ engine.MuxControlResponse
		_ engine.MuxConnInfo
		_ engine.ActiveForwardSnapshot
		_ engine.ActiveChannelSnapshot
		_ engine.ProcessResult
		_ engine.DiagnosticEvent
		_ engine.DiagnosticSink
		_ engine.ContextReader
		_ engine.PrivilegePromptMode
		_ engine.HandleStatus
		_ engine.ResolvedTarget
		_ engine.MutationResult
		_ engine.ImportPreview
		_ engine.ImportResult
		_ engine.InventoryDoctorRep
		_ engine.CredentialDoctorRep
		_ engine.DoctorFinding
		_ engine.RetainedSecret
		_ engine.GCUnreferencedResult
		_ engine.SagaResult
		_ engine.PendingEnrollmentResult
		_ engine.EnrollEncryptedPrivateKeyResult
		_ engine.PTYReadRequest
		_ engine.PTYReadResult
		_ engine.PTYStatus
		_ engine.ForwardInfo
		_ engine.ForwardStatus
		_ engine.ForwardBindOptionsSpec
		_ engine.ForwardBindOptions
		_ engine.ForwardActivationFailure
		_ engine.SSHForwardsActivationResult
		_ engine.ControlMasterInfo
		_ engine.ControlMasterStatus
		_ engine.TransferSessionOptions
		_ engine.SCPUploadResult
		_ engine.SCPDownloadResult
		_ engine.ReadFileResult
		_ engine.WriteFileResult
		_ engine.PatchFileResult
		_ engine.ListDirResult
		_ engine.TransferHandleInfo
		_ engine.WriteTransferChunkRes
		_ engine.PullTransferChunkResult
		_ engine.CommitTransferResult
		_ engine.TransferRecoveryResult
		_ engine.TransferRecoveryEntry
		_ engine.RecoverAllResult
		_ engine.TransferStatusSnapshot
		_ engine.NodeStreamFactory
		_ engine.BatchNodeResult
		_ engine.BatchExecReport
		_ engine.PlaybookRunResult
		_ engine.DiskMetric
		_ engine.ProcessMetric
		_ engine.HostMetricsFrame
		_ engine.ProcessedScreenshot
		_ engine.OperationView
		_ engine.MetricPoint
		_ engine.LogEntry
		_ engine.DiagnosticRecord
		_ engine.PoolRecord
		_ engine.ProjectionSnapshot
		_ engine.MetricsStreamResult
		_ engine.LogStreamResult
		_ engine.GUIExecResult
		_ engine.GUISessionInfo
		_ engine.GUISessionStatus
		_ engine.TransferRecSummary
		_ engine.MCPStartupReport
		_ engine.ReferenceConflict
		_ engine.HaltInfo
		_ netaddr.Endpoint
		_ fsm.TransferStateKind
		_ playbook.Playbook
		_ time.Time
	)

	sentinels := []error{
		engine.ErrNilContext, engine.ErrInvalidConfig, engine.ErrEngineNotInitialized, engine.ErrEngineClosed, engine.ErrEngineHalted,
		engine.ErrInvalidRequest, engine.ErrInvalidProfile, engine.ErrInvalidRequestTTY,
		engine.ErrReconcilerUnavailable, engine.ErrVaultUnavailable, engine.ErrMCPServerNotInitialized, engine.ErrProjectionNotInitialized,
		engine.ErrApprovalRequired, engine.ErrApprovalCanceled, engine.ErrApprovalExpired, engine.ErrApprovalRejected, engine.ErrAuthorizationDenied, engine.ErrScopeEscalated,
		engine.ErrNotFound, engine.ErrAlreadyExists, engine.ErrRevisionConflict, engine.ErrStillReferenced, engine.ErrImportConflict,
		engine.ErrUncertainDurability, engine.ErrOutcomeUnknown, engine.ErrVaultLocked, engine.ErrSecretNotFound, engine.ErrAuthFailed,
		engine.ErrHostKeyUnknown, engine.ErrHostKeyMismatch, engine.ErrHostKeyRevoked, engine.ErrDialFailed,
		engine.ErrControlMasterDisabled, engine.ErrMuxUnavailable, engine.ErrHandleNotFound, engine.ErrHandleRevoked,
		engine.ErrInteractionUnavailable, engine.ErrInteractionCanceled, engine.ErrRemoteAnchorMismatch, engine.ErrRemoteIsDir,
		engine.ErrNotRegularFile, engine.ErrPatchConflict, engine.ErrDigestMismatch, engine.ErrSymlinkRejected,
		engine.ErrCorruptData, engine.ErrLimitExceeded, engine.ErrUnsupported,
		engine.ErrAmbiguousTarget, engine.ErrEscapeDisconnected,
		engine.ErrNoTargets, engine.ErrAuditPostWrite,
	}
	assertEnumSet(t, "engine.Err*", sentinels...)
	if rc, ok := engine.ExtractReferenceConflict(nil); ok || rc.IsValid() {
		t.Fatalf("ExtractReferenceConflict(nil) 必须失败关闭")
	}
	assertEntryM1T4Contracts(t)
}

func assertEntryM1T4Contracts(t *testing.T) {
	t.Helper()
	var (
		_ engine.InteractiveVaultOpRequest
		_ engine.ExecutionInheritanceSpec
		_ engine.TargetNodeSpec
		_ engine.TargetNode
		_ engine.ProfileMutationRequest
		_ engine.SetDefaultIdentityRequest
		_ engine.ActivateSSHForwardsRequest
		_ engine.ExplicitSSHSessionRequest
		_ = engine.AssetKindProfile
		_ = engine.StartForwardRequest{BindOptions: algebraic.Some(engine.DefaultForwardBindOptions())}
		_ = engine.InventoryDoctorRequest{LegacyConfigDetectedPath: "/tmp/xops_config.yaml"}
		_ = engine.VaultOpRequest{Store: "alpha"}
	)
	var invDoc engine.InventoryDoctorRep
	if invDoc.StoreStatuses != nil {
		t.Fatalf("零值 InventoryDoctorRep.StoreStatuses 期望 nil")
	}
	var zeroPlan engine.SSHPolicyPlan
	zeroTTY := zeroPlan.RequestTTY()
	if zeroPlan.IsValid() || !zeroPlan.IsZero() || zeroTTY != engine.RequestTTYUnset ||
		zeroPlan.SessionType() != option.SessionTypeUnset || zeroPlan.EscapeChar().IsValid() || zeroPlan.ForkAfterAuth() || zeroPlan.AutoSpawnControlMaster() {
		t.Fatalf("零值 SSHPolicyPlan 必须失败关闭: plan=%+v tty=%v", zeroPlan, zeroTTY)
	}
	requireEntryValid(t, "NewDiagnosticEvent", func() (engine.DiagnosticEvent, error) {
		return engine.NewDiagnosticEvent(engine.DiagnosticEventSpec{Level: engine.DiagnosticLevelMin, Scope: "cli", Message: "ok"})
	})
	requireEntryValid(t, "NewProcessResult", func() (engine.ProcessResult, error) {
		return engine.NewProcessResult(engine.ProcessResultSpec{ExitStatus: execution.NewExitCode(0)})
	})
	requireEntryValid(t, "NewActiveChannelSnapshot", func() (engine.ActiveChannelSnapshot, error) {
		return engine.NewActiveChannelSnapshot(engine.ActiveChannelSnapshotSpec{ActiveSessions: 1})
	})
	var zeroAct engine.SSHForwardsActivationResult
	var zeroFail engine.ForwardActivationFailure
	if zeroAct.IsValid() || !zeroAct.IsZero() || zeroAct.Started() != nil || zeroAct.Failed() != nil || zeroFail.IsValid() || !zeroFail.IsZero() || zeroFail.Err() != nil {
		t.Fatalf("零值 SSHForwardsActivationResult/ForwardActivationFailure 必须失败关闭")
	}
	var zeroTarget engine.ResolvedTarget
	if zeroTarget.NodeExecution().IsSome() || zeroTarget.Privilege().IsSome() || zeroTarget.PrivilegePasswordRef().IsSome() || zeroTarget.EffectiveDefaultProfile().IsValid() {
		t.Fatalf("零值 ResolvedTarget M1-T4 访问器必须失败关闭")
	}
	var nilMCP *engine.MCPServer
	if nilMCP.PublicURL() != "" {
		t.Fatalf("nil MCPServer.PublicURL 必须返回空串")
	}
	if _, err := nilMCP.ListenHTTP(context.Background(), "127.0.0.1:0"); !errors.Is(err, engine.ErrMCPServerNotInitialized) {
		t.Fatalf("nil MCPServer.ListenHTTP 期望 ErrMCPServerNotInitialized，实际=%v", err)
	}
	var zeroPol option.EffectivePolicy
	if _, err := engine.PlanSSHPolicyActivation(zeroPol, false); !errors.Is(err, engine.ErrInvalidRequest) {
		t.Fatalf("零值 EffectivePolicy PlanSSHPolicyActivation 期望 ErrInvalidRequest，实际=%v", err)
	}
	if _, err := engine.NewTargetNode(engine.TargetNodeSpec{}); !errors.Is(err, engine.ErrInvalidRequest) {
		t.Fatalf("零值 NewTargetNode 期望 ErrInvalidRequest，实际=%v", err)
	}
	assertEntrySFTPSessionZeroContracts(t)
}

func assertEntrySFTPSessionZeroContracts(t *testing.T) {
	t.Helper()
	vfs := requireEntryValid(t, "NewRemoteStatVFS", func() (engine.RemoteStatVFS, error) {
		return engine.NewRemoteStatVFS(engine.RemoteStatVFSSpec{BlockSize: 4096, TotalBlocks: 100, AvailableBlocks: 60})
	})
	if vfs.AvailableBytes() != 60*4096 || vfs.TotalBytes() != 100*4096 {
		t.Fatalf("RemoteStatVFS 字节换算失配: avail=%d total=%d", vfs.AvailableBytes(), vfs.TotalBytes())
	}
	if _, err := engine.NewRemoteStatVFS(engine.RemoteStatVFSSpec{}); !errors.Is(err, engine.ErrInvalidRequest) {
		t.Fatalf("零值 NewRemoteStatVFS 期望 ErrInvalidRequest，实际=%v", err)
	}
	var (
		_ engine.InteractiveProcessIO
		_ engine.RemoveRemoteTreeRequest
		_ engine.CopyRemoteTreeRequest
		_ engine.OpenSFTPSessionRequest
		_ engine.SFTPSessionSummary
		_ engine.SFTPWriteFileRequest
		_ engine.SFTPRemoveTreeRequest
		_ engine.SFTPCopyFileRequest
		_ engine.SFTPCopyTreeRequest
		_ engine.SFTPUploadRequest
		_ engine.SFTPDownloadRequest
		_ engine.SFTPExecRequest
		_ engine.SFTPOpenShellRequest
	)
	var zeroSess engine.SFTPSession
	if zeroSess.IsValid() || !zeroSess.IsClosed() || zeroSess.IsPrivileged() || zeroSess.NodeID() != "" || zeroSess.Target().IsValid() {
		t.Fatalf("零值 SFTPSession 状态访问器必须失败关闭")
	}
	select {
	case <-zeroSess.Disconnected():
	default:
		t.Fatalf("零值 SFTPSession.Disconnected() 必须立即就绪")
	}
	if !errors.Is(zeroSess.DisconnectErr(), engine.ErrEngineNotInitialized) {
		t.Fatalf("零值 SFTPSession.DisconnectErr 期望 ErrEngineNotInitialized，实际=%v", zeroSess.DisconnectErr())
	}
	if err := zeroSess.Close(context.Background()); !errors.Is(err, engine.ErrEngineNotInitialized) {
		t.Fatalf("零值 SFTPSession.Close 期望 ErrEngineNotInitialized，实际=%v", err)
	}
	rp, _ := pathalg.ParseRemotePath("/tmp")
	if _, err := zeroSess.RealPath(context.Background(), rp); !errors.Is(err, engine.ErrEngineNotInitialized) {
		t.Fatalf("零值 SFTPSession.RealPath 期望 ErrEngineNotInitialized，实际=%v", err)
	}
	assertEntrySubFacadesZeroFailClosed(t)
}

func assertEntrySubFacadesZeroFailClosed(t *testing.T) {
	t.Helper()
	var nilEng *engine.Engine
	var zeroEng engine.Engine
	assertInvZeroFailClosed(t, nilEng, &zeroEng)
	assertVaultZeroFailClosed(t, nilEng, &zeroEng)
	assertSessTransZeroFailClosed(t, nilEng, &zeroEng)
	assertAutoObsZeroFailClosed(t, nilEng, &zeroEng)
}

func assertInvZeroFailClosed(t *testing.T, nilEng, zeroEng *engine.Engine) {
	t.Helper()
	ctx := context.Background()
	var zeroInv engine.InventoryFacade
	for _, inv := range []*engine.InventoryFacade{nil, &zeroInv, nilEng.Inventory(), zeroEng.Inventory()} {
		if inv.SupportedImportFormats() != nil {
			t.Fatalf("未初始化 InventoryFacade.SupportedImportFormats 必须返回 nil")
		}
		if _, err := inv.GetInventorySnapshot(ctx, engine.InventoryQueryRequest{}); !errors.Is(err, engine.ErrEngineNotInitialized) {
			t.Fatalf("未初始化 InventoryFacade.GetInventorySnapshot 期望 ErrEngineNotInitialized，实际=%v", err)
		}
		if _, err := inv.WithPendingEnrollment(ctx, engine.PendingEnrollmentRequest{}, nil); !errors.Is(err, engine.ErrEngineNotInitialized) {
			t.Fatalf("未初始化 InventoryFacade.WithPendingEnrollment 期望 ErrEngineNotInitialized，实际=%v", err)
		}
	}
}

func assertVaultZeroFailClosed(t *testing.T, nilEng, zeroEng *engine.Engine) {
	t.Helper()
	ctx := context.Background()
	var zeroVlt engine.VaultFacade
	for _, vlt := range []*engine.VaultFacade{nil, &zeroVlt, nilEng.Vault(), zeroEng.Vault()} {
		if vlt.DefaultVaultStore() != "" || vlt.ControlledStores() != nil {
			t.Fatalf("未初始化 VaultFacade 状态访问器必须返回零值")
		}
		if _, err := vlt.VaultStatus(ctx, engine.VaultOpRequest{}); !errors.Is(err, engine.ErrEngineNotInitialized) {
			t.Fatalf("未初始化 VaultFacade.VaultStatus 期望 ErrEngineNotInitialized，实际=%v", err)
		}
		if err := vlt.WithSecret(ctx, engine.WithSecretRequest{}, nil); !errors.Is(err, engine.ErrEngineNotInitialized) {
			t.Fatalf("未初始化 VaultFacade.WithSecret 期望 ErrEngineNotInitialized，实际=%v", err)
		}
		if err := vlt.EnsureVaultStoreUnlockedInteractive(ctx, ""); !errors.Is(err, engine.ErrEngineNotInitialized) {
			t.Fatalf("未初始化 VaultFacade.EnsureVaultStoreUnlockedInteractive 期望 ErrEngineNotInitialized，实际=%v", err)
		}
	}
}

func assertSessTransZeroFailClosed(t *testing.T, nilEng, zeroEng *engine.Engine) {
	t.Helper()
	ctx := context.Background()
	var zeroSess engine.SessionFacade
	for _, sess := range []*engine.SessionFacade{nil, &zeroSess, nilEng.Session(), zeroEng.Session()} {
		if v, err := sess.CanSuspendProcessGroup(); v != security.VerdictDeny || !errors.Is(err, engine.ErrEngineNotInitialized) {
			t.Fatalf("未初始化 SessionFacade.CanSuspendProcessGroup 期望 (Deny, ErrEngineNotInitialized)，实际=(%v, %v)", v, err)
		}
		if _, err := sess.ResolveTarget(ctx, engine.ResolveTargetRequest{Target: "127.0.0.1"}); !errors.Is(err, engine.ErrEngineNotInitialized) {
			t.Fatalf("未初始化 SessionFacade.ResolveTarget 期望 ErrEngineNotInitialized，实际=%v", err)
		}
		if err := sess.StopControlMaster(ctx, algebraic.Zero[plan.ManagedHandle[plan.KindMux]]()); !errors.Is(err, engine.ErrEngineNotInitialized) {
			t.Fatalf("未初始化 SessionFacade.StopControlMaster 期望 ErrEngineNotInitialized，实际=%v", err)
		}
	}
	var zeroXfr engine.TransferFacade
	for _, xfr := range []*engine.TransferFacade{nil, &zeroXfr, nilEng.Transfer(), zeroEng.Transfer()} {
		if _, err := xfr.OpenSFTPSession(ctx, engine.OpenSFTPSessionRequest{}); !errors.Is(err, engine.ErrEngineNotInitialized) {
			t.Fatalf("未初始化 TransferFacade.OpenSFTPSession 期望 ErrEngineNotInitialized，实际=%v", err)
		}
		if _, err := xfr.LocalFsOp(ctx, engine.LocalFsOpRequest{}); !errors.Is(err, engine.ErrEngineNotInitialized) {
			t.Fatalf("未初始化 TransferFacade.LocalFsOp 期望 ErrEngineNotInitialized，实际=%v", err)
		}
	}
}

func assertAutoObsZeroFailClosed(t *testing.T, nilEng, zeroEng *engine.Engine) {
	t.Helper()
	ctx := context.Background()
	var zeroAuto engine.AutomationFacade
	for _, auto := range []*engine.AutomationFacade{nil, &zeroAuto, nilEng.Automation(), zeroEng.Automation()} {
		if _, err := auto.BatchExec(ctx, engine.BatchExecRequest{}); !errors.Is(err, engine.ErrEngineNotInitialized) {
			t.Fatalf("未初始化 AutomationFacade.BatchExec 期望 ErrEngineNotInitialized，实际=%v", err)
		}
		if _, err := auto.RunPlaybook(ctx, engine.PlaybookRequest{}); !errors.Is(err, engine.ErrEngineNotInitialized) {
			t.Fatalf("未初始化 AutomationFacade.RunPlaybook 期望 ErrEngineNotInitialized，实际=%v", err)
		}
	}
	var zeroObs engine.ObservabilityFacade
	for _, obs := range []*engine.ObservabilityFacade{nil, &zeroObs, nilEng.Observability(), zeroEng.Observability()} {
		if _, err := obs.StreamMetrics(ctx, engine.MetricsStreamRequest{}); !errors.Is(err, engine.ErrEngineNotInitialized) {
			t.Fatalf("未初始化 ObservabilityFacade.StreamMetrics 期望 ErrEngineNotInitialized，实际=%v", err)
		}
		if _, err := obs.ListDockerContainers(ctx, engine.ListDockerContainersRequest{}); !errors.Is(err, engine.ErrEngineNotInitialized) {
			t.Fatalf("未初始化 ObservabilityFacade.ListDockerContainers 期望 ErrEngineNotInitialized，实际=%v", err)
		}
	}
}
