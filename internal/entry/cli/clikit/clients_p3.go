package clikit

import (
	"context"

	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/core/events"
)

// OperationStreamClient 为支持按次分配隔离 OperationStream（供进度条订阅）的具名可选引擎能力接口。
type OperationStreamClient interface {
	NewOperationStream(ctx context.Context, buffer int) (*events.OperationStream, error)
}

// TransferBatchRelayClient 为 ADR-020 新增的批量 SCP 上传、远端到远端直转与进度流能力具名可选接口；
// 保持既有 TransferClient 零签名变更，确保全仓测试桩向后兼容。
type TransferBatchRelayClient interface {
	BatchSCPUpload(ctx context.Context, req engine.BatchSCPUploadRequest) (engine.BatchSCPUploadReport, error)
	RelayRemoteTransfer(ctx context.Context, req engine.RelayRemoteTransferRequest) (engine.RelayRemoteTransferResult, error)
	NewOperationStream(ctx context.Context, buffer int) (*events.OperationStream, error)
}

// BatchTargetResolver 为批量 SCP/探测按资产选择器（--all/--nodes/--tags）解析目标节点列表的具名可选接口。
type BatchTargetResolver interface {
	ResolveTarget(ctx context.Context, req engine.ResolveTargetRequest) (engine.ResolvedTarget, error)
	ListNodes(ctx context.Context, req engine.InventoryQueryRequest) ([]inventory.Node, engine.Revision, error)
}

// InteractiveSSHClient 为显式交互式 SSH（含交互提权 PTY 交接）的具名可选接口（*engine.Engine 原生实现）。
type InteractiveSSHClient interface {
	InteractiveSSH(ctx context.Context, req engine.InteractiveSSHRequest) (execution.ExecutionOutcome, error)
}

// VaultMaintenanceClient 为 ADR-020 新增的离线凭据库 6 项维护能力具名可选接口（inspect/rewrap/reencrypt/clone/restore/prune），
// 保持既有 VaultClient 零签名变更以兼容全部既有单测桩。
type VaultMaintenanceClient interface {
	InspectVault(ctx context.Context, req engine.VaultInspectRequest) (engine.VaultInspectReport, error)
	RewrapVaultInteractive(ctx context.Context, req engine.InteractiveVaultRewrapRequest) (engine.VaultRewrapCallResult, error)
	ReencryptVaultInteractive(ctx context.Context, req engine.InteractiveVaultReencryptRequest) (engine.VaultReencryptReport, error)
	CloneVault(ctx context.Context, req engine.VaultCloneCallRequest) (engine.VaultCloneReport, error)
	RestoreVault(ctx context.Context, req engine.VaultRestoreCallRequest) (engine.VaultRestoreReport, error)
	PruneVault(ctx context.Context, req engine.VaultPruneCallRequest) (engine.VaultPruneReport, error)
}

// InventoryEnrollClient 为 ADR-020 新增的单次 CAS 三实体包写入、首连验证暂存租约与 MFA/质询规则登记具名可选接口，
// 保持既有 InventoryClient 零签名变更以兼容全部既有单测桩。
type InventoryEnrollClient interface {
	UpsertManagedNodeBundle(ctx context.Context, req engine.UpsertManagedNodeBundleRequest) (engine.MutationResult, error)
	//xops:syncclosure
	//xops:borrowed
	WithPendingEnrollment(ctx context.Context, req engine.PendingEnrollmentRequest, fn func(ctx context.Context, lease *engine.PendingEnrollmentLease) error) (engine.PendingEnrollmentResult, error)
	ProbePendingEnrollmentTarget(ctx context.Context,
		//xops:borrowed
		lease *engine.PendingEnrollmentLease,
		req engine.ProbePendingEnrollmentRequest,
	) (inventory.KeyFingerprint, error)
	//xops:syncclosure
	//xops:borrowed
	WithPromptedSecret(ctx context.Context, prompt engine.SecretPromptRequest, fn func(box *secret.SecretBox) error) error
	EnrollTOTP(ctx context.Context, req engine.EnrollTOTPRequest,
		//xops:borrowed
		seed *secret.SecretBox,
	) (engine.EnrollTOTPResult, error)
	EnrollChallenge(ctx context.Context, req engine.EnrollChallengeRequest) (engine.EnrollChallengeResult, error)
}

// HostProbeClient 为 ADR-020 `hosts probe` 所需的远端 Shell 方言与提权方式探测具名可选接口。
type HostProbeClient interface {
	ProbeShell(ctx context.Context, req engine.ProbeShellRequest) (engine.ShellProbeResult, error)
	ProbePrivilegeMethod(ctx context.Context, req engine.ProbeShellRequest) (engine.PrivilegeMethod, error)
}

// DoctorFixClient 为 ADR-020 `doctor --fix` 4 类确定性安全白名单修复具名可选接口。
type DoctorFixClient interface {
	DoctorFix(ctx context.Context, req engine.DoctorFixRequest) (engine.DoctorFixReport, error)
}

// RememberTargetClient 为 ADR-020 显式 CLI `ssh/scp/sftp --remember` 记忆建档具名可选接口（物理不暴露于 MCP）。
type RememberTargetClient interface {
	ResolveTarget(ctx context.Context, req engine.ResolveTargetRequest) (engine.ResolvedTarget, error)
	RememberTarget(ctx context.Context, req engine.RememberTargetRequest) (engine.RememberTargetResult, error)
}

// InventoryNodeManageClient 为按别名查询节点/主机与单次 CAS 原子重命名节点的具名可选接口，
// 保持既有 InventoryClient 零签名变更以兼容既有单测桩（*engine.Engine 原生实现）。
type InventoryNodeManageClient interface {
	LookupHost(ctx context.Context, idOrAlias string, req engine.InventoryQueryRequest) (inventory.Host, engine.Revision, error)
	LookupNode(ctx context.Context, idOrAlias string, req engine.InventoryQueryRequest) (inventory.Node, engine.Revision, error)
	RenameNode(ctx context.Context, req engine.RenameNodeRequest) (engine.RenameNodeResult, error)
}

// UnifiedResolverClient 为全仓统一资产寻址与多目标选择排除的具名可选接口（*engine.Engine 原生实现）。
type UnifiedResolverClient interface {
	ResolveAssetRef(ctx context.Context, kind engine.AssetKind, idOrAlias string, req engine.InventoryQueryRequest) (engine.ResolvedAsset, engine.Revision, error)
	ResolveSelection(ctx context.Context, req engine.SelectionRequest) (engine.SelectionResult, error)
}

// InventoryProfileClient 为 ADR-021 复用模板 Profile CRUD 与资产图默认兜底身份设置的具名可选接口，
// 保持既有 InventoryClient 零签名变更以兼容全部既有单测桩（*engine.Engine 原生实现）。
type InventoryProfileClient interface {
	GetProfile(ctx context.Context, id inventory.ProfileID, req engine.InventoryQueryRequest) (inventory.Profile, engine.Revision, error)
	ListProfiles(ctx context.Context, req engine.InventoryQueryRequest) ([]inventory.Profile, engine.Revision, error)
	CreateProfile(ctx context.Context, req engine.ProfileMutationRequest) (engine.MutationResult, error)
	UpdateProfile(ctx context.Context, req engine.ProfileMutationRequest) (engine.MutationResult, error)
	UpsertProfile(ctx context.Context, req engine.ProfileMutationRequest) (engine.MutationResult, error)
	DeleteProfile(ctx context.Context, req engine.DeleteAssetRequest) (engine.MutationResult, error)
	SetDefaultIdentity(ctx context.Context, req engine.SetDefaultIdentityRequest) (engine.MutationResult, error)
}

// 编译期契约断言：确保 *engine.Engine 原生实现全部 P3/P4 具名可选能力接口。
var (
	_ OperationStreamClient     = (*engine.Engine)(nil)
	_ TransferBatchRelayClient  = (*engine.Engine)(nil)
	_ BatchTargetResolver       = (*engine.Engine)(nil)
	_ InteractiveSSHClient      = (*engine.Engine)(nil)
	_ VaultMaintenanceClient    = (*engine.Engine)(nil)
	_ InventoryEnrollClient     = (*engine.Engine)(nil)
	_ HostProbeClient           = (*engine.Engine)(nil)
	_ DoctorFixClient           = (*engine.Engine)(nil)
	_ RememberTargetClient      = (*engine.Engine)(nil)
	_ InventoryNodeManageClient = (*engine.Engine)(nil)
	_ UnifiedResolverClient     = (*engine.Engine)(nil)
	_ InventoryProfileClient    = (*engine.Engine)(nil)
)
