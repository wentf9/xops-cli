package credential

import (
	"context"
	"encoding/hex"
	"io"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/events"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/usecase/credential/internal/creddoctor"
	"github.com/wentf9/xops-cli/core/ports"
)

// VaultUnlockConfigSyncer 定义 Rewrap 切换离线凭据库解锁模式后同步更新持久化配置（如 config.yaml）的命名钩子（ADR-020）。
type VaultUnlockConfigSyncer interface {
	SyncVaultUnlockMode(ctx context.Context, storeName string, mode ports.VaultUnlockMode, keyFilePath string) error
}

// AuditReconcileFunc 定义 DoctorFix 触发死亡进程审计旁路锁对账（AbortedByCrash）的显式注入回调类型别名。
type AuditReconcileFunc = func(ctx context.Context) (ports.CrashReconcileReport, error)

// ServiceConfig 定义凭据用例服务 Service 的显式出站依赖配置。
type ServiceConfig struct {
	// Gate 是必填的能力门控授权器（ADR-008：严禁 nil 逃生口）。
	Gate gate.Authorizer
	// Vault 是必填的全作用域凭据存储端口。
	Vault ports.SecretVault
	// VaultControl 可选注入默认单库凭据初始化/解锁/锁定/状态控制端口（保持向后兼容）。
	VaultControl ports.VaultControlPort
	// VaultControlRouter 可选注入按存储名路由的多离线凭据库控制面路由器（ADR-018）；
	// 与 VaultControl 可同时注入：显式指定请求 Store 时经路由器按 store 名路由，未指定时回退默认 VaultControl。
	VaultControlRouter ports.VaultControlRouter
	// RequireExplicitVaultStore 为 true 时，在未注入默认 VaultControl 且请求未指定 Store 的情况下
	// 直接 fail-closed 返回 ErrInvalidRequest 要求显式指定 --store，防止显式非可控 default_store 隐式命中无关离线库。
	RequireExplicitVaultStore bool
	// VaultUnlockConfigSyncer 可选注入 Rewrap 切换解锁模式后 CAS 同步持久化配置（如 config.yaml）的命名钩子（ADR-020）。
	VaultUnlockConfigSyncer VaultUnlockConfigSyncer
	// DefaultVaultStore 可选记录默认凭据库逻辑名称（未显式指定 Store 时供 Rewrap 配置同步与维护摘要使用）。
	DefaultVaultStore string
	// Store 可选注入资产配置存储端口（执行 VaultSagaFSM、6 位置引用检查与安全删除时必填）。
	Store ports.InventoryStore
	// Interaction 可选注入交互式输入端口（执行 *Interactive 方法时必填）。
	Interaction ports.InteractionPort
	// Clock 是必填的时钟端口（用于事件时间戳与操作耗时统计）。
	Clock ports.Clock
	// Entropy 是必填的显式熵源端口（用于生成 SagaID 与新凭据随机条目名）。
	Entropy ports.Entropy
	// PendingRefs 可选注入运行期活跃 Pending 暂存凭据引用源（与 SecretLocPending 联动防 GC 误删）。
	PendingRefs PendingSecretRefProvider
	// KnownStores 可选注入全局已注册凭据存储名白名单（含 offline_aead、os_keychain 与 external_helper 等全部已配置存储），
	// 供 Doctor 与写路径聚合权威存储基线；nil 表示未显式配置，非 nil 空切片 []string{} 表示显式零白名单权威源（严禁回退历史图）。
	KnownStores []string
	// ScopedFS 可选注入沙箱本地文件系统（供 DoctorFix 枚举受管离线库文件并在未显式提供 Tightener 时探测 PermissionTightener）。
	ScopedFS ports.ScopedRootFS
	// PermissionTightener 可选注入句柄级最小权限收敛端口（ADR-020 DoctorFix 第 1 类白名单）。
	PermissionTightener ports.PermissionTightener
	// KeySigner 可选注入私钥指纹核验端口（ADR-020 DoctorFix 第 4 类白名单补算 INV-F1 公钥指纹）。
	KeySigner ports.KeySignerPort
	// AuditReconcile 可选注入死亡进程审计旁路锁对账回调（ADR-020 DoctorFix 第 2 类白名单）。
	AuditReconcile AuditReconcileFunc
	// HomeDir 可选配置主目录（如 ~/.xops），供 DoctorFix 第 1 类最小权限收敛使用。
	HomeDir algebraic.Option[pathalg.LocalDir]
	// ConfigFile 可选配置文件相对路径（相对于 HomeDir，如 config.yaml），供 DoctorFix 第 1 类最小权限收敛使用。
	ConfigFile algebraic.Option[pathalg.LocalRootedDest]
	// VaultDirs 可选离线凭据库目录列表，供 DoctorFix 第 1 类权限收敛与第 3 类参考使用。
	VaultDirs []VaultDirSpec
	// RunDir 可选运行期锁目录（如 ~/.xops/run），供 DoctorFix 第 2 类计划与诊断展示使用。
	RunDir algebraic.Option[pathalg.LocalDir]
}

// Service 是 XOps v2 凭据库生命周期、作用域借用与 VaultSagaFSM 编排用例服务；
// 零值恒未初始化并严格失败关闭。
//
//xops:opaque
//xops:failclosed
type Service struct {
	gate                      gate.Authorizer
	vault                     ports.SecretVault
	vaultControl              ports.VaultControlPort
	vaultControlRouter        ports.VaultControlRouter
	requireExplicitVaultStore bool
	configSyncer              VaultUnlockConfigSyncer
	defaultVaultStore         string
	store                     ports.InventoryStore
	interaction               ports.InteractionPort
	clock                     ports.Clock
	entropy                   ports.Entropy
	pendingRefs               PendingSecretRefProvider
	knownStores               []string
	hasKnownStores            bool
	scopedFS                  ports.ScopedRootFS
	tightener                 ports.PermissionTightener
	keySigner                 ports.KeySignerPort
	auditReconcile            AuditReconcileFunc
	homeDir                   algebraic.Option[pathalg.LocalDir]
	configFile                algebraic.Option[pathalg.LocalRootedDest]
	vaultDirs                 []VaultDirSpec
	runDir                    algebraic.Option[pathalg.LocalDir]
	valid                     bool
}

// NewService 校验必填出站依赖（Gate、Vault、Clock、Entropy）与可选扩展路径并构造凭据用例服务 Service。
func NewService(cfg ServiceConfig) (*Service, error) {
	if err := validateServiceRequiredDeps(cfg); err != nil {
		return nil, err
	}
	knownStores, err := NormalizeKnownStores(cfg.KnownStores, ErrInvalidConfig)
	if err != nil {
		return nil, err
	}
	vaultDirs, err := creddoctor.ValidateDoctorFixPaths(cfg.HomeDir, cfg.ConfigFile, cfg.RunDir, cfg.VaultDirs, ErrInvalidConfig)
	if err != nil {
		return nil, err
	}
	tightener := cfg.PermissionTightener
	if tightener == nil && cfg.ScopedFS != nil {
		if pt, ok := cfg.ScopedFS.(ports.PermissionTightener); ok {
			tightener = pt
		}
	}
	return &Service{
		gate:                      cfg.Gate,
		vault:                     cfg.Vault,
		vaultControl:              cfg.VaultControl,
		vaultControlRouter:        cfg.VaultControlRouter,
		requireExplicitVaultStore: cfg.RequireExplicitVaultStore,
		configSyncer:              cfg.VaultUnlockConfigSyncer,
		defaultVaultStore:         strings.TrimSpace(cfg.DefaultVaultStore),
		store:                     cfg.Store,
		interaction:               cfg.Interaction,
		clock:                     cfg.Clock,
		entropy:                   cfg.Entropy,
		pendingRefs:               cfg.PendingRefs,
		knownStores:               knownStores,
		hasKnownStores:            cfg.KnownStores != nil,
		scopedFS:                  cfg.ScopedFS,
		tightener:                 tightener,
		keySigner:                 cfg.KeySigner,
		auditReconcile:            cfg.AuditReconcile,
		homeDir:                   cfg.HomeDir,
		configFile:                cfg.ConfigFile,
		vaultDirs:                 vaultDirs,
		runDir:                    cfg.RunDir,
		valid:                     true,
	}, nil
}

func validateServiceRequiredDeps(cfg ServiceConfig) error {
	switch {
	case cfg.Gate == nil:
		return domi18n.EF(ErrInvalidConfig, domi18n.KeyCommonFieldNil, domi18n.Str("field", "Gate"))
	case cfg.Vault == nil:
		return domi18n.EF(ErrInvalidConfig, domi18n.KeyCommonFieldNil, domi18n.Str("field", "Vault"))
	case cfg.Clock == nil:
		return domi18n.EF(ErrInvalidConfig, domi18n.KeyCommonFieldNil, domi18n.Str("field", "Clock"))
	case cfg.Entropy == nil:
		return domi18n.EF(ErrInvalidConfig, domi18n.KeyCommonFieldNil, domi18n.Str("field", "Entropy"))
	default:
		return nil
	}
}

// StatusRequest 描述查询凭据库状态的只读授权请求。
type StatusRequest struct {
	// Store 可选指定目标凭据存储名（经 VaultControlRouter 路由）；为空时兼容回退默认 VaultControl。
	Store           string
	Risk            algebraic.Option[security.RiskLevel]
	Approval        algebraic.Option[gate.ApprovalSubmission]
	OperationStream *events.OperationStream
}

// VaultControlRequest 描述凭据库初始化、解锁或锁定操作的授权请求（绝不含明文）。
type VaultControlRequest struct {
	// Store 可选指定目标凭据存储名（经 VaultControlRouter 路由）；为空时兼容回退默认 VaultControl。
	Store           string
	ScopeSummary    string
	Risk            algebraic.Option[security.RiskLevel]
	Approval        algebraic.Option[gate.ApprovalSubmission]
	OperationStream *events.OperationStream
}

// InteractiveVaultControlRequest 描述经 InteractionPort.PromptSecret 采集主口令的凭据库控制请求。
type InteractiveVaultControlRequest struct {
	// Store 可选指定目标凭据存储名（经 VaultControlRouter 路由）；为空时兼容回退默认 VaultControl。
	Store string
	// Prompt 是首次主口令输入提示规格。
	Prompt ports.SecretPromptRequest
	// ConfirmPrompt 可选二次确认提示规格（仅 InitInteractive 使用，非零值时执行常量时间 Equal 核验）。
	ConfirmPrompt   algebraic.Option[ports.SecretPromptRequest]
	ScopeSummary    string
	Risk            algebraic.Option[security.RiskLevel]
	Approval        algebraic.Option[gate.ApprovalSubmission]
	OperationStream *events.OperationStream
}

// WithSecretRequest 描述单次全作用域借用 *secret.SecretBox 的授权请求。
type WithSecretRequest struct {
	// Ref 是目标凭据的非敏感逻辑引用（<store>/<item>）。
	Ref             secret.Ref
	NodeID          string
	ScopeSummary    string
	Risk            algebraic.Option[security.RiskLevel]
	Approval        algebraic.Option[gate.ApprovalSubmission]
	OperationStream *events.OperationStream
}

// Status 经 CapInspect 鉴权查询凭据库当前生命周期状态（Uninitialized / Locked / Unlocked）。
func (s *Service) Status(ctx context.Context, req StatusRequest) (ports.VaultStatus, error) {
	if req.OperationStream != nil {
		defer req.OperationStream.Close()
	}
	ctrl, resolvedStore, err := s.validateControlCall(ctx, req.Store, req.Risk)
	if err != nil {
		return zeroVal[ports.VaultStatus](), err
	}
	var params map[string]string
	summary := "inspect vault status"
	if resolvedStore != "" {
		params = map[string]string{"store": resolvedStore}
		summary = "inspect vault status " + resolvedStore
	}
	gateReq, err := buildInspectGateRequest("vault_status", "", params, req.Risk.OrElse(security.RiskSafe), summary, req.Approval, req.OperationStream)
	if err != nil {
		return zeroVal[ports.VaultStatus](), domi18n.WrapSentinel(ErrInvalidRequest, err)
	}
	var out ports.VaultStatus
	err = gate.WithAuthorized[security.CapInspect](ctx, s.gate, gateReq, func(authCtx context.Context, _ gate.Authorized[security.CapInspect]) error {
		st, stErr := ctrl.Status(authCtx)
		if stErr != nil {
			return stErr
		}
		out = st
		return nil
	})
	if err != nil {
		return zeroVal[ports.VaultStatus](), err
	}
	return out, nil
}

// Init 经 CapMutate 鉴权并使用借用主口令 SecretBox 初始化凭据库（零逃逸、零明文消费）。
func (s *Service) Init(
	ctx context.Context,
	req VaultControlRequest,
	//xops:borrowed
	pass *secret.SecretBox,
) error {
	if req.OperationStream != nil {
		defer req.OperationStream.Close()
	}
	ctrl, resolvedStore, err := s.validateControlCall(ctx, req.Store, req.Risk)
	if err != nil {
		return err
	}
	if !pass.IsValid() {
		return ErrInvalidSecretBox
	}
	return s.runVaultControlMutation(ctx, "vault_init", resolvedStore, req, func(authCtx context.Context) error {
		return ctrl.Init(authCtx, pass)
	})
}

// InitFromBytes 通过 secret.WithBytes 深拷贝并立即清零 raw 后初始化凭据库（无论成败均清零 raw）。
func (s *Service) InitFromBytes(ctx context.Context, req VaultControlRequest, raw []byte) error {
	return secret.WithBytes(raw, func(box *secret.SecretBox) error {
		return s.Init(ctx, req, box)
	})
}

// InitWithKeyFile 经 CapMutate 门控并确认目标凭据库处于 VaultUnlockModeKeyFile 模式后，执行无头密钥文件初始化（零交互提示）。
func (s *Service) InitWithKeyFile(ctx context.Context, req VaultControlRequest) error {
	return s.runKeyFileControl(ctx, "vault_init", req, true)
}

// InitInteractive 经 CapMutate 门控后按目标库解锁模式路由：
// key_file 模式零交互无头初始化（不受 NonInteractive 阻断）；passphrase 模式执行态检、NonInteractive 拦截与有界 PromptTimeout 采密（可选二次常量时间确认）。
func (s *Service) InitInteractive(ctx context.Context, req InteractiveVaultControlRequest) error {
	return s.runInteractiveVaultControl(ctx, "vault_init", req, true)
}

// Unlock 经 CapMutate 鉴权并使用借用主口令 SecretBox 解锁凭据库（零逃逸、零明文消费）。
func (s *Service) Unlock(
	ctx context.Context,
	req VaultControlRequest,
	//xops:borrowed
	pass *secret.SecretBox,
) error {
	if req.OperationStream != nil {
		defer req.OperationStream.Close()
	}
	ctrl, resolvedStore, err := s.validateControlCall(ctx, req.Store, req.Risk)
	if err != nil {
		return err
	}
	if !pass.IsValid() {
		return ErrInvalidSecretBox
	}
	return s.runVaultControlMutation(ctx, "vault_unlock", resolvedStore, req, func(authCtx context.Context) error {
		return ctrl.Unlock(authCtx, pass)
	})
}

// UnlockFromBytes 通过 secret.WithBytes 深拷贝并立即清零 raw 后解锁凭据库。
func (s *Service) UnlockFromBytes(ctx context.Context, req VaultControlRequest, raw []byte) error {
	return secret.WithBytes(raw, func(box *secret.SecretBox) error {
		return s.Unlock(ctx, req, box)
	})
}

// UnlockWithKeyFile 经 CapMutate 门控并确认目标凭据库处于 VaultUnlockModeKeyFile 模式后，执行无头密钥文件解锁（零交互提示）。
func (s *Service) UnlockWithKeyFile(ctx context.Context, req VaultControlRequest) error {
	return s.runKeyFileControl(ctx, "vault_unlock", req, false)
}

// UnlockInteractive 经 CapMutate 门控后按目标库解锁模式路由（严禁传入 ConfirmPrompt）：
// key_file 模式零交互无头解锁（不受 NonInteractive 阻断）；passphrase 模式执行态检、NonInteractive 拦截与有界 PromptTimeout 采密。
func (s *Service) UnlockInteractive(ctx context.Context, req InteractiveVaultControlRequest) error {
	return s.runInteractiveVaultControl(ctx, "vault_unlock", req, false)
}

// Lock 经 CapMutate 鉴权锁定凭据库。
func (s *Service) Lock(ctx context.Context, req VaultControlRequest) error {
	if req.OperationStream != nil {
		defer req.OperationStream.Close()
	}
	ctrl, resolvedStore, err := s.validateControlCall(ctx, req.Store, req.Risk)
	if err != nil {
		return err
	}
	return s.runVaultControlMutation(ctx, "vault_lock", resolvedStore, req, func(authCtx context.Context) error {
		return ctrl.Lock(authCtx)
	})
}

// WithSecret 经 CapInspect 鉴权并在同步闭包内借出 *secret.SecretBox；
// 回调返回后由底层 SecretVault 无条件清零，严禁将 box 逃逸出闭包。
//
//xops:syncclosure
//xops:borrowed
func (s *Service) WithSecret(ctx context.Context, req WithSecretRequest, fn func(box *secret.SecretBox) error) error {
	if req.OperationStream != nil {
		defer req.OperationStream.Close()
	}
	if err := s.validateBaseCall(ctx, req.Risk); err != nil {
		return err
	}
	if fn == nil {
		return ErrNilCallback
	}
	if !req.Ref.IsValid() {
		return domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "Ref"))
	}
	summary := pickIf(req.ScopeSummary != "", req.ScopeSummary, "with secret "+req.Ref.String())
	gateReq, err := buildInspectGateRequest(
		"vault_with_secret",
		req.NodeID,
		map[string]string{"secret_ref": req.Ref.String()},
		req.Risk.OrElse(security.RiskModerate),
		summary,
		req.Approval,
		req.OperationStream,
	)
	if err != nil {
		return domi18n.WrapSentinel(ErrInvalidRequest, err)
	}
	return gate.WithAuthorized[security.CapInspect](ctx, s.gate, gateReq, func(authCtx context.Context, _ gate.Authorized[security.CapInspect]) error {
		return s.vault.WithSecret(authCtx, req.Ref, func(box *secret.SecretBox) error {
			return fn(box)
		})
	})
}

// WithPromptedSecret 经 CapInspect 鉴权后通过 InteractionPort.PromptSecret 以全作用域闭包借出用户交互输入的
// *secret.SecretBox；门控熔断（Halted）或策略拒绝时严禁弹窗采密，退出后无条件清零，零命令式 *SecretBox 返回。
//
//xops:syncclosure
//xops:borrowed
func (s *Service) WithPromptedSecret(ctx context.Context, prompt ports.SecretPromptRequest, fn func(box *secret.SecretBox) error) error {
	if err := s.validateInteractionCall(ctx, prompt); err != nil {
		return err
	}
	if fn == nil {
		return ErrNilCallback
	}
	gateReq, err := buildInspectGateRequest(
		"vault_prompt_secret",
		"",
		nil,
		security.RiskSafe,
		"prompt interactive secret",
		algebraic.None[gate.ApprovalSubmission](),
		nil,
	)
	if err != nil {
		return domi18n.WrapSentinel(ErrInvalidRequest, err)
	}
	return gate.WithAuthorized[security.CapInspect](ctx, s.gate, gateReq, func(authCtx context.Context, _ gate.Authorized[security.CapInspect]) error {
		return s.interaction.PromptSecret(authCtx, prompt, func(box *secret.SecretBox) error {
			return fn(box)
		})
	})
}

func (s *Service) allocateRandomRef(storeID string) (secret.Ref, error) {
	var raw [randomSecretItemBytes]byte
	if _, err := io.ReadFull(s.entropy, raw[:]); err != nil {
		return zeroVal[secret.Ref](), domi18n.WrapS(ports.ErrEntropyShortRead, err, domi18n.KeyUCCredGenItemFailed)
	}
	return secret.NewRef(storeID, "sec-"+hex.EncodeToString(raw[:]))
}

func (s *Service) collectPendingRefs(extra []inventory.PendingSecretRef) ([]inventory.PendingSecretRef, error) {
	var live []inventory.PendingSecretRef
	if s.pendingRefs != nil {
		live = s.pendingRefs.ActivePendingSecretRefs()
	}
	out := make([]inventory.PendingSecretRef, 0, len(live)+len(extra))
	for _, group := range [2][]inventory.PendingSecretRef{live, extra} {
		for _, p := range group {
			if !p.Ref.IsValid() {
				return nil, domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "PendingSecretRef"))
			}
			out = append(out, p)
		}
	}
	return out, nil
}
