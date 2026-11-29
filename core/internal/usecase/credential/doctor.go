package credential

import (
	"context"
	"errors"
	"slices"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/events"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/usecase/credential/internal/credutil"
	"github.com/wentf9/xops-cli/core/ports"
)

// DoctorSeverity 表示凭据诊断告警严重级别；零值 DoctorSeverityInvalid 严格失败关闭。
//
//xops:opaque
//xops:failclosed
type DoctorSeverity uint8

const (
	DoctorSeverityInvalid DoctorSeverity = iota // 无效级别（零值失败关闭）
	DoctorSeverityInfo                          // 提示信息
	DoctorSeverityWarn                          // 告警（如凭据库锁定）
	DoctorSeverityError                         // 严重错误（如凭据缺失/损坏/未知存储）
)

// IsValid 报告诊断级别是否有效。
func (s DoctorSeverity) IsValid() bool { return s >= DoctorSeverityInfo && s <= DoctorSeverityError }

// IsZero 报告诊断级别是否处于零值无效态。
func (s DoctorSeverity) IsZero() bool { return s == DoctorSeverityInvalid }

// String 返回诊断级别规范名称。
func (s DoctorSeverity) String() string {
	switch s {
	case DoctorSeverityInfo:
		return "info"
	case DoctorSeverityWarn:
		return "warn"
	case DoctorSeverityError:
		return "error"
	default:
		return "invalid"
	}
}

// AppendText 实现 encoding.TextAppender（值接收者），零值失败关闭。
func (s DoctorSeverity) AppendText(b []byte) ([]byte, error) {
	if !s.IsValid() {
		return nil, domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "DoctorSeverity"), domi18n.Uint64("value", uint64(s)))
	}
	return append(b, s.String()...), nil
}

// ParseDoctorSeverity 严格解析规范小写诊断严重级别（"info"、"warn"、"error"），非法输入失败关闭返回 DoctorSeverityInvalid。
func ParseDoctorSeverity(raw string) (DoctorSeverity, error) {
	switch strings.TrimSpace(raw) {
	case "info":
		return DoctorSeverityInfo, nil
	case "warn":
		return DoctorSeverityWarn, nil
	case "error":
		return DoctorSeverityError, nil
	default:
		return DoctorSeverityInvalid, domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "DoctorSeverity"), domi18n.BoundStr("value", raw))
	}
}

// MarshalText 实现 encoding.TextMarshaler（值接收者）。
func (s DoctorSeverity) MarshalText() ([]byte, error) { return s.AppendText(nil) }

// UnmarshalText 实现 encoding.TextUnmarshaler；非法文本时失败关闭将接收者归零为 DoctorSeverityInvalid。
func (s *DoctorSeverity) UnmarshalText(text []byte) error {
	if s == nil {
		return domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldNil, domi18n.Str("field", "DoctorSeverity"))
	}
	parsed, err := ParseDoctorSeverity(string(text))
	if err != nil {
		*s = DoctorSeverityInvalid
		return err
	}
	*s = parsed
	return nil
}

// DoctorFinding 描述单条凭据健康诊断发现（仅含脱敏元数据，严禁包含任何明文）。
// Message 恒为面向 JSON/MCP 契约的规范英文文本；Localized 与 Cause 物理屏蔽于 JSON 之外，
// 供 CLI/TUI 展示层延迟本地化主句并递归渲染下层结构化根因错误。
type DoctorFinding struct {
	Severity  DoctorSeverity                    `json:"severity"`
	Code      string                            `json:"code"`
	Subject   string                            `json:"subject,omitzero"`
	Message   string                            `json:"message"`
	Localized algebraic.Option[domi18n.Message] `json:"-"` // 人类视图结构化主句（JSON/MCP 物理屏蔽）
	Cause     error                             `json:"-"` // 可选下层结构化根因错误，供 CLI 递归本地化
}

// NewLocalizedDoctorFinding 构造双轨只读诊断发现：自动由结构化 msg 与可选 cause 派生脱敏规范英文 Message，
// 并保留 json:"-" 的 Localized 与 Cause 供展示层按语种延迟渲染，保证单源零漂移。
func NewLocalizedDoctorFinding(sev DoctorSeverity, code, subject string, msg domi18n.Message, cause error) DoctorFinding {
	var locOpt algebraic.Option[domi18n.Message]
	if msg.IsValid() {
		locOpt = algebraic.Some(msg)
	}
	return DoctorFinding{
		Severity:  sev,
		Code:      code,
		Subject:   subject,
		Message:   security.SanitizePromptText(canonicalFindingText(msg, cause)),
		Localized: locOpt,
		Cause:     cause,
	}
}

func canonicalFindingText(msg domi18n.Message, cause error) string {
	head := msg.Canonical()
	if cause == nil {
		return head
	}
	tail := cause.Error()
	if head == "" {
		return tail
	}
	if tail == "" {
		return head
	}
	return head + ": " + tail
}

// DoctorRequest 描述只读凭据系统诊断请求。
type DoctorRequest struct {
	// SkipSecretProbe 为 true 时仅检查 Vault 状态与存储注册表，不对已解锁 Vault 逐条探活。
	SkipSecretProbe bool
	ExtraPending    []inventory.PendingSecretRef
	Risk            algebraic.Option[security.RiskLevel]
	Approval        algebraic.Option[gate.ApprovalSubmission]
	OperationStream *events.OperationStream
}

// DoctorReport 封装凭据系统只读诊断报告（零明文、零副作用）。
type DoctorReport struct {
	Healthy            bool                                `json:"healthy"`
	VaultStatus        algebraic.Option[ports.VaultStatus] `json:"vault_status,omitzero"`
	StoreStatuses      map[string]ports.VaultStatus        `json:"store_statuses,omitzero"`
	ReferencedCount    int                                 `json:"referenced_count"`
	DistinctRefCount   int                                 `json:"distinct_ref_count"`
	ActivePendingCount int                                 `json:"active_pending_count"`
	Findings           []DoctorFinding                     `json:"findings,omitzero"`
}

type vaultDoctorState struct {
	knownStores       []string
	unlocked          bool
	liveAuthoritative bool
	statusFailed      bool
	lockedStores      map[string]bool
	storeStatuses     map[string]ports.VaultStatus
}

// Doctor 经 CapInspect 鉴权执行严格只读凭据系统诊断（不修改存储、不调用 box.Use、不泄露明文）。
func (s *Service) Doctor(ctx context.Context, req DoctorRequest) (DoctorReport, error) {
	if req.OperationStream != nil {
		defer req.OperationStream.Close()
	}
	if err := s.validateBaseCall(ctx, req.Risk); err != nil {
		return DoctorReport{}, err
	}
	gateReq, err := buildInspectGateRequest("vault_doctor", "", nil, req.Risk.OrElse(security.RiskSafe), "credential doctor", req.Approval, req.OperationStream)
	if err != nil {
		return DoctorReport{}, domi18n.WrapSentinel(ErrInvalidRequest, err)
	}
	var rep DoctorReport
	err = gate.WithAuthorized[security.CapInspect](ctx, s.gate, gateReq, func(authCtx context.Context, _ gate.Authorized[security.CapInspect]) error {
		var runErr error
		rep, runErr = s.runDoctor(authCtx, req)
		return runErr
	})
	return rep, err
}

// VaultSecretCheckSpec 定义共享只读 Vault 状态、存储注册表与凭据探活检查的入参规格（供 credential 与 inventory 复用）。
type VaultSecretCheckSpec struct {
	Vault               ports.SecretVault
	VaultControl        ports.VaultControlPort
	VaultControlRouter  ports.VaultControlRouter
	AllRefs             []inventory.SecretReference
	GraphKnownStores    []string
	ExtraKnownStores    []string
	HasExtraKnownStores bool
	ProbeSecrets        bool
}

// VaultSecretCheckResult 封装共享只读 Vault 与凭据诊断结果（零明文、零副作用）。
type VaultSecretCheckResult struct {
	VaultStatus   algebraic.Option[ports.VaultStatus]
	StoreStatuses map[string]ports.VaultStatus
	Findings      []DoctorFinding
}

// InspectVaultAndSecrets 执行只读 Vault 生命周期检查、权威存储注册表核验与可选 SecretVault.WithSecret 零明文探活。
// 权威 KnownStores 基线优先取实时 VaultStatus / VaultControlRouter 与显式 ExtraKnownStores（含非 nil 空切片 []string{}）；
// 只要存在权威源或状态查询失败，绝不回退陈旧 GraphKnownStores；且在权威源有效但白名单为空时对全部凭据引用发射 unknown_secret_store Error。
func InspectVaultAndSecrets(ctx context.Context, spec VaultSecretCheckSpec) VaultSecretCheckResult {
	var res VaultSecretCheckResult
	var vState vaultDoctorState
	if spec.VaultControlRouter != nil {
		vState = inspectRoutedVaultControls(ctx, spec.VaultControlRouter, spec.VaultControl, spec.Vault != nil, &res)
	} else {
		vState = checkVaultControlStatus(ctx, spec.VaultControl, spec.Vault != nil, &res)
	}
	authoritativeStores := MergeSortedUniqueStrings(spec.ExtraKnownStores, vState.knownStores)
	hasAuthSource := spec.HasExtraKnownStores || spec.ExtraKnownStores != nil || vState.liveAuthoritative
	if !hasAuthSource && !vState.statusFailed {
		authoritativeStores = MergeSortedUniqueStrings(spec.GraphKnownStores, nil)
	}
	enforceEmpty := hasAuthSource && !vState.statusFailed
	checkUnknownSecretStores(spec.AllRefs, authoritativeStores, enforceEmpty, &res)
	if !spec.ProbeSecrets {
		return res
	}
	if spec.Vault == nil {
		appendVaultFinding(&res, DoctorSeverityWarn, "vault_unavailable", "", domi18n.NewMessage(domi18n.KeyUCDoctorVaultUnavailable), nil)
		return res
	}
	if vState.unlocked {
		probeDistinctSecrets(ctx, spec.Vault, credutil.FilterUnlockedSecretRefs(credutil.CollectDistinctRefs(spec.AllRefs), vState.lockedStores), &res)
	}
	return res
}

func (s *Service) runDoctor(ctx context.Context, req DoctorRequest) (DoctorReport, error) {
	rep := DoctorReport{Healthy: true}
	pending, err := s.collectPendingRefs(req.ExtraPending)
	if err != nil {
		return DoctorReport{}, err
	}
	rep.ActivePendingCount = len(pending)
	allRefs, graphStores := s.doctorLoadGraphRefs(ctx, pending, &rep)
	rep.ReferencedCount = len(allRefs)
	rep.DistinctRefCount = len(credutil.CollectDistinctRefs(allRefs))

	checkRes := InspectVaultAndSecrets(ctx, VaultSecretCheckSpec{
		Vault:               s.vault,
		VaultControl:        s.vaultControl,
		VaultControlRouter:  s.vaultControlRouter,
		AllRefs:             allRefs,
		GraphKnownStores:    graphStores,
		ExtraKnownStores:    s.knownStores,
		HasExtraKnownStores: s.hasKnownStores,
		ProbeSecrets:        !req.SkipSecretProbe,
	})
	rep.VaultStatus = checkRes.VaultStatus
	rep.StoreStatuses = checkRes.StoreStatuses
	for _, f := range checkRes.Findings {
		rep.Findings = append(rep.Findings, f)
		if f.Severity == DoctorSeverityError {
			rep.Healthy = false
		}
	}
	return rep, nil
}

func checkVaultControlStatus(ctx context.Context, ctrl ports.VaultControlPort, hasVault bool, res *VaultSecretCheckResult) vaultDoctorState {
	if ctrl == nil {
		return vaultDoctorState{unlocked: hasVault}
	}
	st, err := ctrl.Status(ctx)
	if err != nil {
		appendVaultFinding(res, DoctorSeverityError, "vault_status_failed", "", domi18n.NewMessage(domi18n.KeyUCDoctorVaultStatusFailed), err)
		return vaultDoctorState{statusFailed: true}
	}
	switch st.State() {
	case ports.VaultStateUnlocked:
		res.VaultStatus = algebraic.Some(st)
		return vaultDoctorState{knownStores: st.KnownStores(), unlocked: true, liveAuthoritative: true}
	case ports.VaultStateLocked:
		res.VaultStatus = algebraic.Some(st)
		appendVaultFinding(res, DoctorSeverityWarn, "vault_locked", "", domi18n.NewMessage(domi18n.KeyUCDoctorVaultLockedSkip), nil)
		return vaultDoctorState{knownStores: st.KnownStores(), liveAuthoritative: true}
	case ports.VaultStateUninitialized:
		res.VaultStatus = algebraic.Some(st)
		appendVaultFinding(res, DoctorSeverityWarn, "vault_uninitialized", "", domi18n.NewMessage(domi18n.KeyUCDoctorVaultUninit), nil)
		return vaultDoctorState{knownStores: st.KnownStores(), liveAuthoritative: true}
	default:
		appendVaultFinding(res, DoctorSeverityError, "vault_state_invalid", "", domi18n.NewMessage(domi18n.KeyUCDoctorVaultStateInvalid), nil)
		return vaultDoctorState{statusFailed: true}
	}
}

func (s *Service) doctorLoadGraphRefs(
	ctx context.Context,
	pending []inventory.PendingSecretRef,
	rep *DoctorReport,
) ([]inventory.SecretReference, []string) {
	if s.store == nil {
		return credutil.PendingToSecretRefs(pending), nil
	}
	snap, err := s.store.Load(ctx)
	if err != nil {
		addDoctorFinding(rep, DoctorSeverityError, "store_load_failed", "", domi18n.NewMessage(domi18n.KeyUCDoctorStoreLoadGraph), err)
		// 存储加载失败时仍保留活跃 Pending 凭据引用参与后续存储白名单与只读探活诊断。
		return credutil.PendingToSecretRefs(pending), nil
	}
	return snap.Graph().AllSecretReferences(pending...), snap.Graph().KnownStores()
}

func checkUnknownSecretStores(allRefs []inventory.SecretReference, knownStores []string, enforceEmpty bool, res *VaultSecretCheckResult) {
	if len(knownStores) == 0 && !enforceEmpty {
		return
	}
	for _, sr := range allRefs {
		if !slices.Contains(knownStores, sr.Ref.Store()) {
			appendVaultFinding(res, DoctorSeverityError, "unknown_secret_store", sr.Ref.String(),
				domi18n.NewMessage(domi18n.KeyUCDoctorUnknownStore,
					domi18n.BoundStr("owner", sr.OwnerID),
					domi18n.BoundStr("location", sr.Location.String()),
					domi18n.BoundStr("store", sr.Ref.Store()),
				), nil)
		}
	}
}

func probeDistinctSecrets(ctx context.Context, vault ports.SecretVault, distinct []secret.Ref, res *VaultSecretCheckResult) {
	for _, ref := range distinct {
		err := vault.WithSecret(ctx, ref, func(box *secret.SecretBox) error {
			if !box.IsValid() {
				return ports.ErrCorruptData
			}
			return nil
		})
		switch {
		case err == nil:
		case errors.Is(err, ports.ErrSecretNotFound):
			appendVaultFinding(res, DoctorSeverityError, "secret_not_found", ref.String(), domi18n.NewMessage(domi18n.KeyUCDoctorSecretNotFound), nil)
		case errors.Is(err, ports.ErrVaultLocked):
			appendVaultFinding(res, DoctorSeverityWarn, "vault_locked", ref.String(), domi18n.NewMessage(domi18n.KeyUCDoctorVaultLockedProbe), nil)
		default:
			appendVaultFinding(res, DoctorSeverityError, "secret_probe_failed", ref.String(), domi18n.NewMessage(domi18n.KeyUCDoctorSecretProbeFailed), err)
		}
	}
}

func appendVaultFinding(res *VaultSecretCheckResult, sev DoctorSeverity, code, subject string, msg domi18n.Message, cause error) {
	res.Findings = append(res.Findings, NewLocalizedDoctorFinding(sev, code, subject, msg, cause))
}

func addDoctorFinding(rep *DoctorReport, sev DoctorSeverity, code, subject string, msg domi18n.Message, cause error) {
	rep.Findings = append(rep.Findings, NewLocalizedDoctorFinding(sev, code, subject, msg, cause))
	if sev == DoctorSeverityError {
		rep.Healthy = false
	}
}

// NormalizeKnownStores 校验并归一化凭据存储名称列表（薄转发至 credutil.NormalizeKnownStores，保持 100% 兼容）。
func NormalizeKnownStores(raw []string, baseErr error) ([]string, error) {
	return credutil.NormalizeKnownStores(raw, baseErr)
}

// MergeSortedUniqueStrings 合并两个字符串切片并按字典序排序去重（薄转发至 credutil.MergeSortedUniqueStrings）。
func MergeSortedUniqueStrings(a, b []string) []string {
	return credutil.MergeSortedUniqueStrings(a, b)
}
