package credential

import (
	"context"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/events"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/usecase/credential/internal/creddoctor"
	"github.com/wentf9/xops-cli/core/internal/usecase/credential/internal/credutil"
	"github.com/wentf9/xops-cli/core/ports"
)

// DoctorSeverity 表示凭据诊断告警严重级别；零值 DoctorSeverityInvalid 严格失败关闭（类型别名，定义下沉至 creddoctor.DoctorSeverity）。
type DoctorSeverity = creddoctor.DoctorSeverity

// 凭据诊断严重级别常量（只读重导出 creddoctor 同名常量，取值与语义 100% 一致）。
const (
	DoctorSeverityInvalid = creddoctor.DoctorSeverityInvalid // 无效级别（零值失败关闭）
	DoctorSeverityInfo    = creddoctor.DoctorSeverityInfo    // 提示信息
	DoctorSeverityWarn    = creddoctor.DoctorSeverityWarn    // 告警（如凭据库锁定）
	DoctorSeverityError   = creddoctor.DoctorSeverityError   // 严重错误（如凭据缺失/损坏/未知存储）
)

// ParseDoctorSeverity 严格解析规范小写诊断严重级别（"info"、"warn"、"error"），非法输入失败关闭返回 DoctorSeverityInvalid
// （薄转发至 creddoctor.ParseDoctorSeverity）。
func ParseDoctorSeverity(raw string) (DoctorSeverity, error) {
	return creddoctor.ParseDoctorSeverity(raw)
}

// DoctorFinding 描述单条凭据健康诊断发现（仅含脱敏元数据，严禁包含任何明文；类型别名，定义下沉至 creddoctor.DoctorFinding）。
type DoctorFinding = creddoctor.DoctorFinding

// NewLocalizedDoctorFinding 构造双轨只读诊断发现：自动由结构化 msg 与可选 cause 派生脱敏规范英文 Message，
// 并保留 json:"-" 的 Localized 与 Cause 供展示层按语种延迟渲染（薄转发至 creddoctor.NewLocalizedDoctorFinding）。
func NewLocalizedDoctorFinding(sev DoctorSeverity, code, subject string, msg domi18n.Message, cause error) DoctorFinding {
	return creddoctor.NewLocalizedDoctorFinding(sev, code, subject, msg, cause)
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

// VaultSecretCheckSpec 定义共享只读 Vault 状态、存储注册表与凭据探活检查的入参规格（供 credential 与 inventory 复用；类型别名）。
type VaultSecretCheckSpec = creddoctor.VaultSecretCheckSpec

// VaultSecretCheckResult 封装共享只读 Vault 与凭据诊断结果（零明文、零副作用；类型别名）。
type VaultSecretCheckResult = creddoctor.VaultSecretCheckResult

// InspectVaultAndSecrets 执行只读 Vault 生命周期检查、权威存储注册表核验与可选 SecretVault.WithSecret 零明文探活
// （薄转发至 creddoctor.InspectVaultAndSecrets，权威 KnownStores 基线与失败关闭语义见其文档）。
func InspectVaultAndSecrets(ctx context.Context, spec VaultSecretCheckSpec) VaultSecretCheckResult {
	return creddoctor.InspectVaultAndSecrets(ctx, spec)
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
