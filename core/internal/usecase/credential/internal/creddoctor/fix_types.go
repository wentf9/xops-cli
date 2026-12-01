package creddoctor

import (
	"slices"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/usecase/credential/internal/credutil"
	"github.com/wentf9/xops-cli/core/ports"
)

// DoctorFixClass 表示 doctor --fix 严格白名单允许的 4 类确定性安全修复类别；零值 DoctorFixClassInvalid 失败关闭。
//
//xops:opaque
//xops:failclosed
type DoctorFixClass uint8

const (
	DoctorFixClassInvalid        DoctorFixClass = iota // 无效修复类别（零值失败关闭）
	DoctorFixClassPermissions                          // 第 1 类：收敛 ~/.xops、config.yaml 与离线库权限
	DoctorFixClassAuditReconcile                       // 第 2 类：对账死亡进程 ~/.xops/run/<pid>.lock（AbortedByCrash）
	DoctorFixClassVaultPrune                           // 第 3 类：清理离线库孤儿暂存与中断重加密残余（严禁删活跃 .lock）
	DoctorFixClassKeyFingerprint                       // 第 4 类：补算并单次 CAS 写回已解锁加密私钥的 INV-F1 公钥指纹
)

// IsValid 报告修复类别是否属于 4 类安全白名单之一。
func (c DoctorFixClass) IsValid() bool {
	return c >= DoctorFixClassPermissions && c <= DoctorFixClassKeyFingerprint
}

// IsZero 报告修复类别是否处于零值无效态。
func (c DoctorFixClass) IsZero() bool { return c == DoctorFixClassInvalid }

// String 返回修复类别规范小写标识。
func (c DoctorFixClass) String() string {
	switch c {
	case DoctorFixClassPermissions:
		return "permissions"
	case DoctorFixClassAuditReconcile:
		return "audit_reconcile"
	case DoctorFixClassVaultPrune:
		return "vault_prune"
	case DoctorFixClassKeyFingerprint:
		return "key_fingerprint"
	default:
		return "invalid"
	}
}

// ParseDoctorFixClass 严格解析 4 类白名单修复类别文本；非法输入返回 DoctorFixClassInvalid。
func ParseDoctorFixClass(raw string) (DoctorFixClass, error) {
	switch strings.TrimSpace(raw) {
	case "permissions":
		return DoctorFixClassPermissions, nil
	case "audit_reconcile":
		return DoctorFixClassAuditReconcile, nil
	case "vault_prune":
		return DoctorFixClassVaultPrune, nil
	case "key_fingerprint":
		return DoctorFixClassKeyFingerprint, nil
	default:
		return DoctorFixClassInvalid, domi18n.EF(credutil.ErrInvalidRequest, domi18n.KeyCommonFieldInvalid,
			domi18n.Str("field", "DoctorFixClass"), domi18n.BoundStr("value", raw))
	}
}

// AppendText 实现 encoding.TextAppender（值接收者），零值失败关闭。
func (c DoctorFixClass) AppendText(b []byte) ([]byte, error) {
	if !c.IsValid() {
		return nil, domi18n.EF(credutil.ErrInvalidRequest, domi18n.KeyCommonFieldInvalid,
			domi18n.Str("field", "DoctorFixClass"), domi18n.Uint64("value", uint64(c)))
	}
	return append(b, c.String()...), nil
}

// MarshalText 实现 encoding.TextMarshaler（值接收者）。
func (c DoctorFixClass) MarshalText() ([]byte, error) { return c.AppendText(nil) }

// UnmarshalText 实现 encoding.TextUnmarshaler，非法值归零失败关闭。
func (c *DoctorFixClass) UnmarshalText(text []byte) error {
	if c == nil {
		return domi18n.EF(credutil.ErrInvalidRequest, domi18n.KeyCommonFieldNil, domi18n.Str("field", "DoctorFixClass"))
	}
	parsed, err := ParseDoctorFixClass(string(text))
	if err != nil {
		*c = DoctorFixClassInvalid
		return err
	}
	*c = parsed
	return nil
}

// DoctorFixStatus 表示单条安全修复动作的执行状态；零值 DoctorFixStatusInvalid 失败关闭。
//
//xops:opaque
//xops:failclosed
type DoctorFixStatus uint8

const (
	DoctorFixStatusInvalid DoctorFixStatus = iota // 无效状态（零值失败关闭）
	DoctorFixStatusPlanned                        // DryRun 计划待执行（零写副作用）
	DoctorFixStatusApplied                        // 已确定性应用修复
	DoctorFixStatusNoOp                           // 无需变更（已符合安全不变量）
	DoctorFixStatusSkipped                        // 依赖未装配或条件不满足而安全跳过
	DoctorFixStatusFailed                         // 单项执行失败（已记录脱敏原因）
)

// IsValid 报告修复动作状态是否有效。
func (s DoctorFixStatus) IsValid() bool {
	return s >= DoctorFixStatusPlanned && s <= DoctorFixStatusFailed
}

// IsZero 报告修复动作状态是否处于零值无效态。
func (s DoctorFixStatus) IsZero() bool { return s == DoctorFixStatusInvalid }

// String 返回修复动作状态规范小写标识。
func (s DoctorFixStatus) String() string {
	switch s {
	case DoctorFixStatusPlanned:
		return "planned"
	case DoctorFixStatusApplied:
		return "applied"
	case DoctorFixStatusNoOp:
		return "noop"
	case DoctorFixStatusSkipped:
		return "skipped"
	case DoctorFixStatusFailed:
		return "failed"
	default:
		return "invalid"
	}
}

// ParseDoctorFixStatus 严格解析修复动作状态规范文本。
func ParseDoctorFixStatus(raw string) (DoctorFixStatus, error) {
	switch strings.TrimSpace(raw) {
	case "planned":
		return DoctorFixStatusPlanned, nil
	case "applied":
		return DoctorFixStatusApplied, nil
	case "noop":
		return DoctorFixStatusNoOp, nil
	case "skipped":
		return DoctorFixStatusSkipped, nil
	case "failed":
		return DoctorFixStatusFailed, nil
	default:
		return DoctorFixStatusInvalid, domi18n.EF(credutil.ErrInvalidRequest, domi18n.KeyCommonFieldInvalid,
			domi18n.Str("field", "DoctorFixStatus"), domi18n.BoundStr("value", raw))
	}
}

// AppendText 实现 encoding.TextAppender（值接收者），零值失败关闭。
func (s DoctorFixStatus) AppendText(b []byte) ([]byte, error) {
	if !s.IsValid() {
		return nil, domi18n.EF(credutil.ErrInvalidRequest, domi18n.KeyCommonFieldInvalid,
			domi18n.Str("field", "DoctorFixStatus"), domi18n.Uint64("value", uint64(s)))
	}
	return append(b, s.String()...), nil
}

// MarshalText 实现 encoding.TextMarshaler（值接收者）。
func (s DoctorFixStatus) MarshalText() ([]byte, error) { return s.AppendText(nil) }

// UnmarshalText 实现 encoding.TextUnmarshaler，非法值归零失败关闭。
func (s *DoctorFixStatus) UnmarshalText(text []byte) error {
	if s == nil {
		return domi18n.EF(credutil.ErrInvalidRequest, domi18n.KeyCommonFieldNil, domi18n.Str("field", "DoctorFixStatus"))
	}
	parsed, err := ParseDoctorFixStatus(string(text))
	if err != nil {
		*s = DoctorFixStatusInvalid
		return err
	}
	*s = parsed
	return nil
}

// VaultDirSpec 描述单个受管离线凭据库的逻辑名称与沙箱目录路径（供 DoctorFix 第 1/3 类使用）。
type VaultDirSpec struct {
	StoreName string
	Dir       pathalg.LocalDir
}

// KeyFingerprintBackfillTarget 描述为缺失 PassphraseBinding 的加密私钥显式指定待校验 PassphraseRef 的回填目标。
type KeyFingerprintBackfillTarget struct {
	IdentityID    inventory.IdentityID
	PassphraseRef secret.Ref
}

// DoctorFixAction 描述单条确定性安全修复动作的结果（零明文，Message 为规范英文，Localized/Cause 供人类展示层延迟本地化）。
type DoctorFixAction struct {
	Class     DoctorFixClass                    `json:"class"`
	Status    DoctorFixStatus                   `json:"status"`
	Subject   string                            `json:"subject,omitzero"`
	Message   string                            `json:"message"`
	Localized algebraic.Option[domi18n.Message] `json:"-"`
	Cause     error                             `json:"-"`
}

// NewLocalizedDoctorFixAction 构造双轨确定性修复动作记录。
func NewLocalizedDoctorFixAction(class DoctorFixClass, status DoctorFixStatus, subject string, msg domi18n.Message, cause error) DoctorFixAction {
	var locOpt algebraic.Option[domi18n.Message]
	if msg.IsValid() {
		locOpt = algebraic.Some(msg)
	}
	return DoctorFixAction{
		Class:     class,
		Status:    status,
		Subject:   security.SanitizePromptText(subject),
		Message:   security.SanitizePromptText(canonicalFindingText(msg, cause)),
		Localized: locOpt,
		Cause:     cause,
	}
}

// DoctorFixReport 封装 doctor --fix 4 类确定性安全白名单修复的汇总报告（零明文、支持 JSON v2 往返）。
type DoctorFixReport struct {
	DryRun            bool                                         `json:"dry_run"`
	Actions           []DoctorFixAction                            `json:"actions,omitzero"`
	PlannedCount      int                                          `json:"planned_count"`
	AppliedCount      int                                          `json:"applied_count"`
	NoOpCount         int                                          `json:"noop_count"`
	SkippedCount      int                                          `json:"skipped_count"`
	FailedCount       int                                          `json:"failed_count"`
	ReconcileReport   algebraic.Option[ports.CrashReconcileReport] `json:"reconcile_report,omitzero"`
	PruneReports      map[string]ports.VaultPruneReport            `json:"prune_reports,omitzero"`
	UpdatedIdentities []inventory.IdentityID                       `json:"updated_identities,omitzero"`
	NewRevision       algebraic.Option[ports.Revision]             `json:"new_revision,omitzero"`
}

// RecordAction 追加一条修复动作并同步维护汇总计数。
func (r *DoctorFixReport) RecordAction(act DoctorFixAction) {
	r.Actions = append(r.Actions, act)
	switch act.Status {
	case DoctorFixStatusPlanned:
		r.PlannedCount++
	case DoctorFixStatusApplied:
		r.AppliedCount++
	case DoctorFixStatusNoOp:
		r.NoOpCount++
	case DoctorFixStatusSkipped:
		r.SkippedCount++
	case DoctorFixStatusFailed:
		r.FailedCount++
	}
}

// AllDoctorFixClasses 按确定性顺序返回全部 4 类安全白名单修复类别。
func AllDoctorFixClasses() []DoctorFixClass {
	return []DoctorFixClass{
		DoctorFixClassPermissions,
		DoctorFixClassAuditReconcile,
		DoctorFixClassVaultPrune,
		DoctorFixClassKeyFingerprint,
	}
}

// ResolveFixClasses 校验并按固定白名单顺序去重解析待执行的修复类别；空切片默认返回全部 4 类。
func ResolveFixClasses(raw []DoctorFixClass) ([]DoctorFixClass, error) {
	if len(raw) == 0 {
		return AllDoctorFixClasses(), nil
	}
	want := make(map[DoctorFixClass]bool, len(raw))
	for i, c := range raw {
		if !c.IsValid() {
			return nil, domi18n.EF(credutil.ErrInvalidRequest, domi18n.KeyCommonIndexInvalid,
				domi18n.Str("field", "Classes"), domi18n.Int("index", i))
		}
		want[c] = true
	}
	out := make([]DoctorFixClass, 0, len(want))
	for _, c := range AllDoctorFixClasses() {
		if want[c] {
			out = append(out, c)
		}
	}
	return out, nil
}

// ValidateBackfillTargets 校验显式私钥指纹回填目标集合无无效值或重复 IdentityID，并返回查找表。
func ValidateBackfillTargets(raw []KeyFingerprintBackfillTarget) (map[inventory.IdentityID]secret.Ref, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	out := make(map[inventory.IdentityID]secret.Ref, len(raw))
	for i, t := range raw {
		if !t.IdentityID.IsValid() || !t.PassphraseRef.IsValid() {
			return nil, domi18n.EF(credutil.ErrInvalidRequest, domi18n.KeyCommonIndexInvalid,
				domi18n.Str("field", "KeyFingerprintBackfills"), domi18n.Int("index", i))
		}
		if _, dup := out[t.IdentityID]; dup {
			return nil, domi18n.EF(credutil.ErrInvalidRequest, domi18n.KeyCommonDuplicateItem,
				domi18n.Str("kind", "identity"), domi18n.BoundStr("value", t.IdentityID.String()))
		}
		out[t.IdentityID] = t.PassphraseRef
	}
	return out, nil
}

// ValidateVaultDirSpecs 校验配置注入的离线凭据库目录列表并返回防御性拷贝。
func ValidateVaultDirSpecs(raw []VaultDirSpec, baseErr error) ([]VaultDirSpec, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	out := make([]VaultDirSpec, 0, len(raw))
	for i, vd := range raw {
		if !vd.Dir.IsValid() {
			return nil, domi18n.EF(baseErr, domi18n.KeyCommonIndexInvalid,
				domi18n.Str("field", "VaultDirs"), domi18n.Int("index", i))
		}
		out = append(out, VaultDirSpec{StoreName: strings.TrimSpace(vd.StoreName), Dir: vd.Dir})
	}
	return slices.Clone(out), nil
}
