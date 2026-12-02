package invmutate

import (
	"context"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/events"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/usecase/credential"
	"github.com/wentf9/xops-cli/core/internal/usecase/inventory/internal/invresolve"
	"github.com/wentf9/xops-cli/core/ports"
)

// DoctorRequest 描述只读零泄露资产系统诊断请求。
type DoctorRequest struct {
	CheckVaultSecrets, CheckPrivateKeys bool
	LegacyConfigDetectedPath            string // 可选纯数据只读旧版配置路径覆盖提示（非空时优先于 ServiceConfig 注入值，本包禁触盘）
	ExtraPending                        []inventory.PendingSecretRef
	Risk                                algebraic.Option[security.RiskLevel]
	Approval                            algebraic.Option[gate.ApprovalSubmission]
	OperationStream                     *events.OperationStream
}

// DoctorReport 封装资产系统只读诊断报告（严禁包含任何明文机密，支持 JSON v2 往返）。
type DoctorReport struct {
	Healthy            bool                                `json:"healthy"`
	Revision           algebraic.Option[ports.Revision]    `json:"revision,omitzero"`
	VaultStatus        algebraic.Option[ports.VaultStatus] `json:"vault_status,omitzero"`
	StoreStatuses      map[string]ports.VaultStatus        `json:"store_statuses,omitzero"`
	HostCount          int                                 `json:"host_count"`
	IdentityCount      int                                 `json:"identity_count"`
	ProfileCount       int                                 `json:"profile_count"`
	NodeCount          int                                 `json:"node_count"`
	SecretRefCount     int                                 `json:"secret_ref_count"`
	ActivePendingCount int                                 `json:"active_pending_count"`
	DAGMaxDepth        int                                 `json:"dag_max_depth"`
	ErrorCount         int                                 `json:"error_count"`
	WarnCount          int                                 `json:"warn_count"`
	InfoCount          int                                 `json:"info_count"`
	Findings           []credential.DoctorFinding          `json:"findings,omitzero"`
}

// AddDoctorFinding 构造结构化本地化 DoctorFinding 并累加至 DoctorReport 计数。
func AddDoctorFinding(rep *DoctorReport, sev credential.DoctorSeverity, code, subject string, msg domi18n.Message, cause error) {
	AppendDoctorFinding(rep, credential.NewLocalizedDoctorFinding(sev, code, subject, msg, cause))
}

// AppendDoctorFinding 追加诊断项并同步更新 Healthy / ErrorCount / WarnCount / InfoCount。
func AppendDoctorFinding(rep *DoctorReport, f credential.DoctorFinding) {
	rep.Findings = append(rep.Findings, f)
	switch f.Severity {
	case credential.DoctorSeverityError:
		rep.ErrorCount, rep.Healthy = rep.ErrorCount+1, false
	case credential.DoctorSeverityWarn:
		rep.WarnCount++
	case credential.DoctorSeverityInfo:
		rep.InfoCount++
	}
}

// DoctorRawFinding 承载纯检查子模块产出的结构化诊断条目（Severity: 1=Info, 2=Warn, 3=Error）。
type DoctorRawFinding struct {
	Severity uint8
	Code     string
	Subject  string
	Msg      domi18n.Message
	Cause    error
}

const (
	DoctorSevInfo  uint8 = 1
	DoctorSevWarn  uint8 = 2
	DoctorSevError uint8 = 3
)

// MapRawDoctorSeverity 将内部诊断级别常量映射为公开 credential.DoctorSeverity。
func MapRawDoctorSeverity(sev uint8) credential.DoctorSeverity {
	switch sev {
	case DoctorSevError:
		return credential.DoctorSeverityError
	case DoctorSevWarn:
		return credential.DoctorSeverityWarn
	default:
		return credential.DoctorSeverityInfo
	}
}

// InspectGraphPrivateKeysAndUnused 核验资产图全部身份私钥可用性/指纹一致性（当 checkKeys=true）、
// 顶层 adhoc_rules 缺失模板检查及闲置 Host/Identity/Profile 资产（Identity 与 Profile 均经全图引用反查避免误报）。
func InspectGraphPrivateKeysAndUnused(
	ctx context.Context,
	g inventory.Graph,
	checkKeys bool,
	keySigner ports.KeySignerPort,
	adHocRules inventory.AdHocRuleSet,
) []DoctorRawFinding {
	var out []DoctorRawFinding
	if checkKeys {
		out = append(out, inspectGraphPrivateKeys(ctx, g, keySigner)...)
	}
	out = append(out, inspectAdHocRuleMissingProfiles(g, adHocRules)...)
	for _, h := range g.Hosts() {
		if len(g.FindHostReferences(h.ID())) == 0 {
			out = append(out, DoctorRawFinding{Severity: DoctorSevInfo, Code: "unused_host", Subject: h.ID().String(), Msg: domi18n.NewMessage(domi18n.KeyUCDoctorUnusedHost)})
		}
	}
	for _, id := range g.Identities() {
		if len(g.FindIdentityReferences(id.ID())) == 0 {
			out = append(out, DoctorRawFinding{Severity: DoctorSevInfo, Code: "unused_identity", Subject: id.ID().String(), Msg: domi18n.NewMessage(domi18n.KeyUCDoctorUnusedIdentity)})
		}
	}
	rulesForRef := adHocRules
	if !rulesForRef.IsValid() {
		rulesForRef = inventory.EmptyAdHocRuleSet()
	}
	for _, p := range g.Profiles() {
		if len(g.FindProfileReferences(p.ID(), rulesForRef)) == 0 {
			out = append(out, DoctorRawFinding{Severity: DoctorSevInfo, Code: "unused_profile", Subject: p.ID().String(), Msg: domi18n.NewMessage(domi18n.KeyUCDoctorUnusedProfile)})
		}
	}
	return out
}

func inspectAdHocRuleMissingProfiles(g inventory.Graph, adHocRules inventory.AdHocRuleSet) []DoctorRawFinding {
	if !adHocRules.IsValid() || adHocRules.Len() == 0 {
		return nil
	}
	var out []DoctorRawFinding
	for _, r := range adHocRules.Rules() {
		if _, ok := g.LookupProfile(r.Profile()); !ok {
			out = append(out, DoctorRawFinding{
				Severity: DoctorSevError,
				Code:     "adhoc_rule_missing_profile",
				Subject:  r.Name(),
				Msg: domi18n.NewMessage(
					domi18n.KeyUCDoctorAdHocRuleMissingProfile,
					domi18n.BoundStr("rule", r.Name()),
					domi18n.BoundStr("profile", r.Profile().String()),
				),
			})
		}
	}
	return out
}

func inspectGraphPrivateKeys(ctx context.Context, g inventory.Graph, keySigner ports.KeySignerPort) []DoctorRawFinding {
	if keySigner == nil {
		return []DoctorRawFinding{{Severity: DoctorSevWarn, Code: "key_signer_unavailable", Msg: domi18n.NewMessage(domi18n.KeyUCDoctorKeySignerUnavail)}}
	}
	var out []DoctorRawFinding
	for _, id := range g.Identities() {
		if err := inspectAuthPrivateKeys(ctx, id.ID().String(), id.Auth(), keySigner, &out); err != nil {
			out = append(out, DoctorRawFinding{Severity: DoctorSevError, Code: "unknown_auth_method", Subject: id.ID().String(), Msg: domi18n.NewMessage(domi18n.KeyUCDoctorUnknownAuthMethod), Cause: err})
		}
	}
	return out
}

func inspectAuthPrivateKeys(ctx context.Context, ownerID string, auth inventory.AuthMethod, keySigner ports.KeySignerPort, out *[]DoctorRawFinding) error {
	switch v := auth.(type) {
	case *inventory.AuthPrivateKey:
		checkPrivateKeySet(ctx, ownerID, v, keySigner, out)
	case *inventory.AuthComposite:
		for _, sub := range v.Methods() {
			if err := inspectAuthPrivateKeys(ctx, ownerID, sub, keySigner, out); err != nil {
				return err
			}
		}
	case *inventory.AuthPassword, *inventory.AuthAgent, *inventory.AuthKeyboardInteractive:
	default:
		return inventory.ErrInvalidAuthMethod
	}
	return nil
}

func checkPrivateKeySet(ctx context.Context, ownerID string, pk *inventory.AuthPrivateKey, keySigner ports.KeySignerPort, out *[]DoctorRawFinding) {
	pb, hasPB := pk.Passphrase().Get()
	passOpt := invresolve.PickIf(hasPB, algebraic.Some(pb.PassphraseRef()), algebraic.None[secret.Ref]())
	matched, inspected := !hasPB, false
	for _, kp := range pk.KeyPaths().Slice() {
		if fp, err := keySigner.InspectPrivateKeyFingerprint(ctx, kp, passOpt); err != nil {
			*out = append(*out, DoctorRawFinding{
				Severity: DoctorSevError, Code: "private_key_inspect_failed", Subject: ownerID,
				Msg: domi18n.NewMessage(domi18n.KeyUCDoctorPrivKeyInspectFail, domi18n.BoundStr("path", kp.String())), Cause: err,
			})
		} else {
			inspected, matched = true, matched || (hasPB && fp.Equal(pb.KeyFingerprint()))
		}
	}
	if hasPB && inspected && !matched {
		*out = append(*out, DoctorRawFinding{
			Severity: DoctorSevError, Code: "private_key_fingerprint_mismatch", Subject: ownerID,
			Msg: domi18n.NewMessage(domi18n.KeyUCDoctorPrivKeyFPMismatch),
		})
	}
}
