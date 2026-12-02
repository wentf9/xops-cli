package inventory

import (
	"context"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/usecase/credential"
	"github.com/wentf9/xops-cli/core/internal/usecase/inventory/internal/invmutate"
	"github.com/wentf9/xops-cli/core/internal/usecase/inventory/internal/invresolve"
)

// DoctorSeverity、DoctorFinding、DoctorRequest 与 DoctorReport 统一复用 credential 与 invmutate 定义。
type (
	DoctorSeverity = credential.DoctorSeverity
	DoctorFinding  = credential.DoctorFinding
	DoctorRequest  = invmutate.DoctorRequest
	DoctorReport   = invmutate.DoctorReport
)

// 诊断严重级别常量别名。
const (
	DoctorSeverityInvalid = credential.DoctorSeverityInvalid
	DoctorSeverityInfo    = credential.DoctorSeverityInfo
	DoctorSeverityWarn    = credential.DoctorSeverityWarn
	DoctorSeverityError   = credential.DoctorSeverityError
)

// Doctor 经 CapInspect 鉴权执行严格只读资产诊断：核验快照、含孤立 Profile 的 Tarjan DAG、adhoc_rules 模板一致性、
// 权威凭据存储表与可选零明文 Vault 探活（复用 credential.InspectVaultAndSecrets）、全路径私钥检查与闲置资产提示。
func (s *Service) Doctor(ctx context.Context, req DoctorRequest) (DoctorReport, error) {
	if err := invresolve.ValidateExtraPending(req.ExtraPending); err != nil {
		closeIfNonNil(req.OperationStream)
		return DoctorReport{}, err
	}
	return runInspect(ctx, s, "doctor", "inventory read-only doctor", req.Risk, req.Approval, req.OperationStream, func(c context.Context) (DoctorReport, error) {
		pending, err := s.mergePendingRefsExcluding(invresolve.ZeroVal[security.OperationID](), req.ExtraPending)
		if err != nil {
			return DoctorReport{}, err
		}
		return s.runDoctor(c, req, pending), nil
	})
}

func (s *Service) runDoctor(ctx context.Context, req DoctorRequest, pending []inventory.PendingSecretRef) DoctorReport {
	rep := DoctorReport{Healthy: true, ActivePendingCount: len(pending)}
	if legacyPath := invresolve.PickIf(strings.TrimSpace(req.LegacyConfigDetectedPath) != "", strings.TrimSpace(req.LegacyConfigDetectedPath), s.legacyConfigDetectedPath); legacyPath != "" {
		// 仅消费上层组合根经无条件文件名级只读 Lstat 双通道探测注入的纯数据提示，严禁本用例层自行访问旧版文件，并以结构化双轨消息输出。
		invmutate.AddDoctorFinding(&rep, DoctorSeverityWarn, "legacy_config_detected", security.SanitizePromptText(legacyPath), domi18n.NewMessage(domi18n.KeyUCDoctorLegacyConfigDetected), nil)
	}
	for _, p := range pending {
		invmutate.AddDoctorFinding(&rep, DoctorSeverityInfo, "active_pending_secret_pin", p.Ref.String(), domi18n.NewMessage(domi18n.KeyUCDoctorPendingSecretPin, domi18n.BoundStr("owner", p.OwnerID)), nil)
	}
	var allRefs []inventory.SecretReference
	var graphStores []string
	if snap, err := s.store.Load(ctx); err != nil {
		invmutate.AddDoctorFinding(&rep, DoctorSeverityError, "store_load_failed", "", domi18n.NewMessage(domi18n.KeyUCDoctorStoreLoadSnap), err)
		for _, p := range pending {
			allRefs = append(allRefs, inventory.SecretReference{Location: inventory.SecretLocPending, OwnerID: p.OwnerID, Ref: p.Ref})
		}
	} else {
		g := snap.Graph()
		rep.Revision, rep.HostCount, rep.IdentityCount, rep.ProfileCount, rep.NodeCount = algebraic.Some(snap.Revision()), len(g.Hosts()), len(g.Identities()), len(g.Profiles()), len(g.Nodes())
		allRefs, graphStores = g.AllSecretReferences(pending...), g.KnownStores()
		s.doctorCheckGraphTopology(ctx, g, req.CheckPrivateKeys, &rep)
	}
	rep.SecretRefCount = len(allRefs)
	vRes := credential.InspectVaultAndSecrets(ctx, credential.VaultSecretCheckSpec{
		Vault: s.vault, VaultControl: s.vaultControl, VaultControlRouter: s.vaultControlRouter, AllRefs: allRefs,
		GraphKnownStores: graphStores, ExtraKnownStores: s.knownStores, HasExtraKnownStores: s.hasKnownStores, ProbeSecrets: req.CheckVaultSecrets,
	})
	rep.VaultStatus = vRes.VaultStatus
	rep.StoreStatuses = vRes.StoreStatuses
	for _, f := range vRes.Findings {
		invmutate.AppendDoctorFinding(&rep, f)
	}
	return rep
}

func (s *Service) doctorCheckGraphTopology(ctx context.Context, g inventory.Graph, checkKeys bool, rep *DoctorReport) {
	if dagRep, err := inventory.ValidateProxyDAG(g.Nodes(), g.Profiles(), s.maxJumpDepth); err != nil {
		invmutate.AddDoctorFinding(rep, DoctorSeverityError, "proxy_dag_invalid", "", domi18n.NewMessage(domi18n.KeyUCDoctorProxyDAGInvalid), err)
	} else {
		rep.DAGMaxDepth = dagRep.MaxObservedDepth
	}
	for _, f := range invmutate.CollectDoctorGraphFindings(g, s.globalOptions.Proxy()) {
		invmutate.AddDoctorFinding(rep, DoctorSeverityWarn, f.Code, f.Subject, f.Msg, nil)
	}
	for _, rf := range invmutate.InspectGraphPrivateKeysAndUnused(ctx, g, checkKeys, s.keySigner, s.guardAdHocRules) {
		invmutate.AddDoctorFinding(rep, invmutate.MapRawDoctorSeverity(rf.Severity), rf.Code, rf.Subject, rf.Msg, rf.Cause)
	}
}
