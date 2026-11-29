package inventory

import (
	"context"
	"strings"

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

// DoctorSeverity 与 DoctorFinding 复用 credential 包定义，保持全仓只读诊断模型与 JSON v2 往返完全统一。
type (
	DoctorSeverity = credential.DoctorSeverity
	DoctorFinding  = credential.DoctorFinding
)

// 诊断严重级别常量别名。
const (
	DoctorSeverityInvalid = credential.DoctorSeverityInvalid
	DoctorSeverityInfo    = credential.DoctorSeverityInfo
	DoctorSeverityWarn    = credential.DoctorSeverityWarn
	DoctorSeverityError   = credential.DoctorSeverityError
)

// 只读零泄露 Doctor 契约类型定义（支持 JSON v2 往返）。
type (
	// DoctorRequest 描述只读零泄露资产系统诊断请求。
	DoctorRequest struct {
		CheckVaultSecrets, CheckPrivateKeys bool
		LegacyConfigDetectedPath            string // 可选纯数据只读旧版配置路径覆盖提示（非空时优先于 ServiceConfig 注入值，本包禁触盘）
		ExtraPending                        []inventory.PendingSecretRef
		Risk                                algebraic.Option[security.RiskLevel]
		Approval                            algebraic.Option[gate.ApprovalSubmission]
		OperationStream                     *events.OperationStream
	}
	// DoctorReport 封装资产系统只读诊断报告（严禁包含任何明文机密，支持 JSON v2 往返）。
	DoctorReport struct {
		Healthy            bool                                `json:"healthy"`
		Revision           algebraic.Option[ports.Revision]    `json:"revision,omitzero"`
		VaultStatus        algebraic.Option[ports.VaultStatus] `json:"vault_status,omitzero"`
		StoreStatuses      map[string]ports.VaultStatus        `json:"store_statuses,omitzero"`
		HostCount          int                                 `json:"host_count"`
		IdentityCount      int                                 `json:"identity_count"`
		NodeCount          int                                 `json:"node_count"`
		SecretRefCount     int                                 `json:"secret_ref_count"`
		ActivePendingCount int                                 `json:"active_pending_count"`
		DAGMaxDepth        int                                 `json:"dag_max_depth"`
		ErrorCount         int                                 `json:"error_count"`
		WarnCount          int                                 `json:"warn_count"`
		InfoCount          int                                 `json:"info_count"`
		Findings           []DoctorFinding                     `json:"findings,omitzero"`
	}
)

// Doctor 经 CapInspect 鉴权执行严格只读资产诊断：核验快照、跨命名空间 Tarjan DAG、OpenSSH 别名遮蔽、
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
		// 仅消费上层组合根经无条件文件名级只读 Lstat 双通道探测注入的纯数据提示（覆盖仅旧配置与新旧共存场景），严禁本用例层自行访问旧版文件，并以结构化双轨消息输出。
		addFinding(&rep, DoctorSeverityWarn, "legacy_config_detected", security.SanitizePromptText(legacyPath), domi18n.NewMessage(domi18n.KeyUCDoctorLegacyConfigDetected), nil)
	}
	for _, p := range pending {
		addFinding(&rep, DoctorSeverityInfo, "active_pending_secret_pin", p.Ref.String(), domi18n.NewMessage(domi18n.KeyUCDoctorPendingSecretPin, domi18n.BoundStr("owner", p.OwnerID)), nil)
	}
	var allRefs []inventory.SecretReference
	var graphStores []string
	if snap, err := s.store.Load(ctx); err != nil {
		addFinding(&rep, DoctorSeverityError, "store_load_failed", "", domi18n.NewMessage(domi18n.KeyUCDoctorStoreLoadSnap), err)
		for _, p := range pending {
			allRefs = append(allRefs, inventory.SecretReference{Location: inventory.SecretLocPending, OwnerID: p.OwnerID, Ref: p.Ref})
		}
	} else {
		g := snap.Graph()
		rep.Revision, rep.HostCount, rep.IdentityCount, rep.NodeCount = algebraic.Some(snap.Revision()), len(g.Hosts()), len(g.Identities()), len(g.Nodes())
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
		appendDoctorFinding(&rep, f)
	}
	return rep
}

func (s *Service) doctorCheckGraphTopology(ctx context.Context, g inventory.Graph, checkKeys bool, rep *DoctorReport) {
	if dagRep, err := inventory.ValidateProxyDAG(g.Nodes(), s.doctorCheckOpenSSH(ctx, g, rep), s.maxJumpDepth); err != nil {
		addFinding(rep, DoctorSeverityError, "proxy_dag_invalid", "", domi18n.NewMessage(domi18n.KeyUCDoctorProxyDAGInvalid), err)
	} else {
		rep.DAGMaxDepth = dagRep.MaxObservedDepth
	}
	if checkKeys {
		s.doctorCheckPrivateKeys(ctx, g, rep)
	}
	for _, h := range g.Hosts() {
		if len(g.FindHostReferences(h.ID())) == 0 {
			addFinding(rep, DoctorSeverityInfo, "unused_host", h.ID().String(), domi18n.NewMessage(domi18n.KeyUCDoctorUnusedHost), nil)
		}
	}
	for _, id := range g.Identities() {
		if len(g.FindIdentityReferences(id.ID())) == 0 {
			addFinding(rep, DoctorSeverityInfo, "unused_identity", id.ID().String(), domi18n.NewMessage(domi18n.KeyUCDoctorUnusedIdentity), nil)
		}
	}
}

func (s *Service) doctorCheckOpenSSH(ctx context.Context, g inventory.Graph, rep *DoctorReport) []inventory.OpenSSHJumpNode {
	if s.openSSH == nil {
		return nil
	}
	vhs, err := s.openSSH.ListVirtualHosts(ctx)
	if err != nil {
		addFinding(rep, DoctorSeverityWarn, "openssh_source_error", "", domi18n.NewMessage(domi18n.KeyUCDoctorOpenSSHReadFailed), err)
		return nil
	}
	managed := invresolve.IndexManagedNames(g.Nodes())
	for _, vh := range vhs {
		if vh.IsValid() && managed[vh.Alias()] {
			addFinding(rep, DoctorSeverityWarn, "openssh_alias_shadowed", vh.Alias(), domi18n.NewMessage(domi18n.KeyUCDoctorOpenSSHAliasShadow), nil)
		}
	}
	jns, err := invresolve.VirtualHostsToJumpNodes(vhs)
	if err != nil {
		addFinding(rep, DoctorSeverityWarn, "openssh_jump_invalid", "", domi18n.NewMessage(domi18n.KeyUCDoctorOpenSSHJumpInvalid), err)
		return nil
	}
	return jns
}

func (s *Service) doctorCheckPrivateKeys(ctx context.Context, g inventory.Graph, rep *DoctorReport) {
	if s.keySigner == nil {
		addFinding(rep, DoctorSeverityWarn, "key_signer_unavailable", "", domi18n.NewMessage(domi18n.KeyUCDoctorKeySignerUnavail), nil)
		return
	}
	for _, id := range g.Identities() {
		if err := s.inspectAuthPrivateKeys(ctx, id.ID().String(), id.Auth(), rep); err != nil {
			addFinding(rep, DoctorSeverityError, "unknown_auth_method", id.ID().String(), domi18n.NewMessage(domi18n.KeyUCDoctorUnknownAuthMethod), err)
		}
	}
}

func (s *Service) inspectAuthPrivateKeys(ctx context.Context, ownerID string, auth inventory.AuthMethod, rep *DoctorReport) error {
	switch v := auth.(type) {
	case *inventory.AuthPrivateKey:
		s.checkPrivateKeySet(ctx, ownerID, v, rep)
	case *inventory.AuthComposite:
		for _, sub := range v.Methods() {
			if err := s.inspectAuthPrivateKeys(ctx, ownerID, sub, rep); err != nil {
				return err
			}
		}
	case *inventory.AuthPassword, *inventory.AuthAgent, *inventory.AuthKeyboardInteractive:
	default:
		return inventory.ErrInvalidAuthMethod
	}
	return nil
}

func (s *Service) checkPrivateKeySet(ctx context.Context, ownerID string, pk *inventory.AuthPrivateKey, rep *DoctorReport) {
	pb, hasPB := pk.Passphrase().Get()
	passOpt := invresolve.PickIf(hasPB, algebraic.Some(pb.PassphraseRef()), algebraic.None[secret.Ref]())
	matched, inspected := !hasPB, false
	for _, kp := range pk.KeyPaths().Slice() {
		if fp, err := s.keySigner.InspectPrivateKeyFingerprint(ctx, kp, passOpt); err != nil {
			addFinding(rep, DoctorSeverityError, "private_key_inspect_failed", ownerID, domi18n.NewMessage(domi18n.KeyUCDoctorPrivKeyInspectFail, domi18n.BoundStr("path", kp.String())), err)
		} else {
			inspected, matched = true, matched || (hasPB && fp.Equal(pb.KeyFingerprint()))
		}
	}
	if hasPB && inspected && !matched {
		addFinding(rep, DoctorSeverityError, "private_key_fingerprint_mismatch", ownerID, domi18n.NewMessage(domi18n.KeyUCDoctorPrivKeyFPMismatch), nil)
	}
}

func addFinding(rep *DoctorReport, sev DoctorSeverity, code, subject string, msg domi18n.Message, cause error) {
	appendDoctorFinding(rep, credential.NewLocalizedDoctorFinding(sev, code, subject, msg, cause))
}

func appendDoctorFinding(rep *DoctorReport, f DoctorFinding) {
	rep.Findings = append(rep.Findings, f)
	switch f.Severity {
	case DoctorSeverityError:
		rep.ErrorCount, rep.Healthy = rep.ErrorCount+1, false
	case DoctorSeverityWarn:
		rep.WarnCount++
	case DoctorSeverityInfo:
		rep.InfoCount++
	}
}
