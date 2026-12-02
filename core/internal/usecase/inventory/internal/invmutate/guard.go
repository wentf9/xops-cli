package invmutate

import (
	"slices"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/usecase/inventory/internal/invresolve"
)

// CheckGuardrailRenamePolicy 对全部拟重命名节点对执行 Guardrail NodeOverrides 单调性核查（严格失败关闭）：
//   - 无效 GuardrailPolicy 在存在待重命名节点对时立即返回 gate.ErrAuthorizationDenied；
//   - 无效 PolicyProfileKind 视作最严 strict_agent 处理；
//   - 任何配置档下均禁止通过改名逃离显式 decision_floor=deny（oldDenied && weakened）或经间接 Host/Identity 同步改名受 deny 保护节点；
//   - strict_agent 下任意 oldDenied 或 weakened 均返回 gate.ErrScopeEscalated；
//   - 启用护栏审批的配置档（strict_agent / strict_operator）下，间接 Host/Identity 同步严禁绕过节点级审批直接改名需审批节点；
//   - 非严格代理模式下仅在非 deny 护栏减弱时返回结构化告警（当 strictDrift=true 时亦阻断）。
func CheckGuardrailRenamePolicy(
	profile gate.PolicyProfileKind,
	pol gate.GuardrailPolicy,
	pairs []RenamePair,
	strictDrift bool,
	indirectSync bool,
) (map[inventory.NodeID][]domi18n.Message, error) {
	if len(pairs) == 0 {
		return nil, nil
	}
	if !pol.IsValid() {
		return nil, domi18n.WrapSentinel(gate.ErrAuthorizationDenied, domi18n.E(domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "GuardrailPolicy")))
	}
	overrides := pol.NodeOverrides()
	base := pol.ApprovalThreshold()
	globalModRank := decisionStrictnessRank(security.EvaluateThreshold(security.RiskModerate, base))
	strictAgent := profile == gate.PolicyProfileStrictAgent || !profile.IsValid()
	enforcesApproval := profile.EnforcesGuardrailThresholds()
	out := make(map[inventory.NodeID][]domi18n.Message)
	for _, p := range pairs {
		weakened, oldDenied, oldModRank := evaluateRenameGuardrailPair(overrides, base, p.OldID.String(), p.NewID.String())
		if mustBlockGuardrailRename(strictAgent, enforcesApproval, strictDrift, indirectSync, weakened, oldDenied, oldModRank, globalModRank) {
			return nil, domi18n.EF(gate.ErrScopeEscalated, domi18n.KeyUCInvRenamePolicyDrift,
				domi18n.BoundStr("old", p.OldID.String()),
				domi18n.BoundStr("new", p.NewID.String()))
		}
		if weakened {
			out[p.OldID] = append(out[p.OldID], domi18n.NewMessage(
				domi18n.KeyUCInvRenamePolicyDrift,
				domi18n.BoundStr("old", p.OldID.String()),
				domi18n.BoundStr("new", p.NewID.String()),
			))
		}
	}
	return out, nil
}

func mustBlockGuardrailRename(strictAgent, enforcesApproval, strictDrift, indirectSync, weakened, oldDenied bool, oldModRank, globalModRank int) bool {
	if strictAgent && (oldDenied || weakened) {
		return true
	}
	if oldDenied && (weakened || indirectSync) {
		return true
	}
	// 仅当目标节点受额外 NodeOverrides 抬升至高于全局基线的审批级别（oldModRank > globalModRank）时，
	// 才拦截间接 Host/Identity 同步；普通节点在默认 ApprovalThreshold=RiskModerate 下已由 Gate 对 update_host/update_identity 完成审批。
	if indirectSync && enforcesApproval && oldModRank > globalModRank {
		return true
	}
	return weakened && strictDrift
}

func evaluateRenameGuardrailPair(overrides security.NodeOverrides, base security.RiskLevel, oldID, newID string) (weakened, oldDenied bool, oldModRank int) {
	for _, risk := range [3]security.RiskLevel{security.RiskSafe, security.RiskModerate, security.RiskDangerous} {
		oldDec := overrides.EvaluateNode(base, risk, oldID)
		newDec := overrides.EvaluateNode(base, risk, newID)
		oldRank := decisionStrictnessRank(oldDec)
		newRank := decisionStrictnessRank(newDec)
		if risk == security.RiskModerate {
			oldModRank = oldRank
		}
		if oldRank == 3 {
			oldDenied = true
		}
		if newRank < oldRank {
			weakened = true
		}
	}
	return weakened, oldDenied, oldModRank
}

func decisionStrictnessRank(dec security.GuardrailDecision) int {
	if dec == nil || !dec.IsValid() {
		return 3
	}
	switch dec.(type) {
	case *security.DecisionAllow:
		return 1
	case *security.DecisionNeedApproval:
		return 2
	case *security.DecisionDeny:
		return 3
	default:
		return 3
	}
}

// EvalNode 按护栏策略与全局基准审批阈值评估指定节点在给定操作风险下的决策；无效策略严格失败关闭。
func (g GuardInput) EvalNode(risk security.RiskLevel, nodeID string) (security.GuardrailDecision, error) {
	if !g.Policy.IsValid() {
		return nil, domi18n.WrapSentinel(gate.ErrAuthorizationDenied, domi18n.E(domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "GuardrailPolicy")))
	}
	return g.Policy.NodeOverrides().EvaluateNode(g.Policy.ApprovalThreshold(), risk, nodeID), nil
}

// CheckAffectedNodesMutationGuard 在间接更新已有 Host 或 Identity（无论是否开启 SyncDerivedNodeIDs）时，
// 对资产图中全部受影响的引用节点逐一调用 guard.EvalNode 执行失败关闭护栏复核：
//   - 任意引用节点在 RiskModerate 下评估为 Deny（或无效决策）时，无论何种配置档均返回 ErrAuthorizationDenied（同时匹配 ErrScopeEscalated）；
//   - 在强制审批配置档（strict_agent / strict_operator 或无效配置档）下，若任意引用节点经 NodeOverrides 抬升至高于全局基线的审批级别，
//     因外层 update_host / update_identity 门控未绑定该节点 ID，必须失败关闭返回 gate.ErrScopeEscalated 阻断绕过。
func CheckAffectedNodesMutationGuard(affected []inventory.Node, guard GuardInput) error {
	if len(affected) == 0 {
		return nil
	}
	if !guard.Policy.IsValid() {
		return domi18n.WrapSentinel(gate.ErrAuthorizationDenied, domi18n.E(domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "GuardrailPolicy")))
	}
	globalModRank := decisionStrictnessRank(security.EvaluateThreshold(security.RiskModerate, guard.Policy.ApprovalThreshold()))
	enforcesApproval := guard.Profile.EnforcesGuardrailThresholds() || !guard.Profile.IsValid()
	for _, n := range affected {
		dec, err := guard.EvalNode(security.RiskModerate, n.ID().String())
		if err != nil {
			return err
		}
		rank := decisionStrictnessRank(dec)
		if rank == 3 {
			return domi18n.WrapSentinel(gate.ErrAuthorizationDenied, domi18n.EF(gate.ErrScopeEscalated, domi18n.KeyGateReasonNodeOverrideDeny))
		}
		if enforcesApproval && rank > globalModRank {
			return domi18n.EF(gate.ErrScopeEscalated, domi18n.KeyGateReasonNodeOverrideAppr)
		}
	}
	return nil
}

// CheckExternalNodeReferences 检测顶层全局 options.proxy 与全量入站 ~/.ssh/config 虚拟主机跳板对 targetNames 的依赖；
// 任意外部只读路径存在悬空风险时返回结构化 AssetReferencedError，零写盘。
func CheckExternalNodeReferences(
	targetID inventory.NodeID,
	targetNames map[string]bool,
	globalProxy option.ProxyRoute,
	openSSH []inventory.OpenSSHJumpNode,
) error {
	if len(targetNames) == 0 {
		return nil
	}
	var refs []inventory.AssetReference
	appendExternalGlobalRefs(targetID, targetNames, globalProxy, &refs)
	appendExternalOpenSSHRefs(targetID, targetNames, openSSH, &refs)
	if len(refs) == 0 {
		return nil
	}
	return invresolve.NewAssetReferencedError("node", targetID.String(), refs)
}

func appendExternalGlobalRefs(
	targetID inventory.NodeID,
	targetNames map[string]bool,
	globalProxy option.ProxyRoute,
	out *[]inventory.AssetReference,
) {
	for _, hop := range invresolve.ProxyJumpHopHosts(globalProxy) {
		if targetNames[hop] {
			via := ""
			if hop != targetID.String() {
				via = hop
			}
			*out = append(*out, inventory.AssetReference{
				Location:     inventory.AssetRefGlobalProxyJump,
				FromExternal: "options.proxy",
				Target:       targetID.String(),
				ViaAlias:     via,
			})
		}
	}
}

func appendExternalOpenSSHRefs(
	targetID inventory.NodeID,
	targetNames map[string]bool,
	openSSH []inventory.OpenSSHJumpNode,
	out *[]inventory.AssetReference,
) {
	if len(openSSH) == 0 {
		return
	}
	openSSHAliases := indexOpenSSHAliases(openSSH)
	for _, on := range openSSH {
		if on.IsValid() {
			appendSingleOpenSSHJumpRefs(on, targetID, targetNames, openSSHAliases, out)
		}
	}
}

func indexOpenSSHAliases(openSSH []inventory.OpenSSHJumpNode) map[string]bool {
	out := make(map[string]bool, len(openSSH))
	for _, on := range openSSH {
		if on.IsValid() {
			out[on.Alias()] = true
		}
	}
	return out
}

func appendSingleOpenSSHJumpRefs(
	on inventory.OpenSSHJumpNode,
	targetID inventory.NodeID,
	targetNames, openSSHAliases map[string]bool,
	out *[]inventory.AssetReference,
) {
	for _, hop := range invresolve.ProxyJumpHopHosts(on.Proxy()) {
		if !targetNames[hop] || openSSHAliases[hop] {
			continue
		}
		via := ""
		if hop != targetID.String() {
			via = hop
		}
		*out = append(*out, inventory.AssetReference{
			Location:     inventory.AssetRefOpenSSHProxyJump,
			FromExternal: on.Alias(),
			Target:       targetID.String(),
			ViaAlias:     via,
		})
	}
}

// BuildGuardInput 组装变更前置护栏检查输入（克隆活跃首连租约映射并提取 Gate 配置档与护栏策略）。
func BuildGuardInput(g gate.Authorizer, globalProxy option.ProxyRoute, openSSH []inventory.OpenSSHJumpNode, active map[security.OperationID]inventory.NodeID) GuardInput {
	in := GuardInput{GlobalProxy: globalProxy, OpenSSHNodes: openSSH}
	if g != nil {
		in.Profile, in.Policy = g.Profile(), g.Policy()
	}
	if len(active) > 0 {
		in.ActiveEnrollNodes = make(map[inventory.NodeID]bool, len(active))
		for _, nid := range active {
			if nid.IsValid() {
				in.ActiveEnrollNodes[nid] = true
			}
		}
	}
	return in
}

// CheckActiveEnrollConflict 检查目标节点是否正被任意在途首连暂存租约占用。
func CheckActiveEnrollConflict(active map[inventory.NodeID]bool, ids ...inventory.NodeID) error {
	if len(active) == 0 {
		return nil
	}
	for _, id := range ids {
		if id.IsValid() && active[id] {
			return domi18n.EF(invresolve.ErrInvalidRequest, domi18n.KeyUCInvRenamePendingConflict, domi18n.BoundStr("node", id.String()))
		}
	}
	return nil
}

// CheckDeleteNodeGuards 在删除托管节点前统一核查在途首连租约、顶层 options.proxy 与全量入站 OpenSSH 跳板依赖。
func CheckDeleteNodeGuards(g inventory.Graph, id inventory.NodeID, guard GuardInput) error {
	if err := CheckActiveEnrollConflict(guard.ActiveEnrollNodes, id); err != nil {
		return err
	}
	if idx := slices.IndexFunc(g.Nodes(), func(n inventory.Node) bool { return n.ID().Equal(id) }); idx >= 0 {
		names := map[string]bool{id.String(): true}
		for _, a := range g.Nodes()[idx].Aliases() {
			names[a.String()] = true
		}
		if err := CheckExternalNodeReferences(id, names, guard.GlobalProxy, guard.OpenSSHNodes); err != nil {
			return err
		}
	}
	return nil
}

// DoctorExtraFinding 描述 invmutate 纯资产图静态巡检输出的告警项（供 Doctor 转换为 DoctorFinding）。
type DoctorExtraFinding struct {
	Code    string
	Subject string
	Msg     domi18n.Message
}

// CollectDoctorGraphFindings 执行顶层 options.proxy 跳板悬空检测、NodeID 端点失配检测及托管主机/节点遮蔽键集构造。
func CollectDoctorGraphFindings(g inventory.Graph, globalProxy option.ProxyRoute, openSSH []inventory.OpenSSHJumpNode) []DoctorExtraFinding {
	out := collectGlobalProxyDoctorFindings(g, globalProxy, openSSH)
	return append(out, collectNodeIDMismatchDoctorFindings(g)...)
}

func collectGlobalProxyDoctorFindings(g inventory.Graph, globalProxy option.ProxyRoute, openSSH []inventory.OpenSSHJumpNode) []DoctorExtraFinding {
	hops := invresolve.ProxyJumpHopHosts(globalProxy)
	if len(hops) == 0 {
		return nil
	}
	managed := invresolve.IndexManagedNames(g.Nodes())
	oshSet := indexOpenSSHAliases(openSSH)
	var out []DoctorExtraFinding
	for _, hop := range hops {
		if !managed[hop] && !oshSet[hop] {
			out = append(out, DoctorExtraFinding{
				Code: "global_proxy_hop_missing", Subject: hop,
				Msg: domi18n.NewMessage(domi18n.KeyUCDoctorGlobalProxyHopMissing, domi18n.BoundStr("hop", hop)),
			})
		}
	}
	return out
}

func collectNodeIDMismatchDoctorFindings(g inventory.Graph) []DoctorExtraFinding {
	hostByID := indexHosts(g.Hosts())
	identByID := indexIdentities(g.Identities())
	var out []DoctorExtraFinding
	for _, n := range g.Nodes() {
		h, ok := hostByID[n.HostRef()]
		if !ok {
			continue
		}
		ident := identByID[n.IdentityRef()]
		if tok, mm := inventory.DetectNodeIDEndpointMismatch(n.ID(), ident.User(), h.Endpoint()); mm {
			out = append(out, DoctorExtraFinding{
				Code: "node_id_endpoint_mismatch", Subject: n.ID().String(),
				Msg: domi18n.NewMessage(domi18n.KeyUCDoctorNodeIDEndpointMismatch, domi18n.BoundStr("token", tok), domi18n.BoundStr("endpoint", h.Endpoint().String())),
			})
		}
	}
	return out
}

// IndexOpenSSHShadowKeys 返回全图托管节点 ID/别名及被至少一个节点引用的主机 ID/别名/端点主机名集合，供 Doctor 检测 OpenSSH 别名遮蔽。
func IndexOpenSSHShadowKeys(g inventory.Graph) map[string]bool {
	keys := invresolve.IndexManagedNames(g.Nodes())
	refHosts := make(map[inventory.HostID]bool, len(g.Nodes()))
	for _, n := range g.Nodes() {
		refHosts[n.HostRef()] = true
	}
	for _, h := range g.Hosts() {
		if !refHosts[h.ID()] {
			continue
		}
		keys[h.ID().String()] = true
		keys[h.Endpoint().Host().String()] = true
		for _, a := range h.Aliases() {
			keys[a.String()] = true
		}
	}
	return keys
}

// DiffRemovedAliases 计算从 oldAliases 变更为 newAliases 时被移除的别名列表（有序去重）。
func DiffRemovedAliases(oldAliases, newAliases []inventory.Alias) []inventory.Alias {
	if len(oldAliases) == 0 {
		return nil
	}
	var removed []inventory.Alias
	for _, oldA := range oldAliases {
		if !slices.ContainsFunc(newAliases, oldA.Equal) {
			removed = append(removed, oldA)
		}
	}
	return removed
}
