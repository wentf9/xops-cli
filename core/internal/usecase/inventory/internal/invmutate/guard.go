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

// IsStrictAgentOrMCP 报告当前写路径是否处于 MCP 沙箱或严格代理配置档（无效基线/配置档失败关闭视同最严）。
func (g GuardInput) IsStrictAgentOrMCP() bool {
	p := g.Baseline.Profile()
	return g.MCPSandbox || p == gate.PolicyProfileStrictAgent || !p.IsValid()
}

// CheckGuardrailRenamePolicy 对全部拟重命名节点对执行「重命名全风险谱单调律（定理 2）」（严格失败关闭）：
//   - 无效 AuthorizedBaseline 在存在待重命名节点对时立即返回 gate.ErrAuthorizationDenied；
//   - 全 Profile（含 DirectOperator）无条件阻断 newDenied，以及 oldDenied && (strictAgent || weakened || indirectSync)；
//   - 强制审批 Profile（EnforcesGuardrailThresholds || !Profile.IsValid）以真实 EvaluateBatch(u, v) > BaselineRank() 阻断越权；
//   - 护栏减弱（weakened）在 strict_agent 或 strictDrift=true 下阻断，其余情形返回结构化告警。
func CheckGuardrailRenamePolicy(
	guard GuardInput,
	pairs []RenamePair,
	strictDrift bool,
	indirectSync bool,
) (map[inventory.NodeID][]domi18n.Message, error) {
	if len(pairs) == 0 {
		return nil, nil
	}
	if !guard.Baseline.IsValid() {
		return nil, domi18n.WrapSentinel(gate.ErrAuthorizationDenied, domi18n.E(domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "AuthorizedBaseline")))
	}
	pol := guard.Baseline.Policy()
	overrides, base := pol.NodeOverrides(), pol.ApprovalThreshold()
	profile := guard.Baseline.Profile()
	strictAgent := profile == gate.PolicyProfileStrictAgent || !profile.IsValid()
	enforcesApproval := profile.EnforcesGuardrailThresholds() || !profile.IsValid()
	baselineRank := guard.Baseline.BaselineRank()
	authRisk := guard.Baseline.Risk()
	out := make(map[inventory.NodeID][]domi18n.Message)
	for _, p := range pairs {
		u, v := p.OldID.String(), p.NewID.String()
		weakened, oldDenied, newDenied := evaluateRenameGuardrailPair(overrides, base, u, v)
		pairReqRank := decisionStrictnessRank(overrides.EvaluateBatch(base, authRisk, u, v))
		if err := classifyRenameBlockError(u, v, strictAgent, enforcesApproval, strictDrift, indirectSync, weakened, oldDenied, newDenied, pairReqRank, baselineRank); err != nil {
			return nil, err
		}
		if weakened {
			out[p.OldID] = append(out[p.OldID], domi18n.NewMessage(
				domi18n.KeyUCInvRenamePolicyDrift,
				domi18n.BoundStr("old", u),
				domi18n.BoundStr("new", v),
			))
		}
	}
	return out, nil
}

func classifyRenameBlockError(
	u, v string,
	strictAgent, enforcesApproval, strictDrift, indirectSync, weakened, oldDenied, newDenied bool,
	pairReqRank, baselineRank uint8,
) error {
	if newDenied || (oldDenied && (strictAgent || weakened || indirectSync)) {
		return domi18n.WrapSentinel(gate.ErrAuthorizationDenied, domi18n.EF(gate.ErrScopeEscalated, domi18n.KeyUCInvRenamePolicyDrift,
			domi18n.BoundStr("old", u), domi18n.BoundStr("new", v)))
	}
	if (enforcesApproval && pairReqRank > baselineRank) || (weakened && (strictAgent || strictDrift)) {
		return domi18n.EF(gate.ErrScopeEscalated, domi18n.KeyUCInvRenamePolicyDrift,
			domi18n.BoundStr("old", u), domi18n.BoundStr("new", v))
	}
	return nil
}

func evaluateRenameGuardrailPair(overrides security.NodeOverrides, base security.RiskLevel, oldID, newID string) (weakened, oldDenied, newDenied bool) {
	for _, risk := range [3]security.RiskLevel{security.RiskSafe, security.RiskModerate, security.RiskDangerous} {
		oldRank := decisionStrictnessRank(overrides.EvaluateNode(base, risk, oldID))
		newRank := decisionStrictnessRank(overrides.EvaluateNode(base, risk, newID))
		if oldRank == 3 {
			oldDenied = true
		}
		if newRank == 3 {
			newDenied = true
		}
		if newRank < oldRank {
			weakened = true
		}
	}
	return weakened, oldDenied, newDenied
}

func decisionStrictnessRank(dec security.GuardrailDecision) uint8 {
	if dec == nil || !dec.IsValid() {
		return 3
	}
	return dec.Kind().StrictnessRank()
}

// CheckAffectedNodeIDsGuard 对一组受影响节点 ID 委托外层授权基线执行门控基线守恒复核。
func CheckAffectedNodeIDsGuard(ids []inventory.NodeID, guard GuardInput) error {
	if len(ids) == 0 {
		return guard.Baseline.CheckEffectNodes()
	}
	raw := make([]string, len(ids))
	for i, id := range ids {
		raw[i] = id.String()
	}
	return guard.Baseline.CheckEffectNodes(raw...)
}

// CheckAffectedNodesMutationGuard 在间接更新 Host / Identity / Profile / DefaultIdentity 或共享资产包变更时，
// 将全部受影响节点委托 guard.Baseline.CheckEffectNodes 按门控基线守恒定理复核。
func CheckAffectedNodesMutationGuard(affected []inventory.Node, guard GuardInput) error {
	if len(affected) == 0 {
		return guard.Baseline.CheckEffectNodes()
	}
	raw := make([]string, len(affected))
	for i, n := range affected {
		raw[i] = n.ID().String()
	}
	return guard.Baseline.CheckEffectNodes(raw...)
}

// CheckImportAffectedNodeGuards 对 ComputeImportPlan 产出的全部受影响节点闭包（含新增、更新、裁剪与间接引用）
// 执行门控基线守恒复核与删节点保护（ADR-021 R-B5 / P1-6），并在 strict_agent/MCP 下阻断篡改被 adhoc_rules Profile 引用的 Identity。
func CheckImportAffectedNodeGuards(g inventory.Graph, planRes inventory.ImportPlanResult, guard GuardInput) error {
	if err := checkImportAffectedNodesList(planRes.AffectedNodeIDs, guard); err != nil {
		return err
	}
	if err := checkImportUpdatedIdentityAdHocGuards(g, planRes.Report.Entries, guard); err != nil {
		return err
	}
	return checkImportPrunedNodesGuards(g, planRes.Report.Entries, guard)
}

// CheckIdentityAdHocProfile 在 strict_agent / MCP 下阻断修改正被顶层 adhoc_rules 引用 Profile 所绑定的 Identity，
// 防止 AI/沙箱经间接篡改 Identity 跨界投毒人类 CLI 的 AdHocRules 解析（供 VaultSaga 写路径与常规写路径共同复用）。
func CheckIdentityAdHocProfile(g inventory.Graph, identID inventory.IdentityID, rules inventory.AdHocRuleSet, strictAgentOrMCP bool) error {
	if !strictAgentOrMCP || !identID.IsValid() || !rules.IsValid() {
		return nil
	}
	for _, p := range g.Profiles() {
		if pid, has := p.IdentityRef().Get(); has && pid.Equal(identID) && len(rules.ReferencesProfile(p.ID())) > 0 {
			return domi18n.EF(gate.ErrAuthorizationDenied, domi18n.KeyUCInvAdHocRuleProfileProtected, domi18n.BoundStr("profile", p.ID().String()))
		}
	}
	return nil
}

// CheckIdentityAdHocProfileGuard 在 GuardInput 上下文下阻断修改正被顶层 adhoc_rules 引用 Profile 所绑定的 Identity。
func CheckIdentityAdHocProfileGuard(g inventory.Graph, identID inventory.IdentityID, guard GuardInput) error {
	return CheckIdentityAdHocProfile(g, identID, guard.AdHocRules, guard.IsStrictAgentOrMCP())
}

// CheckIdentityMutationGuards 对目标 Identity 统一执行 adhoc_rules Profile 防投毒与全量受影响节点护栏复核，
// 供 UpdateIdentity 与 EnrollChallenge 对称复用。
func CheckIdentityMutationGuards(g inventory.Graph, identID inventory.IdentityID, guard GuardInput) error {
	if err := CheckIdentityAdHocProfileGuard(g, identID, guard); err != nil {
		return err
	}
	return CheckAffectedNodesMutationGuard(nodesReferencingIdentity(g, identID), guard)
}

func checkImportUpdatedIdentityAdHocGuards(g inventory.Graph, entries []inventory.ImportEntry, guard GuardInput) error {
	if !guard.IsStrictAgentOrMCP() {
		return nil
	}
	for _, e := range entries {
		if e.AssetKind != "identity" || e.Action != inventory.ImportActionUpdate {
			continue
		}
		iid, err := inventory.ParseIdentityID(e.AssetID)
		if err != nil {
			return domi18n.WrapSentinel(invresolve.ErrInvalidRequest, err)
		}
		if err := CheckIdentityAdHocProfileGuard(g, iid, guard); err != nil {
			return err
		}
	}
	return nil
}

func checkImportAffectedNodesList(ids []inventory.NodeID, guard GuardInput) error {
	return CheckAffectedNodeIDsGuard(ids, guard)
}

func checkImportPrunedNodesGuards(g inventory.Graph, entries []inventory.ImportEntry, guard GuardInput) error {
	for _, e := range entries {
		if e.AssetKind != "node" || e.Action != inventory.ImportActionPrune {
			continue
		}
		nid, err := inventory.ParseNodeID(e.AssetID)
		if err != nil {
			return domi18n.WrapSentinel(invresolve.ErrInvalidRequest, err)
		}
		if err := CheckDeleteNodeGuards(g, nid, guard); err != nil {
			return err
		}
	}
	return nil
}

// CheckExternalNodeReferences 检测顶层全局 options.proxy 对 targetNames 的依赖；
// 存在悬空风险时返回结构化 AssetReferencedError，零写盘。
func CheckExternalNodeReferences(
	targetID inventory.NodeID,
	targetNames map[string]bool,
	globalProxy option.ProxyRoute,
) error {
	if len(targetNames) == 0 {
		return nil
	}
	var refs []inventory.AssetReference
	for _, hop := range invresolve.ProxyJumpHopHosts(globalProxy) {
		if targetNames[hop] {
			via := ""
			if hop != targetID.String() {
				via = hop
			}
			refs = append(refs, inventory.AssetReference{
				Location:     inventory.AssetRefGlobalProxyJump,
				FromExternal: "options.proxy",
				Target:       targetID.String(),
				ViaAlias:     via,
			})
		}
	}
	if len(refs) == 0 {
		return nil
	}
	return invresolve.NewAssetReferencedError("node", targetID.String(), refs)
}

// BuildGuardInput 基于活跃未吊销的外层授权基线组装变更前置护栏检查输入（克隆活跃首连租约映射并注入只读 adhoc_rules）。
func BuildGuardInput(
	baseline gate.AuthorizedBaseline,
	globalProxy option.ProxyRoute,
	adHocRules inventory.AdHocRuleSet,
	active map[security.OperationID]inventory.NodeID,
	mcpSandbox bool,
) GuardInput {
	if !adHocRules.IsValid() {
		adHocRules = inventory.EmptyAdHocRuleSet()
	}
	in := GuardInput{Baseline: baseline, GlobalProxy: globalProxy, AdHocRules: adHocRules, MCPSandbox: mcpSandbox}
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

// CheckDeleteNodeGuards 在删除托管节点前统一核查在途首连租约与顶层 options.proxy 依赖。
func CheckDeleteNodeGuards(g inventory.Graph, id inventory.NodeID, guard GuardInput) error {
	if err := CheckActiveEnrollConflict(guard.ActiveEnrollNodes, id); err != nil {
		return err
	}
	if idx := slices.IndexFunc(g.Nodes(), func(n inventory.Node) bool { return n.ID().Equal(id) }); idx >= 0 {
		names := map[string]bool{id.String(): true}
		for _, a := range g.Nodes()[idx].Aliases() {
			names[a.String()] = true
		}
		if err := CheckExternalNodeReferences(id, names, guard.GlobalProxy); err != nil {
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

// CollectDoctorGraphFindings 执行顶层 options.proxy 跳板悬空检测与 NodeID 端点/有效用户失配检测。
func CollectDoctorGraphFindings(g inventory.Graph, globalProxy option.ProxyRoute) []DoctorExtraFinding {
	out := collectGlobalProxyDoctorFindings(g, globalProxy)
	return append(out, collectNodeIDMismatchDoctorFindings(g)...)
}

func collectGlobalProxyDoctorFindings(g inventory.Graph, globalProxy option.ProxyRoute) []DoctorExtraFinding {
	hops := invresolve.ProxyJumpHopHosts(globalProxy)
	if len(hops) == 0 {
		return nil
	}
	managed := invresolve.IndexManagedNames(g.Nodes())
	var out []DoctorExtraFinding
	for _, hop := range hops {
		if !managed[hop] {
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
		effID, okI := g.EffectiveNodeIdentity(n)
		if !okI {
			continue
		}
		ident := identByID[effID]
		if tok, mm := inventory.DetectNodeIDEndpointMismatch(n.ID(), ident.User(), h.Endpoint()); mm {
			out = append(out, DoctorExtraFinding{
				Code: "node_id_endpoint_mismatch", Subject: n.ID().String(),
				Msg: domi18n.NewMessage(domi18n.KeyUCDoctorNodeIDEndpointMismatch, domi18n.BoundStr("token", tok), domi18n.BoundStr("endpoint", h.Endpoint().String())),
			})
		}
	}
	return out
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
