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

// IsStrictAgentOrMCP 报告当前写路径是否处于 MCP 沙箱或严格代理配置档（无效配置档失败关闭视同最严）。
func (g GuardInput) IsStrictAgentOrMCP() bool {
	return g.MCPSandbox || g.Profile == gate.PolicyProfileStrictAgent || !g.Profile.IsValid()
}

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

// CheckAffectedNodesMutationGuard 在间接更新 Host / Identity / Profile / DefaultIdentity 或执行声明式 Sync Update/Prune 时，
// 对资产图中全部受影响节点逐一调用 guard.EvalNode 执行失败关闭护栏复核：
//   - 任意受影响节点在 RiskModerate 下评估为 Deny（或无效决策）时，无论何种配置档均返回 ErrAuthorizationDenied（同时匹配 ErrScopeEscalated）；
//   - 在强制审批配置档（strict_agent / strict_operator 或无效配置档）下，若任意受影响节点经 NodeOverrides 抬升至高于全局基线的审批级别，
//     因外层门控未绑定该节点 ID，必须失败关闭返回 gate.ErrScopeEscalated 阻断绕过。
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

// CheckImportAffectedNodeGuards 对 ComputeImportPlan 产出的全部直接/间接 Update 与 Prune 节点执行护栏复核与删节点保护（ADR-021 R-B5），
// 并在 strict_agent/MCP 下阻断篡改被 adhoc_rules Profile 引用的 Identity。
func CheckImportAffectedNodeGuards(g inventory.Graph, planRes inventory.ImportPlanResult, guard GuardInput) error {
	if err := checkImportAffectedNodesList(g, planRes.AffectedNodeIDs, guard); err != nil {
		return err
	}
	if err := checkImportUpdatedIdentityAdHocGuards(g, planRes.Report.Entries, guard); err != nil {
		return err
	}
	return checkImportPrunedNodesGuards(g, planRes.Report.Entries, guard)
}

// CheckIdentityAdHocProfileGuard 在 strict_agent / MCP 下阻断修改正被顶层 adhoc_rules 引用 Profile 所绑定的 Identity，
// 防止 AI/沙箱经间接篡改 Identity 跨界投毒人类 CLI 的 AdHocRules 解析。
func CheckIdentityAdHocProfileGuard(g inventory.Graph, identID inventory.IdentityID, guard GuardInput) error {
	if !guard.IsStrictAgentOrMCP() || !identID.IsValid() {
		return nil
	}
	for _, p := range g.Profiles() {
		if pid, has := p.IdentityRef().Get(); has && pid.Equal(identID) && len(guard.AdHocRules.ReferencesProfile(p.ID())) > 0 {
			return domi18n.EF(gate.ErrAuthorizationDenied, domi18n.KeyUCInvAdHocRuleProfileProtected, domi18n.BoundStr("profile", p.ID().String()))
		}
	}
	return nil
}

// CheckIdentityMutationGuards 对目标 Identity 统一执行 adhoc_rules Profile 防投毒与全量受影响节点护栏复核，
// 供 UpdateIdentity、EnrollTOTP、EnrollChallenge 与 EnrollEncryptedPrivateKeyIdentity(ReplaceExisting) 对称复用。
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

func checkImportAffectedNodesList(g inventory.Graph, ids []inventory.NodeID, guard GuardInput) error {
	if len(ids) == 0 {
		return nil
	}
	nodeByID := make(map[inventory.NodeID]inventory.Node, len(g.Nodes()))
	for _, n := range g.Nodes() {
		nodeByID[n.ID()] = n
	}
	affected := make([]inventory.Node, 0, len(ids))
	for _, id := range ids {
		if n, ok := nodeByID[id]; ok {
			affected = append(affected, n)
		}
	}
	return CheckAffectedNodesMutationGuard(affected, guard)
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

// BuildGuardInput 组装变更前置护栏检查输入（克隆活跃首连租约映射并提取 Gate 配置档、护栏策略与只读 adhoc_rules）。
func BuildGuardInput(
	g gate.Authorizer,
	globalProxy option.ProxyRoute,
	adHocRules inventory.AdHocRuleSet,
	active map[security.OperationID]inventory.NodeID,
	mcpSandbox bool,
) GuardInput {
	if !adHocRules.IsValid() {
		adHocRules = inventory.EmptyAdHocRuleSet()
	}
	in := GuardInput{GlobalProxy: globalProxy, AdHocRules: adHocRules, MCPSandbox: mcpSandbox}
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
