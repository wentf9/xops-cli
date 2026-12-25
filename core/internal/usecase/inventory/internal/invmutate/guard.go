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

func (g GuardInput) IsStrictAgentOrMCP() bool {
	p := g.Baseline.Profile()
	return g.MCPSandbox || p == gate.PolicyProfileStrictAgent || !p.IsValid()
}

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
	strictAgent := guard.IsStrictAgentOrMCP()
	enforcesApproval := strictAgent || profile.EnforcesGuardrailThresholds()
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

func CheckAffectedNodeIDsGuard(ids []inventory.NodeID, guard GuardInput) error {
	if len(ids) == 0 {
		return guard.Baseline.CheckEffectNodes()
	}
	raw := make([]string, len(ids))
	for i, id := range ids {
		raw[i] = id.String()
	}
	return checkAffectedRawNodeIDsGuard(raw, guard)
}

func CheckAffectedNodesMutationGuard(affected []inventory.Node, guard GuardInput) error {
	if len(affected) == 0 {
		return guard.Baseline.CheckEffectNodes()
	}
	raw := make([]string, len(affected))
	for i, n := range affected {
		raw[i] = n.ID().String()
	}
	return checkAffectedRawNodeIDsGuard(raw, guard)
}

func checkAffectedRawNodeIDsGuard(raw []string, guard GuardInput) error {
	if err := guard.Baseline.CheckEffectNodes(raw...); err != nil {
		return err
	}
	if guard.MCPSandbox && !guard.Baseline.Profile().EnforcesGuardrailThresholds() {
		return checkMCPSandboxBatchThreshold(raw, guard.Baseline)
	}
	return nil
}

func checkMCPSandboxBatchThreshold(raw []string, b gate.AuthorizedBaseline) error {
	unique := dedupSortedStrings(raw)
	if len(unique) == 0 {
		return nil
	}
	pol := b.Policy()
	batchRank := decisionStrictnessRank(pol.NodeOverrides().EvaluateBatch(pol.ApprovalThreshold(), b.Risk(), unique...))
	if batchRank >= 3 {
		return domi18n.WrapSentinel(gate.ErrAuthorizationDenied, domi18n.EF(gate.ErrScopeEscalated, domi18n.KeyGateReasonNodeOverrideDeny))
	}
	if batchRank > b.BaselineRank() {
		return domi18n.EF(gate.ErrScopeEscalated, domi18n.KeyGateReasonNodeOverrideAppr)
	}
	return nil
}

func buildReverseProxyJumpAdj(g inventory.Graph) map[inventory.NodeID][]inventory.NodeID {
	nodes := g.Nodes()
	nameToID := make(map[string]inventory.NodeID, len(nodes)*2)
	for _, n := range nodes {
		nameToID[n.ID().String()] = n.ID()
		for _, a := range n.Aliases() {
			nameToID[a.String()] = n.ID()
		}
	}
	rev := make(map[inventory.NodeID][]inventory.NodeID)
	for _, n := range nodes {
		for _, hop := range invresolve.ProxyJumpHopHosts(g.EffectiveNodeProxy(n)) {
			if tgt, ok := nameToID[hop]; ok {
				rev[tgt] = append(rev[tgt], n.ID())
			}
		}
	}
	return rev
}

func expandDownstreamProxyJumpNodeIDs(g inventory.Graph, seed []inventory.NodeID) []inventory.NodeID {
	if len(seed) == 0 {
		return nil
	}
	visited := make(map[inventory.NodeID]bool, len(seed))
	queue := make([]inventory.NodeID, 0, len(seed))
	for _, id := range seed {
		if id.IsValid() && !visited[id] {
			visited[id] = true
			queue = append(queue, id)
		}
	}
	if len(queue) == 0 {
		return nil
	}
	rev := buildReverseProxyJumpAdj(g)
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		for _, downstream := range rev[cur] {
			if !visited[downstream] {
				visited[downstream] = true
				queue = append(queue, downstream)
			}
		}
	}
	out := make([]inventory.NodeID, 0, len(visited))
	for id := range visited {
		out = append(out, id)
	}
	return sortDedupNodeIDs(out)
}

func expandDownstreamProxyJumpNodes(g inventory.Graph, seed []inventory.Node) []inventory.NodeID {
	if len(seed) == 0 {
		return nil
	}
	ids := make([]inventory.NodeID, len(seed))
	for i, n := range seed {
		ids[i] = n.ID()
	}
	return expandDownstreamProxyJumpNodeIDs(g, ids)
}

func strictlyDownstreamProxyJumpNodeIDs(g inventory.Graph, seed ...inventory.NodeID) []inventory.NodeID {
	if len(seed) == 0 {
		return nil
	}
	seedSet := make(map[inventory.NodeID]bool, len(seed))
	queue := make([]inventory.NodeID, 0, len(seed))
	for _, id := range seed {
		if id.IsValid() && !seedSet[id] {
			seedSet[id] = true
			queue = append(queue, id)
		}
	}
	if len(queue) == 0 {
		return nil
	}
	rev := buildReverseProxyJumpAdj(g)
	visited := make(map[inventory.NodeID]bool)
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		for _, downstream := range rev[cur] {
			if !visited[downstream] {
				visited[downstream] = true
				queue = append(queue, downstream)
			}
		}
	}
	var out []inventory.NodeID
	for id := range visited {
		if !seedSet[id] {
			out = append(out, id)
		}
	}
	return sortDedupNodeIDs(out)
}

func collectAliasCascadeAffectedNodeIDs(g inventory.Graph, nodeIDs []inventory.NodeID, profIDs []inventory.ProfileID) []inventory.NodeID {
	seed := slices.Clone(nodeIDs)
	if len(profIDs) > 0 {
		profSet := make(map[inventory.ProfileID]bool, len(profIDs))
		for _, pid := range profIDs {
			profSet[pid] = true
		}
		for _, n := range g.Nodes() {
			if slices.ContainsFunc(n.Profiles(), func(pid inventory.ProfileID) bool { return profSet[pid] }) {
				seed = append(seed, n.ID())
			}
		}
	}
	return expandDownstreamProxyJumpNodeIDs(g, seed)
}

func CheckImportAffectedNodeGuards(g inventory.Graph, planRes inventory.ImportPlanResult, guard GuardInput) error {
	if err := checkImportAffectedNodesList(planRes.AffectedNodeIDs, guard); err != nil {
		return err
	}
	if err := checkImportUpdatedIdentityAdHocGuards(g, planRes.Report.Entries, guard); err != nil {
		return err
	}
	return checkImportPrunedNodesGuards(g, planRes.Report.Entries, guard)
}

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

func CheckIdentityAdHocProfileGuard(g inventory.Graph, identID inventory.IdentityID, guard GuardInput) error {
	return CheckIdentityAdHocProfile(g, identID, guard.AdHocRules, guard.IsStrictAgentOrMCP())
}

func CheckIdentityMutationGuards(g inventory.Graph, identID inventory.IdentityID, guard GuardInput) error {
	if err := CheckIdentityAdHocProfileGuard(g, identID, guard); err != nil {
		return err
	}
	return CheckAffectedNodeIDsGuard(expandDownstreamProxyJumpNodes(g, nodesReferencingIdentity(g, identID)), guard)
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

type DoctorExtraFinding struct {
	Code    string
	Subject string
	Msg     domi18n.Message
}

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
