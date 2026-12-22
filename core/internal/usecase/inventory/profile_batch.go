package inventory

import (
	"context"
	"slices"
	"strconv"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/events"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/usecase/credential"
	"github.com/wentf9/xops-cli/core/internal/usecase/inventory/internal/invmutate"
	"github.com/wentf9/xops-cli/core/internal/usecase/inventory/internal/invresolve"
	"github.com/wentf9/xops-cli/core/ports"
)

type BatchProfileRequest struct {
	ProfileID        inventory.ProfileID
	ProfileIDs       []inventory.ProfileID
	Tags             []inventory.Tag
	NodeIDs          []string
	ClearIdentity    bool
	DryRun           bool
	ExpectedRevision algebraic.Option[ports.Revision]
	ScopeSummary     string
	Risk             algebraic.Option[security.RiskLevel]
	Approver         ports.ApprovalPort
	OperationStream  *events.OperationStream
}

//xops:opaque
//xops:failclosed
type BatchProfileResult struct {
	profileID          inventory.ProfileID
	profileIDs         []inventory.ProfileID
	isDetach           bool
	dryRun             bool
	matched            []inventory.NodeID
	updated            []inventory.NodeID
	unchanged          []inventory.NodeID
	shadowed           []inventory.NodeID
	prunedIdentities   []inventory.IdentityID
	retainedIdentities []inventory.IdentityID
	revision           algebraic.Option[ports.Revision]
	durability         algebraic.Option[ports.DurabilityOutcome]
	valid              bool
}

func (r BatchProfileResult) IsValid() bool {
	if !r.valid || !r.profileID.IsValid() {
		return false
	}
	if r.dryRun || len(r.updated) == 0 {
		return true
	}
	rev, hasRev := r.revision.Get()
	dur, hasDur := r.durability.Get()
	return hasRev && rev.IsValid() && hasDur && dur.IsValid()
}

func (r BatchProfileResult) IsZero() bool                   { return !r.IsValid() }
func (r BatchProfileResult) ProfileID() inventory.ProfileID { return r.profileID }
func (r BatchProfileResult) ProfileIDs() []inventory.ProfileID {
	return slices.Clone(r.profileIDs)
}
func (r BatchProfileResult) IsDetach() bool { return r.isDetach }
func (r BatchProfileResult) DryRun() bool   { return r.dryRun }
func (r BatchProfileResult) MatchedNodeIDs() []inventory.NodeID {
	return slices.Clone(r.matched)
}
func (r BatchProfileResult) UpdatedNodeIDs() []inventory.NodeID {
	return slices.Clone(r.updated)
}
func (r BatchProfileResult) UnchangedNodeIDs() []inventory.NodeID {
	return slices.Clone(r.unchanged)
}
func (r BatchProfileResult) ShadowedNodeIDs() []inventory.NodeID {
	return slices.Clone(r.shadowed)
}
func (r BatchProfileResult) PrunedIdentityIDs() []inventory.IdentityID {
	return slices.Clone(r.prunedIdentities)
}
func (r BatchProfileResult) RetainedIdentityIDs() []inventory.IdentityID {
	return slices.Clone(r.retainedIdentities)
}
func (r BatchProfileResult) Revision() algebraic.Option[ports.Revision] {
	return r.revision
}
func (r BatchProfileResult) Durability() algebraic.Option[ports.DurabilityOutcome] {
	return r.durability
}

func (s *Service) BatchAttachProfile(ctx context.Context, req BatchProfileRequest) (BatchProfileResult, error) {
	return s.execBatchProfile(ctx, req, false)
}

func (s *Service) BatchDetachProfile(ctx context.Context, req BatchProfileRequest) (BatchProfileResult, error) {
	return s.execBatchProfile(ctx, req, true)
}

func (s *Service) execBatchProfile(ctx context.Context, req BatchProfileRequest, isDetach bool) (BatchProfileResult, error) {
	profileIDs, err := validateBatchProfileRequest(req, isDetach)
	if err != nil {
		closeIfNonNil(req.OperationStream)
		return BatchProfileResult{}, err
	}
	action := "batch_attach_profile"
	if isDetach {
		action = "batch_detach_profile"
	}
	summary := strings.TrimSpace(req.ScopeSummary)
	if summary == "" {
		summary = action + " " + joinProfileIDCSV(profileIDs)
	}
	if req.DryRun {
		return runInspect(ctx, s, action+"_plan", summary, req.Risk, req.Approver, req.OperationStream, func(c context.Context) (BatchProfileResult, error) {
			res, _, rErr := s.runBatchProfileCAS(c, profileIDs, req, isDetach, invmutate.GuardInput{}, false)
			return res, rErr
		})
	}
	target, params, err := s.prepareBatchProfileGateBinding(ctx, profileIDs, req, isDetach)
	if err != nil {
		closeIfNonNil(req.OperationStream)
		return BatchProfileResult{}, err
	}
	return runMutate(ctx, s, action, target, params, summary, req.Risk, req.Approver, req.OperationStream, func(
		c context.Context,
		guard invmutate.GuardInput,
	) (BatchProfileResult, string, string, error) {
		res, unkCode, rErr := s.runBatchProfileCAS(c, profileIDs, req, isDetach, guard, true)
		return res, unkCode, invresolve.ErrMsg(rErr), rErr
	})
}

func (s *Service) prepareBatchProfileGateBinding(
	ctx context.Context,
	profileIDs []inventory.ProfileID,
	req BatchProfileRequest,
	isDetach bool,
) (target credential.GateTargetBinding, params map[string]string, err error) {
	if err = s.requireStoreAndGate(ctx, req.Risk); err != nil {
		return target, nil, err
	}
	if s.gate.IsHalted() {
		return target, nil, gate.ErrGateHalted
	}
	snap, err := s.loadSnapshotAt(ctx, req.ExpectedRevision)
	if err != nil {
		return target, nil, err
	}
	plan, err := buildBatchProfilePlan(snap.Graph(), profileIDs, req, isDetach)
	if err != nil {
		return target, nil, err
	}
	params = buildBatchProfileGateParams(profileIDs, req, isDetach)
	effRisk := credential.EnforceMinRisk(security.RiskModerate, req.Risk)
	rawIDs := make([]string, len(plan.updated))
	for i, id := range plan.updated {
		rawIDs[i] = id.String()
	}
	boundIDs, total, truncated := invmutate.SelectNodeIDsForGate(rawIDs, s.gate.Policy(), effRisk, invmutate.DefaultMaxImportBoundNodeIDs)
	if truncated {
		params["affected_node_count"] = strconv.Itoa(total)
		params["node_ids_truncated"] = "true"
	}
	switch len(boundIDs) {
	case 0:
		target = credential.GlobalGateTarget()
	case 1:
		target = credential.SingleNodeGateTarget(boundIDs[0])
	default:
		target = credential.MultiNodeGateTarget(boundIDs...)
	}
	return target, params, nil
}

func validateBatchProfileRequest(req BatchProfileRequest, isDetach bool) ([]inventory.ProfileID, error) {
	profileIDs, err := normalizeBatchProfileIDs(req)
	if err != nil {
		return nil, err
	}
	if isDetach && req.ClearIdentity {
		return nil, domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonMutuallyExclusive, domi18n.Str("first", "detach"), domi18n.Str("second", "ClearIdentity"))
	}
	if len(req.Tags) == 0 && len(req.NodeIDs) == 0 {
		return nil, domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonOneOfRequired, domi18n.Str("options", "Tags, NodeIDs"))
	}
	for i, tag := range req.Tags {
		if !tag.IsValid() {
			return nil, domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonIndexInvalid, domi18n.Str("field", "Tags"), domi18n.Int("index", i))
		}
	}
	for i, raw := range req.NodeIDs {
		if strings.TrimSpace(raw) == "" {
			return nil, domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonIndexInvalid, domi18n.Str("field", "NodeIDs"), domi18n.Int("index", i))
		}
	}
	if rev, ok := req.ExpectedRevision.Get(); ok && !rev.IsValid() {
		return nil, domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "ExpectedRevision"))
	}
	return profileIDs, nil
}

func normalizeBatchProfileIDs(req BatchProfileRequest) ([]inventory.ProfileID, error) {
	var out []inventory.ProfileID
	appendUnique := func(pid inventory.ProfileID) {
		if !slices.ContainsFunc(out, pid.Equal) {
			out = append(out, pid)
		}
	}
	if req.ProfileID.IsValid() {
		appendUnique(req.ProfileID)
	} else if len(req.ProfileIDs) == 0 {
		return nil, domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "ProfileID"))
	}
	for i, pid := range req.ProfileIDs {
		if !pid.IsValid() {
			return nil, domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonIndexInvalid, domi18n.Str("field", "ProfileIDs"), domi18n.Int("index", i))
		}
		appendUnique(pid)
	}
	if len(out) > inventory.MaxNodeProfiles {
		return nil, domi18n.EF(ErrInvalidRequest, domi18n.KeyUCInvProfileLimitExceeded,
			domi18n.BoundStr("node", "*"), domi18n.Int("limit", inventory.MaxNodeProfiles))
	}
	return out, nil
}

func buildBatchProfileGateParams(profileIDs []inventory.ProfileID, req BatchProfileRequest, isDetach bool) map[string]string {
	op := "attach"
	if isDetach {
		op = "detach"
	}
	p := map[string]string{
		"profile_id":     profileIDs[0].String(),
		"profile_ids":    joinProfileIDCSV(profileIDs),
		"op":             op,
		"clear_identity": strconv.FormatBool(req.ClearIdentity),
		"dry_run":        strconv.FormatBool(req.DryRun),
	}
	if len(req.Tags) > 0 {
		tags := make([]string, len(req.Tags))
		for i, t := range req.Tags {
			tags[i] = t.String()
		}
		slices.Sort(tags)
		p["tags"] = strings.Join(slices.Compact(tags), ",")
	}
	if len(req.NodeIDs) > 0 {
		nodes := make([]string, len(req.NodeIDs))
		for i, id := range req.NodeIDs {
			nodes[i] = strings.TrimSpace(id)
		}
		slices.Sort(nodes)
		p["nodes"] = strings.Join(slices.Compact(nodes), ",")
	}
	return p
}

func joinProfileIDCSV(ids []inventory.ProfileID) string {
	parts := make([]string, len(ids))
	for i, id := range ids {
		parts[i] = id.String()
	}
	return strings.Join(parts, ",")
}

type batchProfilePlan struct {
	nextNodes          []inventory.Node
	nextIdents         []inventory.Identity
	matched            []inventory.NodeID
	updated            []inventory.NodeID
	unchanged          []inventory.NodeID
	shadowed           []inventory.NodeID
	prunedIdentities   []inventory.IdentityID
	retainedIdentities []inventory.IdentityID
}

func (s *Service) runBatchProfileCAS(
	ctx context.Context,
	profileIDs []inventory.ProfileID,
	req BatchProfileRequest,
	isDetach bool,
	guard invmutate.GuardInput,
	commit bool,
) (BatchProfileResult, string, error) {
	snap, err := s.loadSnapshotAt(ctx, req.ExpectedRevision)
	if err != nil {
		return BatchProfileResult{}, "", err
	}
	g := snap.Graph()
	plan, err := buildBatchProfilePlan(g, profileIDs, req, isDetach)
	if err != nil {
		return BatchProfileResult{}, "", err
	}
	var nextGraph inventory.Graph
	if len(plan.updated) > 0 {
		if commit {
			if err := invmutate.CheckActiveEnrollConflict(guard.ActiveEnrollNodes, plan.updated...); err != nil {
				return BatchProfileResult{}, "", err
			}
			if err := invmutate.CheckAffectedNodeIDsGuard(plan.updated, guard); err != nil {
				return BatchProfileResult{}, "", err
			}
		}
		nextGraph, err = s.buildValidatedGraph(ctx, g, g.Hosts(), plan.nextIdents, g.Profiles(), g.DefaultIdentity(), plan.nextNodes)
		if err != nil {
			return BatchProfileResult{}, "", err
		}
		if commit {
			if err := credential.CheckGraphMutationBaseline(g, nextGraph, nil, guard.Baseline); err != nil {
				return BatchProfileResult{}, "", err
			}
		}
	}
	if !commit || len(plan.updated) == 0 {
		return BatchProfileResult{
			profileID:          profileIDs[0],
			profileIDs:         slices.Clone(profileIDs),
			isDetach:           isDetach,
			dryRun:             !commit,
			matched:            plan.matched,
			updated:            plan.updated,
			unchanged:          plan.unchanged,
			shadowed:           plan.shadowed,
			prunedIdentities:   plan.prunedIdentities,
			retainedIdentities: plan.retainedIdentities,
			revision:           algebraic.Some(snap.Revision()),
			valid:              true,
		}, "", nil
	}
	_, newRev, out, unkCode, err := s.commitGraphCAS(ctx, snap.Revision(), nextGraph, "commit_missing_revision")
	if err != nil {
		return BatchProfileResult{}, unkCode, err
	}
	return BatchProfileResult{
		profileID:          profileIDs[0],
		profileIDs:         slices.Clone(profileIDs),
		isDetach:           isDetach,
		dryRun:             false,
		matched:            plan.matched,
		updated:            plan.updated,
		unchanged:          plan.unchanged,
		shadowed:           plan.shadowed,
		prunedIdentities:   plan.prunedIdentities,
		retainedIdentities: plan.retainedIdentities,
		revision:           algebraic.Some(newRev),
		durability:         algebraic.Some(out),
		valid:              true,
	}, "", nil
}

func buildBatchProfilePlan(
	g inventory.Graph,
	profileIDs []inventory.ProfileID,
	req BatchProfileRequest,
	isDetach bool,
) (batchProfilePlan, error) {
	profMap := indexProfilesByID(g.Profiles())
	anyProfHasIdentity := false
	for _, pid := range profileIDs {
		targetProf, found := profMap[pid]
		if !found {
			return batchProfilePlan{}, domi18n.EF(ErrAssetNotFound, domi18n.KeyUCInvProfileNotFound, domi18n.BoundStr("profile", pid.String()))
		}
		if targetProf.IdentityRef().IsSome() {
			anyProfHasIdentity = true
		}
	}
	matchedSet, err := selectBatchProfileNodes(g, req.Tags, req.NodeIDs)
	if err != nil {
		return batchProfilePlan{}, err
	}

	plan := batchProfilePlan{
		nextNodes:  g.Nodes(),
		nextIdents: g.Identities(),
	}
	var clearedIdentCandidates []inventory.IdentityID
	for i, n := range plan.nextNodes {
		if !matchedSet[n.ID()] {
			continue
		}
		plan.matched = append(plan.matched, n.ID())
		updatedNode, changed, clearedOpt, uErr := applyProfilesOpToNode(g, profMap, n, profileIDs, isDetach, req.ClearIdentity)
		if uErr != nil {
			return batchProfilePlan{}, uErr
		}
		if changed {
			plan.nextNodes[i] = updatedNode
			plan.updated = append(plan.updated, n.ID())
			if clearedID, hasCleared := clearedOpt.Get(); hasCleared {
				clearedIdentCandidates = append(clearedIdentCandidates, clearedID)
			}
		} else {
			plan.unchanged = append(plan.unchanged, n.ID())
		}
		if !isDetach && !req.ClearIdentity && anyProfHasIdentity && updatedNode.IdentityRef().IsSome() {
			plan.shadowed = append(plan.shadowed, n.ID())
		}
	}
	if len(clearedIdentCandidates) > 0 {
		plan.nextIdents, plan.prunedIdentities, plan.retainedIdentities = pruneClearedSecretlessIdentities(
			g, plan.nextIdents, plan.nextNodes, clearedIdentCandidates,
		)
	}
	return plan, nil
}

func selectBatchProfileNodes(g inventory.Graph, tags []inventory.Tag, rawNodeIDs []string) (map[inventory.NodeID]bool, error) {
	selected := make(map[inventory.NodeID]bool)
	nodes := g.Nodes()
	if len(tags) > 0 {
		wantTags := make(map[string]bool, len(tags))
		for _, t := range tags {
			wantTags[t.String()] = true
		}
		for _, n := range nodes {
			if !n.OriginKind().IsPersistedInventory() {
				continue
			}
			if nodeHasAnyTag(g.EffectiveNodeTags(n), wantTags) {
				selected[n.ID()] = true
			}
		}
	}
	for _, raw := range rawNodeIDs {
		node, err := resolveNodeByIDOrAlias(nodes, strings.TrimSpace(raw))
		if err != nil {
			return nil, err
		}
		if !node.OriginKind().IsPersistedInventory() {
			return nil, domi18n.EF(ErrInvalidRequest, domi18n.KeyUCInvBatchProfileNodeReadOnly,
				domi18n.BoundStr("node", node.ID().String()), domi18n.BoundStr("origin", node.OriginKind().String()))
		}
		selected[node.ID()] = true
	}
	return selected, nil
}

func resolveNodeByIDOrAlias(nodes []inventory.Node, target string) (inventory.Node, error) {
	var hits []inventory.Node
	for _, n := range nodes {
		if n.ID().String() == target {
			return n, nil
		}
		if slices.ContainsFunc(n.Aliases(), func(a inventory.Alias) bool { return a.String() == target }) {
			hits = append(hits, n)
		}
	}
	if len(hits) == 0 {
		return algebraic.Zero[inventory.Node](), domi18n.EF(ErrAssetNotFound, domi18n.KeyUCInvBatchProfileUnknownNode, domi18n.BoundStr("node", target))
	}
	if len(hits) > 1 {
		names := make([]string, len(hits))
		for i, h := range hits {
			names[i] = h.ID().String()
		}
		slices.Sort(names)
		return algebraic.Zero[inventory.Node](), domi18n.EF(ErrAmbiguousTarget, domi18n.KeyUCInvBatchProfileAmbiguousNode,
			domi18n.BoundStr("node", target), domi18n.BoundStr("nodes", strings.Join(names, ", ")))
	}
	return hits[0], nil
}

func applyProfilesOpToNode(
	g inventory.Graph,
	profMap map[inventory.ProfileID]inventory.Profile,
	n inventory.Node,
	profileIDs []inventory.ProfileID,
	isDetach, clearIdentity bool,
) (inventory.Node, bool, algebraic.Option[inventory.IdentityID], error) {
	if isDetach {
		return detachProfilesFromNode(g, profMap, n, profileIDs)
	}
	return attachProfilesToNode(g, profMap, n, profileIDs, clearIdentity)
}

func attachProfilesToNode(
	g inventory.Graph,
	profMap map[inventory.ProfileID]inventory.Profile,
	n inventory.Node,
	profileIDs []inventory.ProfileID,
	clearIdentity bool,
) (inventory.Node, bool, algebraic.Option[inventory.IdentityID], error) {
	curProfs := n.Profiles()
	nextProfs := slices.Clone(curProfs)
	profsChanged := false
	for _, pid := range profileIDs {
		if !slices.ContainsFunc(nextProfs, pid.Equal) {
			nextProfs = append(nextProfs, pid)
			profsChanged = true
		}
	}
	if len(nextProfs) > inventory.MaxNodeProfiles {
		return algebraic.Zero[inventory.Node](), false, algebraic.None[inventory.IdentityID](),
			domi18n.EF(ErrInvalidRequest, domi18n.KeyUCInvProfileLimitExceeded,
				domi18n.BoundStr("node", n.ID().String()), domi18n.Int("limit", inventory.MaxNodeProfiles))
	}
	nextIdentRef := n.IdentityRef()
	var clearedOpt algebraic.Option[inventory.IdentityID]
	if clearIdentity {
		if prevID, hadPrev := n.IdentityRef().Get(); hadPrev {
			clearedOpt = algebraic.Some(prevID)
			nextIdentRef = algebraic.None[inventory.IdentityID]()
		}
		if !hasEffectiveIdentityFrom(nextIdentRef, nextProfs, profMap, g.DefaultIdentity()) {
			return algebraic.Zero[inventory.Node](), false, algebraic.None[inventory.IdentityID](),
				domi18n.EF(ErrInvalidRequest, domi18n.KeyUCInvClearIdentityNoFallback, domi18n.BoundStr("node", n.ID().String()))
		}
	}
	if !profsChanged && clearedOpt.IsNone() {
		return n, false, algebraic.None[inventory.IdentityID](), nil
	}
	rebuilt, err := rebuildNodeProfilesAndIdentity(n, nextProfs, nextIdentRef)
	if err != nil {
		return algebraic.Zero[inventory.Node](), false, algebraic.None[inventory.IdentityID](), err
	}
	return rebuilt, true, clearedOpt, nil
}

func detachProfilesFromNode(
	g inventory.Graph,
	profMap map[inventory.ProfileID]inventory.Profile,
	n inventory.Node,
	profileIDs []inventory.ProfileID,
) (inventory.Node, bool, algebraic.Option[inventory.IdentityID], error) {
	curProfs := n.Profiles()
	nextProfs := make([]inventory.ProfileID, 0, len(curProfs))
	removedAny := false
	for _, pid := range curProfs {
		if slices.ContainsFunc(profileIDs, pid.Equal) {
			removedAny = true
			continue
		}
		nextProfs = append(nextProfs, pid)
	}
	if !removedAny {
		return n, false, algebraic.None[inventory.IdentityID](), nil
	}
	if !hasEffectiveIdentityFrom(n.IdentityRef(), nextProfs, profMap, g.DefaultIdentity()) {
		return algebraic.Zero[inventory.Node](), false, algebraic.None[inventory.IdentityID](),
			domi18n.EF(ErrInvalidRequest, domi18n.KeyUCInvDetachLosesIdentity,
				domi18n.BoundStr("node", n.ID().String()), domi18n.BoundStr("profile", joinProfileIDCSV(profileIDs)))
	}
	rebuilt, err := rebuildNodeProfilesAndIdentity(n, nextProfs, n.IdentityRef())
	if err != nil {
		return algebraic.Zero[inventory.Node](), false, algebraic.None[inventory.IdentityID](), err
	}
	return rebuilt, true, algebraic.None[inventory.IdentityID](), nil
}

func rebuildNodeProfilesAndIdentity(
	orig inventory.Node,
	profiles []inventory.ProfileID,
	identRef algebraic.Option[inventory.IdentityID],
) (inventory.Node, error) {
	return inventory.NewNode(inventory.NodeSpec{
		ID:                   orig.ID(),
		HostRef:              orig.HostRef(),
		IdentityRef:          identRef,
		Profiles:             profiles,
		Aliases:              orig.Aliases(),
		Tags:                 orig.Tags(),
		Proxy:                orig.Proxy(),
		Execution:            orig.Execution(),
		Options:              orig.Options(),
		Privilege:            orig.Privilege(),
		PrivilegePasswordRef: orig.PrivilegePasswordRef(),
		Origin:               orig.Origin(),
		SyncSource:           orig.SyncSource(),
		Description:          orig.Description(),
	})
}

func pruneClearedSecretlessIdentities(
	g inventory.Graph,
	idents []inventory.Identity,
	nextNodes []inventory.Node,
	candidates []inventory.IdentityID,
) (outIdents []inventory.Identity, pruned, retained []inventory.IdentityID) {
	slices.SortFunc(candidates, inventory.IdentityID.Compare)
	candidates = slices.CompactFunc(candidates, inventory.IdentityID.Equal)
	secretOwners := collectSecretBearingIdentityOwners(g)
	pruneSet := make(map[inventory.IdentityID]bool)
	for _, id := range candidates {
		if isIdentityStillReferenced(id, nextNodes, g.Profiles(), g.DefaultIdentity()) {
			continue
		}
		if secretOwners[id.String()] {
			retained = append(retained, id)
			continue
		}
		pruneSet[id] = true
		pruned = append(pruned, id)
	}
	if len(pruneSet) == 0 {
		return idents, pruned, retained
	}
	outIdents = make([]inventory.Identity, 0, len(idents)-len(pruneSet))
	for _, it := range idents {
		if !pruneSet[it.ID()] {
			outIdents = append(outIdents, it)
		}
	}
	return outIdents, pruned, retained
}

func collectSecretBearingIdentityOwners(g inventory.Graph) map[string]bool {
	owners := make(map[string]bool)
	for _, sr := range g.AllSecretReferences() {
		switch sr.Location {
		case inventory.SecretLocAuthPassword,
			inventory.SecretLocPrivateKeyPassphrase,
			inventory.SecretLocChallengeTOTP,
			inventory.SecretLocChallengeSecret:
			owners[sr.OwnerID] = true
		}
	}
	return owners
}

func isIdentityStillReferenced(
	id inventory.IdentityID,
	nodes []inventory.Node,
	profiles []inventory.Profile,
	defIdent algebraic.Option[inventory.IdentityID],
) bool {
	if def, ok := defIdent.Get(); ok && def.Equal(id) {
		return true
	}
	if slices.ContainsFunc(nodes, func(n inventory.Node) bool {
		nid, ok := n.IdentityRef().Get()
		return ok && nid.Equal(id)
	}) {
		return true
	}
	return slices.ContainsFunc(profiles, func(p inventory.Profile) bool {
		pid, ok := p.IdentityRef().Get()
		return ok && pid.Equal(id)
	})
}

func hasEffectiveIdentityFrom(
	direct algebraic.Option[inventory.IdentityID],
	profiles []inventory.ProfileID,
	profMap map[inventory.ProfileID]inventory.Profile,
	defIdent algebraic.Option[inventory.IdentityID],
) bool {
	if id, ok := direct.Get(); ok && id.IsValid() {
		return true
	}
	for _, pid := range profiles {
		if p, ok := profMap[pid]; ok {
			if id, has := p.IdentityRef().Get(); has && id.IsValid() {
				return true
			}
		}
	}
	def, hasDef := defIdent.Get()
	return hasDef && def.IsValid()
}

func indexProfilesByID(profiles []inventory.Profile) map[inventory.ProfileID]inventory.Profile {
	m := make(map[inventory.ProfileID]inventory.Profile, len(profiles))
	for _, p := range profiles {
		m[p.ID()] = p
	}
	return m
}

func nodeHasAnyTag(tags []inventory.Tag, want map[string]bool) bool {
	return slices.ContainsFunc(tags, func(t inventory.Tag) bool { return want[t.String()] })
}
