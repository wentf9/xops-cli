package invmutate

import (
	"cmp"
	jsonv2 "encoding/json/v2"
	"maps"
	"slices"
	"strconv"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/usecase/inventory/internal/invresolve"
)

func CanonicalPayloadDigest(v any) (string, error) {
	raw, err := jsonv2.Marshal(v, jsonv2.Deterministic(true))
	if err != nil {
		return "", domi18n.WrapS(invresolve.ErrInvalidRequest, err, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "payload"))
	}
	return security.DigestBytes(raw).String(), nil
}

func RenameGateParams(req RenameNodeRequest) (map[string]string, error) {
	return map[string]string{
		"old_id":               req.OldID.String(),
		"new_id":               req.NewID.String(),
		"keep_old_id_as_alias": strconv.FormatBool(req.KeepOldIDAsAlias),
		"cascade_refs":         strconv.FormatBool(req.CascadeReferences),
		"strict_policy_drift":  strconv.FormatBool(req.StrictPolicyDrift),
	}, nil
}

func HostGateParams(req HostMutationRequest, isUpdate bool) (map[string]string, error) {
	dig, err := CanonicalPayloadDigest(req.Host)
	if err != nil {
		return nil, err
	}
	p := map[string]string{
		"host_id":        req.Host.ID().String(),
		"endpoint":       req.Host.Endpoint().String(),
		"payload_digest": dig,
	}
	if isUpdate {
		p["sync_derived_node_ids"] = strconv.FormatBool(req.SyncDerivedNodeIDs)
	}
	return p, nil
}

func IdentityGateParams(req IdentityMutationRequest, isUpdate bool) (map[string]string, error) {
	dig, err := CanonicalPayloadDigest(req.Identity)
	if err != nil {
		return nil, err
	}
	p := map[string]string{
		"identity_id":    req.Identity.ID().String(),
		"user":           req.Identity.User().String(),
		"payload_digest": dig,
	}
	if isUpdate {
		p["sync_derived_node_ids"] = strconv.FormatBool(req.SyncDerivedNodeIDs)
		p["gc_unreferenced_old_secrets"] = strconv.FormatBool(req.GCUnreferencedOldSecrets)
	}
	return p, nil
}

func ProfileGateParams(req ProfileMutationRequest, includeGC bool) (map[string]string, error) {
	dig, err := CanonicalPayloadDigest(req.Profile)
	if err != nil {
		return nil, err
	}
	p := map[string]string{
		"profile_id":     req.Profile.ID().String(),
		"payload_digest": dig,
	}
	if includeGC {
		p["gc_unreferenced_old_secrets"] = strconv.FormatBool(req.GCUnreferencedOldSecrets)
	}
	return p, nil
}

func DeleteProfileGateParams(req DeleteProfileRequest) (map[string]string, error) {
	return map[string]string{
		"profile_id":                   req.ID.String(),
		"delete_unused_secrets":        strconv.FormatBool(req.DeleteUnusedSecrets),
		"require_secrets_unreferenced": strconv.FormatBool(req.RequireSecretsUnreferenced),
	}, nil
}

func SetDefaultIdentityGateParams(req SetDefaultIdentityRequest) (map[string]string, error) {
	p := map[string]string{
		"clear": strconv.FormatBool(req.IdentityID.IsNone()),
	}
	if id, ok := req.IdentityID.Get(); ok {
		p["identity_id"] = id.String()
	}
	return p, nil
}

func NodeGateParams(req NodeMutationRequest, isUpdate bool) (map[string]string, error) {
	dig, err := CanonicalPayloadDigest(req.Node)
	if err != nil {
		return nil, err
	}
	p := map[string]string{
		"node_id":        req.Node.ID().String(),
		"host_id":        req.Node.HostRef().String(),
		"payload_digest": dig,
	}
	if iid, ok := req.Node.IdentityRef().Get(); ok {
		p["identity_id"] = iid.String()
	}
	if isUpdate {
		p["cascade_removed_alias_refs"] = strconv.FormatBool(req.CascadeRemovedAliasRefs)
		p["gc_unreferenced_old_secrets"] = strconv.FormatBool(req.GCUnreferencedOldSecrets)
	}
	return p, nil
}

func DeleteHostGateParams(req DeleteHostRequest) (map[string]string, error) {
	return map[string]string{"host_id": req.ID.String()}, nil
}

func DeleteIdentityGateParams(req DeleteIdentityRequest) (map[string]string, error) {
	return map[string]string{
		"identity_id":                  req.ID.String(),
		"delete_unused_secrets":        strconv.FormatBool(req.DeleteUnusedSecrets),
		"require_secrets_unreferenced": strconv.FormatBool(req.RequireSecretsUnreferenced),
	}, nil
}

func DeleteNodeGateParams(req DeleteNodeRequest) (map[string]string, error) {
	return map[string]string{
		"node_id":                      req.ID.String(),
		"prune_orphaned_entities":      strconv.FormatBool(req.PruneOrphanedEntities),
		"delete_unused_secrets":        strconv.FormatBool(req.DeleteUnusedSecrets),
		"require_secrets_unreferenced": strconv.FormatBool(req.RequireSecretsUnreferenced),
	}, nil
}

func BatchDeleteNodesGateParams(ids []inventory.NodeID, req BatchDeleteNodesRequest) (map[string]string, error) {
	rawIDs := make([]string, len(ids))
	for i, id := range ids {
		rawIDs[i] = id.String()
	}
	dig, err := CanonicalPayloadDigest(rawIDs)
	if err != nil {
		return nil, err
	}
	p := map[string]string{
		"node_count":                   strconv.Itoa(len(rawIDs)),
		"prune_orphaned_entities":      strconv.FormatBool(req.PruneOrphanedEntities),
		"delete_unused_secrets":        strconv.FormatBool(req.DeleteUnusedSecrets),
		"require_secrets_unreferenced": strconv.FormatBool(req.RequireSecretsUnreferenced),
		"payload_digest":               dig,
	}
	if len(rawIDs) <= DefaultMaxImportBoundNodeIDs {
		p["node_ids"] = strings.Join(rawIDs, ",")
	}
	return p, nil
}

func BundleGateParams(req invresolve.UpsertManagedNodeBundleRequest) (map[string]string, error) {
	dig, err := CanonicalPayloadDigest(struct {
		Host     inventory.Host                       `json:"host"`
		Identity algebraic.Option[inventory.Identity] `json:"identity,omitzero"`
		Node     inventory.Node                       `json:"node"`
	}{Host: req.Host, Identity: req.Identity, Node: req.Node})
	if err != nil {
		return nil, err
	}
	p := map[string]string{
		"node_id":                     req.Node.ID().String(),
		"host_id":                     req.Host.ID().String(),
		"create_only":                 strconv.FormatBool(req.CreateOnly),
		"allow_bind_existing_host":    strconv.FormatBool(req.AllowBindExistingHost),
		"shared_ref_policy":           req.SharedRefPolicy.String(),
		"sync_derived_id":             strconv.FormatBool(req.SyncDerivedID),
		"keep_old_id_as_alias":        strconv.FormatBool(req.KeepOldIDAsAlias),
		"cascade_refs":                strconv.FormatBool(req.CascadeReferences),
		"strict_policy_drift":         strconv.FormatBool(req.StrictPolicyDrift),
		"prune_orphaned_entities":     strconv.FormatBool(req.PruneOrphanedEntities),
		"gc_unreferenced_old_secrets": strconv.FormatBool(req.GCUnreferencedOldSecrets),
		"payload_digest":              dig,
	}
	if ident, ok := req.Identity.Get(); ok {
		p["identity_id"] = ident.ID().String()
	}
	if from, ok := req.RenameFrom.Get(); ok {
		p["rename_from"] = from.String()
	}
	return p, nil
}

type rememberDigestWire struct {
	Origin               inventory.NodeOrigin                        `json:"origin"`
	NodeID               algebraic.Option[inventory.NodeID]          `json:"node_id,omitzero"`
	HostID               algebraic.Option[inventory.HostID]          `json:"host_id,omitzero"`
	IdentityID           algebraic.Option[inventory.IdentityID]      `json:"identity_id,omitzero"`
	ExistingIdentityRef  algebraic.Option[inventory.IdentityID]      `json:"existing_identity_ref,omitzero"`
	Profiles             []inventory.ProfileID                       `json:"profiles,omitzero"`
	Endpoint             netaddr.Endpoint                            `json:"endpoint"`
	User                 algebraic.Option[option.Username]           `json:"user,omitzero"`
	Auth                 inventory.AuthMethod                        `json:"auth,omitzero"`
	Aliases              []inventory.Alias                           `json:"aliases,omitzero"`
	Tags                 []inventory.Tag                             `json:"tags,omitzero"`
	Proxy                option.ProxyRoute                           `json:"proxy,omitzero"`
	Execution            algebraic.Option[execution.LaunchProfile]   `json:"execution,omitzero"`
	Options              option.OptionLayer                          `json:"options"`
	Privilege            algebraic.Option[inventory.PrivilegePolicy] `json:"privilege,omitzero"`
	PrivilegePasswordRef algebraic.Option[secret.Ref]                `json:"privilege_password_ref,omitzero"`
	Description          string                                      `json:"description,omitzero"`
}

func RememberGateParams(req invresolve.RememberTargetRequest) (map[string]string, error) {
	var userOpt algebraic.Option[option.Username]
	if req.User.IsValid() {
		userOpt = algebraic.Some(req.User)
	}
	dig, err := CanonicalPayloadDigest(rememberDigestWire{
		Origin: req.Origin, NodeID: req.NodeID, HostID: req.HostID, IdentityID: req.IdentityID,
		ExistingIdentityRef: req.ExistingIdentityRef, Profiles: req.Profiles, Endpoint: req.Endpoint, User: userOpt,
		Auth: req.Auth, Aliases: req.Aliases, Tags: req.Tags, Proxy: req.Proxy,
		Execution: req.Execution, Options: req.Options, Privilege: req.Privilege,
		PrivilegePasswordRef: req.PrivilegePasswordRef, Description: req.Description,
	})
	if err != nil {
		return nil, err
	}
	p := map[string]string{
		"endpoint":       req.Endpoint.String(),
		"payload_digest": dig,
	}
	if nid, ok := req.NodeID.Get(); ok {
		p["node_id"] = nid.String()
	}
	if req.User.IsValid() {
		p["user"] = req.User.String()
	}
	if ref, ok := req.ExistingIdentityRef.Get(); ok {
		p["existing_identity_ref"] = ref.String()
	}
	if len(req.Profiles) > 0 {
		names := make([]string, len(req.Profiles))
		for i, pid := range req.Profiles {
			names[i] = pid.String()
		}
		p["profiles"] = strings.Join(names, ",")
	}
	return p, nil
}

func EnrollChallengeGateParams(req invresolve.EnrollChallengeRequest) (map[string]string, error) {
	dig, err := CanonicalPayloadDigest(req.Rule)
	if err != nil {
		return nil, err
	}
	return map[string]string{
		"identity_id":                 req.IdentityID.String(),
		"replace_rule":                strconv.FormatBool(req.ReplaceRule),
		"gc_unreferenced_old_secrets": strconv.FormatBool(req.GCUnreferencedOldSecrets),
		"payload_digest":              dig,
	}, nil
}

type ImportGateParamsSpec struct {
	Format               string
	SourceName           string
	FilePath             string
	SyncMode             inventory.ImportSyncMode
	SyncScope            algebraic.Option[inventory.SyncScope]
	MergePolicy          algebraic.Option[inventory.ImportMergePolicy]
	FollowIncludes       bool
	SymlinkPolicy        pathalg.SymlinkPolicy
	IgnoreUnknownColumns bool
	ColumnMap            map[string]string
	DefaultProfiles      []inventory.ProfileID
	DefaultIdentity      algebraic.Option[inventory.IdentityID]
	DefaultAuthKind      string
	DefaultUser          algebraic.Option[option.Username]
	Sheet                string
	DryRun               bool
}

func ImportGateParams(bundle inventory.ImportBundle, spec ImportGateParamsSpec) (map[string]string, error) {
	if !spec.SymlinkPolicy.AllowsOperatorRead() {
		return nil, domi18n.EF(invresolve.ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "symlink_policy"))
	}
	dig, err := CanonicalPayloadDigest(bundle)
	if err != nil {
		return nil, err
	}
	mode := spec.SyncMode
	if mode.IsZero() {
		mode = inventory.ImportSyncAddOnly
	}
	p := map[string]string{
		"dry_run":         strconv.FormatBool(spec.DryRun),
		"sync_mode":       mode.String(),
		"follow_includes": strconv.FormatBool(spec.FollowIncludes),
		"symlink_policy":  spec.SymlinkPolicy.String(),
		"payload_digest":  dig,
	}
	if fmtName := cmp.Or(strings.ToLower(strings.TrimSpace(spec.Format)), bundle.SourceFormat()); fmtName != "" {
		p["format"] = fmtName
	}
	if spec.SourceName != "" {
		p["source_name"] = spec.SourceName
	}
	if spec.FilePath != "" {
		p["file_path"] = spec.FilePath
	}
	if sc, ok := spec.SyncScope.Get(); ok && sc.IsValid() {
		p["sync_source"] = sc.SourceKey()
	}
	if mp, ok := spec.MergePolicy.Get(); ok && mp.IsValid() {
		p["merge_policy"] = mp.String()
	}
	if spec.IgnoreUnknownColumns {
		p["ignore_unknown_columns"] = "true"
	}
	if len(spec.ColumnMap) > 0 {
		pairs := make([]string, 0, len(spec.ColumnMap))
		for _, k := range slices.Sorted(maps.Keys(spec.ColumnMap)) {
			pairs = append(pairs, strconv.Quote(k)+"="+strconv.Quote(spec.ColumnMap[k]))
		}
		p["column_map"] = strings.Join(pairs, ",")
	}
	if len(spec.DefaultProfiles) > 0 {
		ids := make([]string, len(spec.DefaultProfiles))
		for i, pid := range spec.DefaultProfiles {
			ids[i] = pid.String()
		}
		p["default_profiles"] = strings.Join(ids, ",")
	}
	if id, ok := spec.DefaultIdentity.Get(); ok && id.IsValid() {
		p["default_identity"] = id.String()
	}
	if ak := strings.TrimSpace(spec.DefaultAuthKind); ak != "" {
		p["default_auth_kind"] = ak
	}
	if u, ok := spec.DefaultUser.Get(); ok && u.IsValid() {
		p["default_user"] = u.String()
	}
	if sh := strings.TrimSpace(spec.Sheet); sh != "" {
		p["sheet"] = sh
	}
	return p, nil
}

func PendingEnrollGateParams(req PendingEnrollmentRequest) (map[string]string, error) {
	pinned := make([]string, 0, len(req.PinnedRefs))
	for _, r := range req.PinnedRefs {
		if !r.IsValid() {
			return nil, domi18n.EF(invresolve.ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "PinnedRefs"))
		}
		pinned = append(pinned, r.String())
	}
	slices.Sort(pinned)
	pinned = slices.Compact(pinned)
	dig, err := CanonicalPayloadDigest(struct {
		Host       algebraic.Option[inventory.Host]     `json:"host,omitzero"`
		Identity   algebraic.Option[inventory.Identity] `json:"identity,omitzero"`
		Node       inventory.Node                       `json:"node"`
		PinnedRefs []string                             `json:"pinned_refs,omitzero"`
	}{Host: req.Host, Identity: req.Identity, Node: req.Node, PinnedRefs: pinned})
	if err != nil {
		return nil, err
	}
	p := map[string]string{
		"node_id":        req.Node.ID().String(),
		"host_id":        req.Node.HostRef().String(),
		"payload_digest": dig,
	}
	if h, ok := req.Host.Get(); ok {
		p["host_id"] = h.ID().String()
	}
	if ident, ok := req.Identity.Get(); ok {
		p["identity_id"] = ident.ID().String()
	} else if iid, ok := req.Node.IdentityRef().Get(); ok {
		p["identity_id"] = iid.String()
	}
	if len(pinned) > 0 {
		p["pinned_refs"] = strings.Join(pinned, ",")
	}
	return p, nil
}
