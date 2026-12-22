package tuiform

import (
	"slices"
	"strings"

	tea "charm.land/bubbletea/v2"
	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/internal/termkit"
	"github.com/wentf9/xops-cli/internal/i18n"
)

func (f *NodeForm) BuildBundle() (NodeBundle, error) {
	if f.AuthMode() == AuthModePassword {
		return NodeBundle{}, i18n.E(i18n.KeyTUIErrNodePasswordNeedsSaga)
	}
	return f.buildBundleInternal(false)
}

// BuildBundleWithSecret validates the form and transfers ownership of any
// entered password bytes to the caller while immediately zeroing the form buffer.
func (f *NodeForm) BuildBundleWithSecret() (NodeBundle, []byte, error) {
	enrollPassword := f.AuthMode() == AuthModePassword
	bundle, err := f.buildBundleInternal(enrollPassword)
	if err != nil {
		return NodeBundle{}, nil, err
	}
	if !enrollPassword {
		return bundle, nil, nil
	}
	secretBytes := f.secretBuf.take()
	return bundle, secretBytes, nil
}

func (f *NodeForm) buildBundleInternal(enrollPassword bool) (NodeBundle, error) {
	nodeID, hostID, err := f.parseNodeAndHostIDs()
	if err != nil {
		return NodeBundle{}, err
	}
	ep, err := netaddr.ParseEndpoint(strings.TrimSpace(f.Value(NodeFieldEndpoint)))
	if err != nil {
		return NodeBundle{}, i18n.Wrap(err, i18n.KeyTUIErrNodeFormField, i18n.Str("field", "endpoint"))
	}
	desc := strings.TrimSpace(f.Value(NodeFieldDescription))
	identOpt, identRefOpt, err := f.buildOptionalIdentity(nodeID, desc, enrollPassword)
	if err != nil {
		return NodeBundle{}, err
	}
	aliases, tags, err := f.parseAliasesAndTags()
	if err != nil {
		return NodeBundle{}, err
	}
	profiles, err := f.parseProfiles()
	if err != nil {
		return NodeBundle{}, err
	}
	priv, err := f.buildPrivilegePolicy()
	if err != nil {
		return NodeBundle{}, err
	}
	return f.assembleBundle(nodeID, hostID, ep, identOpt, identRefOpt, profiles, aliases, tags, priv, desc, enrollPassword)
}

func (f *NodeForm) parseNodeAndHostIDs() (nodeID inventory.NodeID, hostID inventory.HostID, err error) {
	var zeroNode inventory.NodeID
	var zeroHost inventory.HostID
	rawNodeID := strings.TrimSpace(f.Value(NodeFieldID))
	nodeID, err = inventory.ParseNodeID(rawNodeID)
	if err != nil {
		return zeroNode, zeroHost, i18n.Wrap(err, i18n.KeyTUIErrNodeFormField, i18n.Str("field", "node_id"))
	}
	rawHostID := strings.TrimSpace(f.origHostID)
	if rawHostID == "" {
		rawHostID = inventory.FormatBoundedDerivedID("host-", nodeID.String())
	}
	hostID, err = inventory.ParseHostID(rawHostID)
	if err != nil {
		return zeroNode, zeroHost, i18n.Wrap(err, i18n.KeyTUIErrNodeFormField, i18n.Str("field", "host_id"))
	}
	return nodeID, hostID, nil
}

func (f *NodeForm) buildOptionalIdentity(
	nodeID inventory.NodeID,
	desc string,
	enrollPassword bool,
) (algebraic.Option[inventory.Identity], algebraic.Option[inventory.IdentityID], error) {
	rawUser := strings.TrimSpace(f.Value(NodeFieldUser))
	if rawUser == "" {
		if enrollPassword {
			return algebraic.None[inventory.Identity](), algebraic.None[inventory.IdentityID](),
				i18n.E(i18n.KeyTUIErrNodeFormField, i18n.Str("field", "user"))
		}
		return algebraic.None[inventory.Identity](), algebraic.None[inventory.IdentityID](), nil
	}
	if enrollPassword && f.secretBuf.byteLen() == 0 {
		return algebraic.None[inventory.Identity](), algebraic.None[inventory.IdentityID](),
			i18n.E(i18n.KeyTUIErrNodePasswordEmpty)
	}
	user, err := option.ParseUsername(rawUser)
	if err != nil {
		return algebraic.None[inventory.Identity](), algebraic.None[inventory.IdentityID](),
			i18n.Wrap(err, i18n.KeyTUIErrNodeFormField, i18n.Str("field", "user"))
	}
	auth, err := f.buildAuthMethod()
	if err != nil {
		return algebraic.None[inventory.Identity](), algebraic.None[inventory.IdentityID](), err
	}
	rawIdentID := strings.TrimSpace(f.origIdentID)
	var syncSource algebraic.Option[inventory.SyncSource]
	if rawIdentID == "" {
		rawIdentID = inventory.FormatBoundedDerivedID("id-", nodeID.String())
	} else if f.isEdit {
		syncSource = f.origIdentSyncSource
	}
	identID, err := inventory.ParseIdentityID(rawIdentID)
	if err != nil {
		return algebraic.None[inventory.Identity](), algebraic.None[inventory.IdentityID](),
			i18n.Wrap(err, i18n.KeyTUIErrNodeFormField, i18n.Str("field", "identity_id"))
	}
	ident, err := inventory.NewIdentity(inventory.IdentitySpec{
		ID:          identID,
		User:        user,
		Auth:        auth,
		SyncSource:  syncSource,
		Description: desc,
	})
	if err != nil {
		return algebraic.None[inventory.Identity](), algebraic.None[inventory.IdentityID](), err
	}
	return algebraic.Some(ident), algebraic.Some(identID), nil
}

func (f *NodeForm) buildAuthMethod() (inventory.AuthMethod, error) {
	mode := f.Value(NodeFieldAuthMode)
	cred := strings.TrimSpace(f.Value(NodeFieldCredential))
	switch mode {
	case AuthModePrivateKey:
		kp, err := inventory.ParseKeyPathSpec(cred)
		if err != nil {
			return nil, i18n.Wrap(err, i18n.KeyTUIErrNodeFormField, i18n.Str("field", "key_path"))
		}
		return inventory.NewAuthPrivateKey(algebraic.NewNonEmpty(kp), algebraic.None[inventory.KeyPassphraseBinding](), nil)
	case AuthModePasswordRef:
		ref, err := secret.ParseRef(cred)
		if err != nil {
			return nil, i18n.Wrap(err, i18n.KeyTUIErrNodeFormField, i18n.Str("field", "secret_ref"))
		}
		return inventory.NewAuthPassword(ref)
	case AuthModePassword, AuthModePasswordPrompt:
		return inventory.NewAuthPasswordPrompt(), nil
	default:
		return inventory.NewAuthAgent(algebraic.None[inventory.AgentSpec]())
	}
}

func (f *NodeForm) parseAliasesAndTags() ([]inventory.Alias, []inventory.Tag, error) {
	var aliases []inventory.Alias
	for _, raw := range SplitCSV(f.Value(NodeFieldAliases)) {
		a, err := inventory.ParseAlias(raw)
		if err != nil {
			return nil, nil, i18n.Wrap(err, i18n.KeyTUIErrNodeFormField, i18n.Str("field", "aliases"))
		}
		aliases = append(aliases, a)
	}
	rawTags := SplitCSV(f.Value(NodeFieldTags))
	if grp := strings.TrimSpace(f.Value(NodeFieldGroup)); grp != "" {
		rawTags = append(rawTags, "group-"+grp)
	}
	tags, err := ParseTags(rawTags)
	if err != nil {
		return nil, nil, i18n.Wrap(err, i18n.KeyTUIErrNodeFormField, i18n.Str("field", "tags"))
	}
	return aliases, tags, nil
}

func (f *NodeForm) parseProfiles() ([]inventory.ProfileID, error) {
	raw := SplitCSV(f.Value(NodeFieldProfiles))
	if len(raw) == 0 {
		return nil, nil
	}
	out := make([]inventory.ProfileID, 0, len(raw))
	for _, s := range raw {
		pid, err := inventory.ParseProfileID(s)
		if err != nil {
			return nil, i18n.Wrap(err, i18n.KeyTUIErrNodeFormField, i18n.Str("field", "profiles"))
		}
		if !slices.ContainsFunc(out, pid.Equal) {
			out = append(out, pid)
		}
	}
	if len(out) > inventory.MaxNodeProfiles {
		return nil, i18n.E(i18n.KeyTUIErrNodeFormField, i18n.Str("field", "profiles"))
	}
	return out, nil
}

func (f *NodeForm) buildPrivilegePolicy() (algebraic.Option[inventory.PrivilegePolicy], error) {
	choice := strings.TrimSpace(f.Value(NodeFieldPrivilege))
	if choice == "" || choice == "none" {
		return algebraic.None[inventory.PrivilegePolicy](), nil
	}
	methodStr, nonInteractive := choice, false
	if base, ok := strings.CutSuffix(choice, "-nopass"); ok {
		methodStr = base
		nonInteractive = true
	}
	method, err := inventory.ParsePrivilegePolicyKind(methodStr)
	if err != nil {
		return algebraic.None[inventory.PrivilegePolicy](), i18n.Wrap(err, i18n.KeyTUIErrNodeFormField, i18n.Str("field", "privilege"))
	}
	pol, err := inventory.NewPrivilegePolicy(inventory.PrivilegePolicySpec{
		Method:         method,
		NonInteractive: nonInteractive,
	})
	if err != nil {
		return algebraic.None[inventory.PrivilegePolicy](), i18n.Wrap(err, i18n.KeyTUIErrNodeFormField, i18n.Str("field", "privilege"))
	}
	return algebraic.Some(pol), nil
}

func (f *NodeForm) assembleBundle(
	nodeID inventory.NodeID,
	hostID inventory.HostID,
	ep netaddr.Endpoint,
	identOpt algebraic.Option[inventory.Identity],
	identRefOpt algebraic.Option[inventory.IdentityID],
	profiles []inventory.ProfileID,
	aliases []inventory.Alias,
	tags []inventory.Tag,
	priv algebraic.Option[inventory.PrivilegePolicy],
	desc string,
	enrollPassword bool,
) (NodeBundle, error) {
	var hostSync, nodeSync algebraic.Option[inventory.SyncSource]
	var hostAliases []inventory.Alias
	var hostTags []inventory.Tag
	if f.isEdit || f.bindExistingHost {
		hostSync = f.origHostSyncSource
	}
	if f.bindExistingHost {
		hostAliases, hostTags = parsePreservedHostMeta(f.origHostAliases, f.origHostTags)
	}
	if f.isEdit {
		nodeSync = f.origNodeSyncSource
	}
	host, err := inventory.NewHost(inventory.HostSpec{
		ID:          hostID,
		Endpoint:    ep,
		Aliases:     hostAliases,
		Tags:        hostTags,
		SyncSource:  hostSync,
		Description: desc,
	})
	if err != nil {
		return NodeBundle{}, err
	}
	node, err := inventory.NewNode(inventory.NodeSpec{
		ID:          nodeID,
		HostRef:     hostID,
		IdentityRef: identRefOpt,
		Profiles:    profiles,
		Aliases:     aliases,
		Tags:        tags,
		Privilege:   priv,
		Origin:      inventory.NewOriginManaged(),
		SyncSource:  nodeSync,
		Description: desc,
	})
	if err != nil {
		return NodeBundle{}, err
	}
	f.submitting = true
	f.err = nil
	return f.finalizeBundleFlags(host, identOpt, node, enrollPassword), nil
}

func (f *NodeForm) finalizeBundleFlags(
	host inventory.Host,
	identOpt algebraic.Option[inventory.Identity],
	node inventory.Node,
	enrollPassword bool,
) NodeBundle {
	origUser := strings.TrimSpace(f.origValues[NodeFieldUser])
	curUser := strings.TrimSpace(f.Value(NodeFieldUser))
	authTouched := !f.isEdit || enrollPassword || (curUser != "" && (f.Value(NodeFieldAuthMode) != f.origValues[NodeFieldAuthMode] ||
		strings.TrimSpace(f.Value(NodeFieldCredential)) != strings.TrimSpace(f.origValues[NodeFieldCredential])))
	privTouched := !f.isEdit || f.Value(NodeFieldPrivilege) != f.origValues[NodeFieldPrivilege]
	hostChanged := (!f.isEdit && !f.bindExistingHost) || !endpointsInputEqual(f.Value(NodeFieldEndpoint), f.origValues[NodeFieldEndpoint])
	identChanged := !f.isEdit || authTouched || curUser != origUser
	profilesTouched := !f.isEdit || !slices.Equal(SplitCSV(f.Value(NodeFieldProfiles)), SplitCSV(f.origValues[NodeFieldProfiles]))
	var origNodeOpt algebraic.Option[inventory.NodeID]
	if f.isEdit {
		if oid, oErr := inventory.ParseNodeID(strings.TrimSpace(f.origNodeID)); oErr == nil {
			origNodeOpt = algebraic.Some(oid)
		}
	}
	mode := BundleModeCreate
	if f.isEdit {
		mode = BundleModeEdit
	} else if f.bindExistingHost {
		mode = BundleModeBindExistingHost
	}
	return NodeBundle{
		Host:            host,
		Identity:        identOpt,
		Node:            node,
		OrigNodeID:      origNodeOpt,
		Mode:            mode,
		AuthTouched:     authTouched,
		PrivTouched:     privTouched,
		HostChanged:     hostChanged,
		IdentityChanged: identChanged,
		ProfilesTouched: profilesTouched,
		EnrollPassword:  enrollPassword,
	}
}

func CloneNodeWithTagChanges(orig inventory.Node, addTags, removeTags []inventory.Tag) (inventory.Node, error) {
	nextTags := make([]inventory.Tag, 0, len(orig.Tags())+len(addTags))
	for _, t := range orig.Tags() {
		if !slices.ContainsFunc(removeTags, t.Equal) {
			nextTags = append(nextTags, t)
		}
	}
	for _, t := range addTags {
		if !slices.ContainsFunc(nextTags, t.Equal) {
			nextTags = append(nextTags, t)
		}
	}
	return inventory.NewNode(inventory.NodeSpec{
		ID:                   orig.ID(),
		HostRef:              orig.HostRef(),
		IdentityRef:          orig.IdentityRef(),
		Profiles:             orig.Profiles(),
		Aliases:              orig.Aliases(),
		Tags:                 nextTags,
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

func ParseOptionalRevision(raw string) (algebraic.Option[engine.Revision], error) {
	return engine.ParseOptionalRevision(raw)
}

func splitGroupTag(tags []string) (group string, rest []string) {
	for _, t := range tags {
		if g, ok := strings.CutPrefix(t, "group-"); ok && group == "" {
			group = g
			continue
		}
		rest = append(rest, t)
	}
	return group, rest
}

func formatPrivilegeOption(method string, nonInteractive bool) string {
	if method == "" || method == "none" {
		return "none"
	}
	if nonInteractive && (method == "sudo" || method == "doas") {
		return method + "-nopass"
	}
	return method
}

func SplitCSV(raw string) []string {
	var out []string
	for part := range strings.SplitSeq(raw, ",") {
		if trimmed := strings.TrimSpace(part); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}

func parsePreservedHostMeta(rawAliases, rawTags []string) ([]inventory.Alias, []inventory.Tag) {
	var aliases []inventory.Alias
	for _, raw := range rawAliases {
		if a, err := inventory.ParseAlias(raw); err == nil {
			aliases = append(aliases, a)
		}
	}
	tags, err := ParseTags(rawTags)
	if err != nil {
		tags = nil
	}
	return aliases, tags
}

func ParseTags(raw []string) ([]inventory.Tag, error) {
	out := make([]inventory.Tag, 0, len(raw))
	for _, s := range raw {
		tag, err := inventory.ParseTag(s)
		if err != nil {
			return nil, err
		}
		if !slices.ContainsFunc(out, tag.Equal) {
			out = append(out, tag)
		}
	}
	return out, nil
}

func EditLineBuf(lb *termkit.LineBuf, msg tea.KeyPressMsg) bool {
	if handleLineBufMove(lb, msg.String()) {
		return false
	}
	return handleLineBufMutate(lb, msg)
}

func handleLineBufMove(lb *termkit.LineBuf, key string) bool {
	switch key {
	case "left", "ctrl+b":
		lb.MoveLeft()
	case "right", "ctrl+f":
		lb.MoveRight()
	case "home", "ctrl+a":
		lb.MoveHome()
	case "end", "ctrl+e":
		lb.MoveEnd()
	case "alt+left", "ctrl+left", "alt+b":
		lb.MoveWordLeft()
	case "alt+right", "ctrl+right", "alt+f":
		lb.MoveWordRight()
	default:
		return false
	}
	return true
}

func handleLineBufMutate(lb *termkit.LineBuf, msg tea.KeyPressMsg) bool {
	switch msg.String() {
	case "backspace", "ctrl+h":
		return lb.Backspace()
	case "delete", "ctrl+d":
		return lb.Delete()
	case "ctrl+u":
		return lb.KillToStart()
	case "ctrl+k":
		return lb.KillToEnd()
	case "ctrl+w", "alt+backspace":
		return lb.KillWordBack()
	}
	if msg.Code == tea.KeySpace && msg.Text == "" && msg.Mod == 0 {
		return lb.InsertText(" ")
	}
	if len(msg.Text) == 0 {
		return false
	}
	return lb.InsertText(msg.Text)
}
