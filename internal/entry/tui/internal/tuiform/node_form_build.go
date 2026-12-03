package tuiform

import (
	"net"
	"slices"
	"strings"
	"unicode/utf8"

	tea "charm.land/bubbletea/v2"
	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/i18n"
)

// BuildBundle 校验全部表单字段并构造强类型不可变原子资产包（Host + 可选 Identity + Node）。
// 当 SSH User 留空时省略直接 Identity（Identity=None / Node.IdentityRef=None），由核心静态从 Profiles 或 Graph.DefaultIdentity 继承。
func (f *NodeForm) BuildBundle() (NodeBundle, error) {
	nodeID, hostID, err := f.parseNodeAndHostIDs()
	if err != nil {
		return NodeBundle{}, err
	}
	ep, err := netaddr.ParseEndpoint(normalizeEndpointInput(f.values[NodeFieldEndpoint]))
	if err != nil {
		return NodeBundle{}, i18n.Wrap(err, i18n.KeyTUIErrNodeFormField, i18n.Str("field", "endpoint"))
	}
	desc := strings.TrimSpace(f.values[NodeFieldDescription])
	identOpt, identRefOpt, err := f.buildOptionalIdentity(nodeID, desc)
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
	return f.assembleBundle(nodeID, hostID, ep, identOpt, identRefOpt, profiles, aliases, tags, priv, desc)
}

func (f *NodeForm) parseNodeAndHostIDs() (nodeID inventory.NodeID, hostID inventory.HostID, err error) {
	var zeroNode inventory.NodeID
	var zeroHost inventory.HostID
	rawNodeID := strings.TrimSpace(f.values[NodeFieldID])
	nodeID, err = inventory.ParseNodeID(rawNodeID)
	if err != nil {
		return zeroNode, zeroHost, i18n.Wrap(err, i18n.KeyTUIErrNodeFormField, i18n.Str("field", "node_id"))
	}
	rawHostID := strings.TrimSpace(f.origHostID)
	if rawHostID == "" {
		rawHostID = "host-" + nodeID.String()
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
) (algebraic.Option[inventory.Identity], algebraic.Option[inventory.IdentityID], error) {
	rawUser := strings.TrimSpace(f.values[NodeFieldUser])
	if rawUser == "" {
		return algebraic.None[inventory.Identity](), algebraic.None[inventory.IdentityID](), nil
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
		rawIdentID = "id-" + nodeID.String()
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
	mode := f.values[NodeFieldAuthMode]
	cred := strings.TrimSpace(f.values[NodeFieldCredential])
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
	case AuthModePasswordPrompt:
		return inventory.NewAuthPasswordPrompt(), nil
	default:
		return inventory.NewAuthAgent(algebraic.None[inventory.AgentSpec]())
	}
}

func (f *NodeForm) parseAliasesAndTags() ([]inventory.Alias, []inventory.Tag, error) {
	var aliases []inventory.Alias
	for _, raw := range SplitCSV(f.values[NodeFieldAliases]) {
		a, err := inventory.ParseAlias(raw)
		if err != nil {
			return nil, nil, i18n.Wrap(err, i18n.KeyTUIErrNodeFormField, i18n.Str("field", "aliases"))
		}
		aliases = append(aliases, a)
	}
	rawTags := SplitCSV(f.values[NodeFieldTags])
	if grp := strings.TrimSpace(f.values[NodeFieldGroup]); grp != "" {
		rawTags = append(rawTags, "group-"+grp)
	}
	tags, err := ParseTags(rawTags)
	if err != nil {
		return nil, nil, i18n.Wrap(err, i18n.KeyTUIErrNodeFormField, i18n.Str("field", "tags"))
	}
	return aliases, tags, nil
}

func (f *NodeForm) parseProfiles() ([]inventory.ProfileID, error) {
	raw := SplitCSV(f.values[NodeFieldProfiles])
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
	choice := strings.TrimSpace(f.values[NodeFieldPrivilege])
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
) (NodeBundle, error) {
	var hostSync, nodeSync algebraic.Option[inventory.SyncSource]
	if f.isEdit {
		hostSync = f.origHostSyncSource
		nodeSync = f.origNodeSyncSource
	}
	host, err := inventory.NewHost(inventory.HostSpec{
		ID:          hostID,
		Endpoint:    ep,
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
	return f.finalizeBundleFlags(host, identOpt, node), nil
}

func (f *NodeForm) finalizeBundleFlags(
	host inventory.Host,
	identOpt algebraic.Option[inventory.Identity],
	node inventory.Node,
) NodeBundle {
	origUser := strings.TrimSpace(f.origValues[NodeFieldUser])
	curUser := strings.TrimSpace(f.values[NodeFieldUser])
	authTouched := !f.isEdit || (curUser != "" && (f.values[NodeFieldAuthMode] != f.origValues[NodeFieldAuthMode] ||
		strings.TrimSpace(f.values[NodeFieldCredential]) != strings.TrimSpace(f.origValues[NodeFieldCredential])))
	privTouched := !f.isEdit || f.values[NodeFieldPrivilege] != f.origValues[NodeFieldPrivilege]
	hostChanged := !f.isEdit || normalizeEndpointInput(f.values[NodeFieldEndpoint]) != normalizeEndpointInput(f.origValues[NodeFieldEndpoint])
	identChanged := !f.isEdit || authTouched || curUser != origUser
	profilesTouched := !f.isEdit || !slices.Equal(SplitCSV(f.values[NodeFieldProfiles]), SplitCSV(f.origValues[NodeFieldProfiles]))
	var origNodeOpt algebraic.Option[inventory.NodeID]
	if f.isEdit {
		if oid, oErr := inventory.ParseNodeID(strings.TrimSpace(f.origNodeID)); oErr == nil {
			origNodeOpt = algebraic.Some(oid)
		}
	}
	return NodeBundle{
		Host:            host,
		Identity:        identOpt,
		Node:            node,
		OrigNodeID:      origNodeOpt,
		IsEdit:          f.isEdit,
		AuthTouched:     authTouched,
		PrivTouched:     privTouched,
		HostChanged:     hostChanged,
		IdentityChanged: identChanged,
		ProfilesTouched: profilesTouched,
	}
}

// CloneNodeWithTagChanges 在保留节点全部既有字段（含 Profiles、SyncSource 与可选 IdentityRef）的前提下构造应用增/删标签后的新不可变 Node。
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

// ParseOptionalRevision 解析可选乐观并发版本号文本；空串或无效文本返回 None。
func ParseOptionalRevision(raw string) algebraic.Option[engine.Revision] {
	if raw == "" {
		return algebraic.None[engine.Revision]()
	}
	rev, err := engine.ParseRevision(raw)
	if err != nil || !rev.IsValid() {
		return algebraic.None[engine.Revision]()
	}
	return algebraic.Some(rev)
}

func normalizeEndpointInput(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if _, _, err := net.SplitHostPort(s); err == nil {
		return s
	}
	return net.JoinHostPort(strings.Trim(s, "[]"), "22")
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

// SplitCSV 按逗号切分输入并裁剪空白，丢弃空项。
func SplitCSV(raw string) []string {
	var out []string
	for part := range strings.SplitSeq(raw, ",") {
		if trimmed := strings.TrimSpace(part); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}

// ParseTags 解析并去重规范化标签列表。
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

// EditRuneText 对纯文本字段执行 UTF-8 rune 安全退格与可打印字符追加。
func EditRuneText(s string, msg tea.KeyPressMsg, maxRunes int) (string, bool) {
	if msg.String() == "backspace" {
		runes := []rune(s)
		if len(runes) == 0 {
			return s, false
		}
		return string(runes[:len(runes)-1]), true
	}
	if msg.Code == tea.KeySpace && msg.Text == "" {
		if utf8.RuneCountInString(s)+1 > maxRunes {
			return s, false
		}
		return s + " ", true
	}
	if len(msg.Text) == 0 {
		return s, false
	}
	runes := []rune(s)
	changed := false
	for _, r := range msg.Text {
		if r < 0x20 || r == 0x7f {
			continue
		}
		if len(runes) >= maxRunes {
			break
		}
		runes = append(runes, r)
		changed = true
	}
	if !changed {
		return s, false
	}
	return string(runes), true
}
