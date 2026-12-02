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

// BuildBundle 校验全部表单字段并构造强类型不可变 3 实体（Host + Identity + Node）。
func (f *NodeForm) BuildBundle() (NodeBundle, error) {
	nodeID, hostID, identID, err := f.parseEntityIDs()
	if err != nil {
		return NodeBundle{}, err
	}
	ep, err := netaddr.ParseEndpoint(normalizeEndpointInput(f.values[NodeFieldEndpoint]))
	if err != nil {
		return NodeBundle{}, i18n.Wrap(err, i18n.KeyTUIErrNodeFormField, i18n.Str("field", "endpoint"))
	}
	user, err := option.ParseUsername(strings.TrimSpace(f.values[NodeFieldUser]))
	if err != nil {
		return NodeBundle{}, i18n.Wrap(err, i18n.KeyTUIErrNodeFormField, i18n.Str("field", "user"))
	}
	auth, err := f.buildAuthMethod()
	if err != nil {
		return NodeBundle{}, err
	}
	aliases, tags, err := f.parseAliasesAndTags()
	if err != nil {
		return NodeBundle{}, err
	}
	priv, err := f.buildPrivilegePolicy()
	if err != nil {
		return NodeBundle{}, err
	}
	return f.assembleBundle(nodeID, hostID, identID, ep, user, auth, aliases, tags, priv)
}

func (f *NodeForm) parseEntityIDs() (nodeID inventory.NodeID, hostID inventory.HostID, identID inventory.IdentityID, err error) {
	var zeroNode inventory.NodeID
	var zeroHost inventory.HostID
	var zeroIdent inventory.IdentityID
	rawNodeID := strings.TrimSpace(f.values[NodeFieldID])
	nodeID, err = inventory.ParseNodeID(rawNodeID)
	if err != nil {
		return zeroNode, zeroHost, zeroIdent, i18n.Wrap(err, i18n.KeyTUIErrNodeFormField, i18n.Str("field", "node_id"))
	}
	rawHostID := strings.TrimSpace(f.origHostID)
	if rawHostID == "" {
		rawHostID = "host-" + nodeID.String()
	}
	hostID, err = inventory.ParseHostID(rawHostID)
	if err != nil {
		return zeroNode, zeroHost, zeroIdent, i18n.Wrap(err, i18n.KeyTUIErrNodeFormField, i18n.Str("field", "host_id"))
	}
	rawIdentID := strings.TrimSpace(f.origIdentID)
	if rawIdentID == "" {
		rawIdentID = "id-" + nodeID.String()
	}
	identID, err = inventory.ParseIdentityID(rawIdentID)
	if err != nil {
		return zeroNode, zeroHost, zeroIdent, i18n.Wrap(err, i18n.KeyTUIErrNodeFormField, i18n.Str("field", "identity_id"))
	}
	return nodeID, hostID, identID, nil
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
	identID inventory.IdentityID,
	ep netaddr.Endpoint,
	user option.Username,
	auth inventory.AuthMethod,
	aliases []inventory.Alias,
	tags []inventory.Tag,
	priv algebraic.Option[inventory.PrivilegePolicy],
) (NodeBundle, error) {
	desc := strings.TrimSpace(f.values[NodeFieldDescription])
	host, err := inventory.NewHost(inventory.HostSpec{ID: hostID, Endpoint: ep, Description: desc})
	if err != nil {
		return NodeBundle{}, err
	}
	ident, err := inventory.NewIdentity(inventory.IdentitySpec{ID: identID, User: user, Auth: auth, Description: desc})
	if err != nil {
		return NodeBundle{}, err
	}
	node, err := inventory.NewNode(inventory.NodeSpec{
		ID:          nodeID,
		HostRef:     hostID,
		IdentityRef: identID,
		Aliases:     aliases,
		Tags:        tags,
		Privilege:   priv,
		Origin:      f.resolveNodeOrigin(),
		Description: desc,
	})
	if err != nil {
		return NodeBundle{}, err
	}
	f.submitting = true
	f.err = nil
	authTouched := !f.isEdit || f.values[NodeFieldAuthMode] != f.origValues[NodeFieldAuthMode] ||
		strings.TrimSpace(f.values[NodeFieldCredential]) != strings.TrimSpace(f.origValues[NodeFieldCredential])
	privTouched := !f.isEdit || f.values[NodeFieldPrivilege] != f.origValues[NodeFieldPrivilege]
	hostChanged := !f.isEdit || normalizeEndpointInput(f.values[NodeFieldEndpoint]) != normalizeEndpointInput(f.origValues[NodeFieldEndpoint])
	identChanged := !f.isEdit || authTouched || strings.TrimSpace(f.values[NodeFieldUser]) != strings.TrimSpace(f.origValues[NodeFieldUser])
	var origNodeOpt algebraic.Option[inventory.NodeID]
	if f.isEdit {
		if oid, oErr := inventory.ParseNodeID(strings.TrimSpace(f.origNodeID)); oErr == nil {
			origNodeOpt = algebraic.Some(oid)
		}
	}
	return NodeBundle{
		Host:            host,
		Identity:        ident,
		Node:            node,
		OrigNodeID:      origNodeOpt,
		IsEdit:          f.isEdit,
		AuthTouched:     authTouched,
		PrivTouched:     privTouched,
		HostChanged:     hostChanged,
		IdentityChanged: identChanged,
	}, nil
}

func resolveEditedOrigin(item HostItem) inventory.NodeOrigin {
	if item.NodeOrigin != nil && item.NodeOrigin.IsValid() && item.NodeOrigin.Kind().IsPersistedInventory() {
		return item.NodeOrigin
	}
	if item.Origin == option.OriginOpenSSHDerived.String() {
		if derived, err := inventory.NewOriginOpenSSHDerived(item.NodeID, ""); err == nil {
			return derived
		}
	}
	return inventory.NewOriginManaged()
}

func (f *NodeForm) resolveNodeOrigin() inventory.NodeOrigin {
	if f.isEdit && f.origOrigin != nil && f.origOrigin.IsValid() && f.origOrigin.Kind().IsPersistedInventory() {
		return f.origOrigin
	}
	return inventory.NewOriginManaged()
}

// CloneNodeWithTagChanges 在保留节点全部既有字段的前提下构造应用增/删标签后的新不可变 Node。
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
		Aliases:              orig.Aliases(),
		Tags:                 nextTags,
		Proxy:                orig.Proxy(),
		Execution:            orig.Execution(),
		Options:              orig.Options(),
		Privilege:            orig.Privilege(),
		PrivilegePasswordRef: orig.PrivilegePasswordRef(),
		Origin:               orig.Origin(),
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
