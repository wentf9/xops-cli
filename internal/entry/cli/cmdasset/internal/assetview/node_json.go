package assetview

import (
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/domain/inventory"
)

type nodeJSONView struct {
	node     inventory.Node
	endpoint string
	user     string
	authKind string
	effExec  algebraic.Option[execution.LaunchProfile]
	effPriv  algebraic.Option[inventory.PrivilegePolicy]
	effTags  []inventory.Tag
	hasGraph bool
}

func buildNodeJSONView(g inventory.Graph, identIndex map[inventory.IdentityID]inventory.Identity, n inventory.Node) nodeJSONView {
	v := nodeJSONView{node: n, hasGraph: g.IsValid()}
	if !g.IsValid() {
		return v
	}
	if h, ok := g.LookupHost(n.HostRef().String()); ok && h.IsValid() {
		v.endpoint = h.Endpoint().String()
	}
	if effID, ok := g.EffectiveNodeIdentity(n); ok {
		if ident, found := identIndex[effID]; found && ident.IsValid() {
			v.user = ident.User().String()
			if ident.Auth() != nil {
				v.authKind = ident.Auth().Kind().String()
			}
		}
	}
	v.effExec = g.EffectiveNodeExecution(n)
	v.effPriv, _ = g.EffectiveNodePrivilege(n)
	v.effTags = g.EffectiveNodeTags(n)
	return v
}

func buildNodeJSONViews(g inventory.Graph, nodes []inventory.Node) []nodeJSONView {
	if len(nodes) == 0 {
		return []nodeJSONView{}
	}
	identIndex := buildIdentityIndex(g)
	out := make([]nodeJSONView, len(nodes))
	for i, n := range nodes {
		out[i] = buildNodeJSONView(g, identIndex, n)
	}
	return out
}

func (v nodeJSONView) MarshalJSONTo(e *jsontext.Encoder) error {
	raw, err := jsonv2.Marshal(v.node)
	if err != nil {
		return err
	}
	var fields map[string]jsontext.Value
	if err := jsonv2.Unmarshal(raw, &fields); err != nil {
		return err
	}
	if v.hasGraph {
		if err := v.enrichFields(fields); err != nil {
			return err
		}
	}
	return jsonv2.MarshalEncode(e, fields, jsonv2.Deterministic(true))
}

func (v nodeJSONView) enrichFields(fields map[string]jsontext.Value) error {
	if err := setNonEmptyJSONField(fields, "endpoint", v.endpoint); err != nil {
		return err
	}
	if err := setNonEmptyJSONField(fields, "user", v.user); err != nil {
		return err
	}
	if err := setNonEmptyJSONField(fields, "auth_kind", v.authKind); err != nil {
		return err
	}
	if err := v.enrichInheritedFields(fields); err != nil {
		return err
	}
	if len(v.effTags) > 0 {
		return setJSONField(fields, "tags", v.effTags)
	}
	return nil
}

func (v nodeJSONView) enrichInheritedFields(fields map[string]jsontext.Value) error {
	if ep, ok := v.effExec.Get(); v.node.Execution().IsNone() && ok && ep.IsValid() {
		if err := setJSONField(fields, "execution", ep); err != nil {
			return err
		}
	}
	if priv, ok := v.effPriv.Get(); v.node.Privilege().IsNone() && ok && priv.IsValid() {
		return setJSONField(fields, "privilege", priv)
	}
	return nil
}

func setNonEmptyJSONField(fields map[string]jsontext.Value, key, val string) error {
	if val == "" {
		return nil
	}
	return setJSONField(fields, key, val)
}

func setJSONField(fields map[string]jsontext.Value, key string, val any) error {
	raw, err := jsonv2.Marshal(val, jsonv2.Deterministic(true))
	if err != nil {
		return err
	}
	fields[key] = jsontext.Value(raw)
	return nil
}
