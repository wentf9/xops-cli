// Package resolver 实现全仓统一抽象目标、选择器与资产寻址解析层。
package resolver

import (
	"context"
	"encoding"
	"slices"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domdns "github.com/wentf9/xops-cli/core/domain/dns"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/domain/playbook"
)

var (
	_ encoding.TextAppender    = AssetKind(0)
	_ encoding.TextMarshaler   = AssetKind(0)
	_ encoding.TextUnmarshaler = (*AssetKind)(nil)
)

var (
	ErrInvalidTarget  = domi18n.Sentinel(domi18n.KeyUCInvInvalidTarget)
	ErrAssetNotFound  = domi18n.Sentinel(domi18n.KeyUCInvAssetNotFound)
	ErrInvalidRequest = domi18n.Sentinel(domi18n.KeyUCInvInvalidRequest)
	ErrNoTargets      = domi18n.Sentinel(domi18n.KeyUCAutoNoTargets)
)

//xops:opaque
//xops:failclosed
type AssetKind uint8

const (
	AssetKindInvalid AssetKind = iota
	AssetKindNode
	AssetKindHost
	AssetKindIdentity
	AssetKindProfile
)

func (k AssetKind) IsValid() bool { return k >= AssetKindNode && k <= AssetKindProfile }
func (k AssetKind) IsZero() bool  { return !k.IsValid() }
func (k AssetKind) String() string {
	switch k {
	case AssetKindNode:
		return "node"
	case AssetKindHost:
		return "host"
	case AssetKindIdentity:
		return "identity"
	case AssetKindProfile:
		return "profile"
	default:
		return "invalid"
	}
}

func ParseAssetKind(raw string) (AssetKind, error) {
	switch netaddr.ToLowerASCII(strings.TrimSpace(raw)) {
	case "node":
		return AssetKindNode, nil
	case "host":
		return AssetKindHost, nil
	case "identity":
		return AssetKindIdentity, nil
	case "profile":
		return AssetKindProfile, nil
	default:
		return AssetKindInvalid, domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "asset_kind"), domi18n.BoundStr("value", raw))
	}
}

func (k AssetKind) AppendText(b []byte) ([]byte, error) {
	if !k.IsValid() {
		return nil, domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "asset_kind"))
	}
	return append(b, k.String()...), nil
}
func (k AssetKind) MarshalText() ([]byte, error) { return k.AppendText(nil) }
func (k *AssetKind) UnmarshalText(txt []byte) error {
	if k == nil {
		return domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "asset_kind"))
	}
	v, err := ParseAssetKind(string(txt))
	if err != nil {
		return err
	}
	*k = v
	return nil
}

//xops:opaque
//xops:failclosed
type ResolvedAsset struct {
	kind        AssetKind
	canonicalID string
	matchKind   domdns.MatchKind
	node        algebraic.Option[inventory.Node]
	host        algebraic.Option[inventory.Host]
	identity    algebraic.Option[inventory.Identity]
	profile     algebraic.Option[inventory.Profile]
	valid       bool
}

func (a ResolvedAsset) IsValid() bool {
	return a.valid && a.kind.IsValid() && a.canonicalID != "" && a.matchKind.IsValid()
}
func (a ResolvedAsset) IsZero() bool { return !a.IsValid() }
func (a ResolvedAsset) Kind() AssetKind {
	if !a.IsValid() {
		return AssetKindInvalid
	}
	return a.kind
}
func (a ResolvedAsset) CanonicalID() string { return algebraic.OrZero(a.IsValid(), a.canonicalID) }
func (a ResolvedAsset) MatchKind() domdns.MatchKind {
	if !a.IsValid() {
		return domdns.MatchInvalid
	}
	return a.matchKind
}
func (a ResolvedAsset) Node() algebraic.Option[inventory.Node] {
	return algebraic.OrZero(a.IsValid(), a.node)
}
func (a ResolvedAsset) Host() algebraic.Option[inventory.Host] {
	return algebraic.OrZero(a.IsValid(), a.host)
}
func (a ResolvedAsset) Identity() algebraic.Option[inventory.Identity] {
	return algebraic.OrZero(a.IsValid(), a.identity)
}
func (a ResolvedAsset) Profile() algebraic.Option[inventory.Profile] {
	return algebraic.OrZero(a.IsValid(), a.profile)
}

type ResolvedTargetSummary struct {
	RawInput    string
	NodeLabel   string
	OriginKind  option.OriginKind
	Aliases     []inventory.Alias
	Tags        []inventory.Tag
	HostID      algebraic.Option[inventory.HostID]
	HostAliases []inventory.Alias
	Plan        plan.SealedConnectionPlan
	Policy      option.EffectivePolicy
	Trace       domdns.ResolutionTrace
	Payload     any
}

type TargetResolveFunc func(ctx context.Context, targetSpec string, cliOpts option.OptionLayer, allowDNS, allowAdHocRules bool) (ResolvedTargetSummary, error)

type SelectionRequest struct {
	All              bool
	Nodes            []string
	Tags             []inventory.Tag
	Targets          []string
	ExcludeNodes     []string
	ExcludeTags      []inventory.Tag
	PlaybookSelector algebraic.Option[playbook.TargetSelector]
	CLIOptions       option.OptionLayer
	AllowDNSResolve  bool
	AllowAdHocRules  bool
}

type SelectionWarning struct {
	Code    string
	Subject string
}

type SelectionItem struct {
	NodeID         inventory.NodeID
	TargetBinding  plan.TargetPolicyBinding
	PolicySubjects []string
	Summary        ResolvedTargetSummary
}

func (i SelectionItem) Target() (ResolvedTarget, bool) {
	rt, ok := i.Summary.Payload.(ResolvedTarget)
	if !ok || !rt.IsValid() {
		return ResolvedTarget{}, false
	}
	return rt, true
}

//xops:opaque
//xops:failclosed
type SelectionResult struct {
	items    []SelectionItem
	warnings []SelectionWarning
	valid    bool
}

func (r SelectionResult) IsValid() bool { return r.valid }
func (r SelectionResult) IsZero() bool  { return !r.IsValid() }
func (r SelectionResult) Items() []SelectionItem {
	if r.IsValid() {
		return slices.Clone(r.items)
	}
	return nil
}
func (r SelectionResult) Warnings() []SelectionWarning {
	if r.IsValid() {
		return slices.Clone(r.warnings)
	}
	return nil
}
