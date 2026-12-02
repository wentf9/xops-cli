// Package resolver 实现 XOps v2 全仓统一抽象目标、选择器与资产寻址解析层（LayerCoreUsecase）：
//   - 汇聚三级核心解析与统一 DNS 链路：本地托管（Managed）→ 临时主机路由规则（AdHocRule -> Profile）→ 统一 DNS（自定义 DNS → 系统 DNS）；
//   - 提供唯一权威的统一网络 DNS 桥接与非致命诊断探测（DNSAdapter / ProbeDNSAddress）；
//   - 提供唯一权威的多目标选择器与零 DNS 集合展开排除引擎（ResolveSelection，消灭 exec/scp/playbook/hosts probe 四套割裂实现）；
//   - 提供强类型命名空间隔离的资产寻址与标签过滤（ResolveAssetRef / Filter*ByTags，支持 Node.Tags ∪ Union(Profiles[i].Tags) ∪ Host.Tags）；
//   - 提供用户防碰撞且严格满足 NodeID 128 字节约束的唯一 SynthesizeTargetNodeID。
//
// 本包位于 core/internal/usecase 无环底层，供 usecase/inventory、usecase/automation、mcpruntime/tools 与 core/engine 单向复用。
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
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/domain/playbook"
)

var (
	_ encoding.TextAppender    = AssetKind(0)
	_ encoding.TextMarshaler   = AssetKind(0)
	_ encoding.TextUnmarshaler = (*AssetKind)(nil)
)

// 与 usecase/inventory、usecase/automation 保持同源规范英文错误链的共享哨兵。
var (
	ErrInvalidTarget  = domi18n.Sentinel(domi18n.KeyUCInvInvalidTarget)
	ErrAssetNotFound  = domi18n.Sentinel(domi18n.KeyUCInvAssetNotFound)
	ErrInvalidRequest = domi18n.Sentinel(domi18n.KeyUCInvInvalidRequest)
	ErrNoTargets      = domi18n.Sentinel(domi18n.KeyUCAutoNoTargets)
)

// AssetKind 严格区分托管资产的四个独立命名空间（Node / Host / Identity / Profile 互相独立，绝不混查）；零值失败关闭。
//
//xops:opaque
//xops:failclosed
type AssetKind uint8

const (
	AssetKindInvalid  AssetKind = iota // 无效资产类别（失败关闭零值）
	AssetKindNode                      // 节点资产（匹配 Node.ID / Node.Aliases）
	AssetKindHost                      // 主机资产（匹配 Host.ID / Host.Aliases）
	AssetKindIdentity                  // 身份资产（匹配 Identity.ID）
	AssetKindProfile                   // 复用模板资产（匹配 Profile.ID）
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

// ParseAssetKind 解析托管资产命名空间类别（node / host / identity / profile），未知值失败关闭返回 AssetKindInvalid。
func ParseAssetKind(raw string) (AssetKind, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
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

// ResolvedAsset 封装强类型资产寻址归约结果（含规范 ID、命中类别与实体副本）；零值恒无效。
//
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
func (a ResolvedAsset) IsZero() bool        { return !a.IsValid() }
func (a ResolvedAsset) Kind() AssetKind     { return pickIf(a.IsValid(), a.kind, AssetKindInvalid) }
func (a ResolvedAsset) CanonicalID() string { return pickIf(a.IsValid(), a.canonicalID, "") }
func (a ResolvedAsset) MatchKind() domdns.MatchKind {
	return pickIf(a.IsValid(), a.matchKind, domdns.MatchInvalid)
}
func (a ResolvedAsset) Node() algebraic.Option[inventory.Node] {
	return pickIf(a.IsValid(), a.node, algebraic.None[inventory.Node]())
}
func (a ResolvedAsset) Host() algebraic.Option[inventory.Host] {
	return pickIf(a.IsValid(), a.host, algebraic.None[inventory.Host]())
}
func (a ResolvedAsset) Identity() algebraic.Option[inventory.Identity] {
	return pickIf(a.IsValid(), a.identity, algebraic.None[inventory.Identity]())
}
func (a ResolvedAsset) Profile() algebraic.Option[inventory.Profile] {
	return pickIf(a.IsValid(), a.profile, algebraic.None[inventory.Profile]())
}

// ResolvedTargetSummary 是 ResolveSelection 消费的单目标解析摘要接口契约（解耦具体 ResolvedTarget 定义）。
type ResolvedTargetSummary struct {
	RawInput    string
	NodeLabel   string
	OriginKind  option.OriginKind
	Aliases     []inventory.Alias
	Tags        []inventory.Tag // 对托管节点已聚合 Node.Tags ∪ Union(Profiles[i].Tags) ∪ Host.Tags
	HostID      algebraic.Option[inventory.HostID]
	HostAliases []inventory.Alias
	Plan        plan.SealedConnectionPlan
	Policy      option.EffectivePolicy
	Trace       domdns.ResolutionTrace
	Payload     any // 调用方携带的原始 ResolvedTarget 完整值（避免二次解析）
}

// TargetResolveFunc 定义单目标解析回调，由 usecase/inventory.Service.ResolveTarget 注入。
type TargetResolveFunc func(ctx context.Context, targetSpec string, cliOpts option.OptionLayer, allowDNS, allowAdHocRules bool) (ResolvedTargetSummary, error)

// SelectionRequest 描述全仓唯一多目标选择与排除求值请求。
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
	AllowAdHocRules  bool // ADR-021 R-B4：正向失败关闭开关（零值 false），仅显式 CLI 入口允许临时目标命中顶层只读 adhoc_rules（MCP 恒为 false）
}

// SelectionWarning 记录非致命选择告警（如未命中任何资产的排除表达式）。
type SelectionWarning struct {
	Code    string
	Subject string
}

// SelectionItem 表示经统一选择器归约、去重、排序与排除后胜出的单个目标节点：
//   - NodeID 为当前批量集合内无碰撞且满足 128 字节约束的槽位标识（持久化节点恒为规范 NodeID）；
//   - PolicySubjects 为送入 Gate OperationBinding.NodeIDs 的策略求值主体列表：
//     持久化节点为 [CanonicalNodeID]，非持久化节点包含去重后的 [SlotNodeID, lower/raw NodeLabel, OriginalHost, CanonicalEndpointHost]（均经 security.IsValidNodeID 过滤）。
type SelectionItem struct {
	NodeID         inventory.NodeID
	PolicySubjects []string
	Summary        ResolvedTargetSummary
}

// Target 提取当前选中条目携带的强类型 ResolvedTarget 完整快照。
func (i SelectionItem) Target() (ResolvedTarget, bool) {
	rt, ok := i.Summary.Payload.(ResolvedTarget)
	if !ok || !rt.IsValid() {
		return ResolvedTarget{}, false
	}
	return rt, true
}

// SelectionResult 封装 ResolveSelection 的确定性有序目标集合与告警；零值恒无效。
//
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
	return pickIf(r.IsValid(), slices.Clone(r.items), nil)
}
func (r SelectionResult) Warnings() []SelectionWarning {
	return pickIf(r.IsValid(), slices.Clone(r.warnings), nil)
}

func pickIf[T any](cond bool, a, b T) T {
	if cond {
		return a
	}
	return b
}
