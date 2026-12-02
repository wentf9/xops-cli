package ports

import (
	"context"
	"io"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/fsm"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/security"
	pc "github.com/wentf9/xops-cli/core/ports/internal/portscheck"
)

// InventoryStore 定义本地资产配置的原子加载与 CAS 持久化出站端口（INV-F1 / INV-F3）。
type InventoryStore interface {
	Load(ctx context.Context) (InventorySnapshot, error)
	CommitCAS(ctx context.Context, expected Revision, next inventory.Graph) (DurabilityOutcome, error)
}

// JournalStore 定义可恢复分片文件传输（最高 10 GiB）双代（active/staging）WAL/Journal 持久化出站端口（P3-T3 <-> P4-T3）。
//   - Append 按 (TransferID, Generation) 分代追加；
//   - Load 按 (Generation 升序, Seq 升序) 确定性返回全部保留记录，任一代损坏则返回 ErrCorruptData；
//   - LoadGenerations 按 Generation 升序返回逐代隔离快照（损坏代 Corrupt()==true/Records()==nil，经 PartialRecords() 保留损坏前有效前缀）；严禁盲目丢弃损坏高世代回退低世代（前缀含 CommitStarted/Committed 须停于 TransferUncertainCommit，高世代空前缀须失败关闭）；
//   - PruneGeneration 仅移除指定 (transferID, generation)，若无剩余世代则 transferID 移出 ListActive。
type JournalStore interface {
	Append(ctx context.Context, record fsm.TransferJournalRecord) error
	Load(ctx context.Context, transferID security.OperationID) ([]fsm.TransferJournalRecord, error)
	LoadGenerations(ctx context.Context, transferID security.OperationID) ([]JournalGenerationSnapshot, error)
	PruneGeneration(ctx context.Context, transferID security.OperationID, generation uint64) error
	ListActive(ctx context.Context) ([]security.OperationID, error)
	Delete(ctx context.Context, transferID security.OperationID) error
}

// FormatImporter 定义配置导入层的格式无关扩展端口（ADR-006，如 openssh / csv，100% 零 v1 代码）。
type FormatImporter interface {
	Format() string
	Import(ctx context.Context, sourceName string, r io.Reader) (inventory.ImportBundle, error)
}

// OpenSSHConfigSource 定义只读 ~/.ssh/config（含递归 Include）虚拟节点源与 Tier-4 选项折叠端口（ADR-004）。
type OpenSSHConfigSource interface {
	ListVirtualHosts(ctx context.Context) ([]OpenSSHVirtualHost, error)
	// ResolveTier4 针对显式原始主机 target 与可选规范化端点 endpoint 折叠返回单一 t4 OptionLayer；
	// endpoint 为 None 时支撑非 DNS 或通配符别名的初始展开，为 Some 时必须携带有效 Endpoint。
	ResolveTier4(ctx context.Context, target option.OriginalHostSpec, endpoint algebraic.Option[netaddr.Endpoint]) (option.OptionLayer, error)
}

// Tier4ResolveOptions 封装面向 CanonicalOpenSSHConfigSource.ResolveTier4WithOptions 的两轮解析选项（ADR-019 E1）；
// 零值 CanonicalPass == false 表示 OpenSSH 首轮（规范化前）匹配语义。
type Tier4ResolveOptions struct {
	// CanonicalPass 为 true 时启用 OpenSSH post_canon=1 语义（命中 Match canonical，不命中 Match !canonical）。
	CanonicalPass bool
	// User 为已确定的显式或托管登录用户名（优先于 OpenSSH 配置层 User 与本机 LocalUser，供 Match user 求值）。
	User algebraic.Option[option.Username]
}

// CanonicalOpenSSHConfigSource 是 OpenSSHConfigSource 的具名可选扩展接口（ADR-019 E1），
// 在保持既有 OpenSSHConfigSource 方法集零破坏的前提下提供带 CanonicalPass 轮次选项的 Tier-4 选项折叠。
type CanonicalOpenSSHConfigSource interface {
	OpenSSHConfigSource
	// ResolveTier4WithOptions 按原始主机 target、可选规范化端点 endpoint 与解析轮次 opts 折叠 Tier-4 选项层。
	ResolveTier4WithOptions(ctx context.Context, target option.OriginalHostSpec, endpoint algebraic.Option[netaddr.Endpoint], opts Tier4ResolveOptions) (option.OptionLayer, error)
}

// ResolveTier4WithOptions 优先委托 CanonicalOpenSSHConfigSource.ResolveTier4WithOptions；
// 若 src 尚未实现该具名可选接口则平滑回退至 OpenSSHConfigSource.ResolveTier4；
// 显式拦截 nil ctx（返回 ErrNilContext）与 nil src（返回 ErrInvalidArgument）。
func ResolveTier4WithOptions(
	ctx context.Context,
	src OpenSSHConfigSource,
	target option.OriginalHostSpec,
	endpoint algebraic.Option[netaddr.Endpoint],
	opts Tier4ResolveOptions,
) (option.OptionLayer, error) {
	if ctx == nil {
		return option.UnsetOptionLayer(), ErrNilContext
	}
	if src == nil {
		return option.UnsetOptionLayer(), domi18n.EF(ErrInvalidArgument, domi18n.KeyCommonFieldNil, domi18n.Str("field", "openssh_config_source"))
	}
	if u, hasU := opts.User.Get(); hasU && !u.IsValid() {
		return option.UnsetOptionLayer(), domi18n.EF(ErrInvalidArgument, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "User"))
	}
	if canon, ok := src.(CanonicalOpenSSHConfigSource); ok {
		return canon.ResolveTier4WithOptions(ctx, target, endpoint, opts)
	}
	return src.ResolveTier4(ctx, target, endpoint)
}

// OpenSSHMatchResultSpec 是构造不可变 OpenSSHMatchResult 的显式入参。
type OpenSSHMatchResultSpec struct {
	Layer               option.OptionLayer // 折叠后的 Tier-4 选项层
	MatchedExplicitHost bool               // Pass-1 是否命中至少一个非全通配正向 Host / Match host/originalhost 模式
	MatchedLiteralAlias bool               // 是否精确命中字面量 Host 别名
	MatchedPattern      string             // 首个命中的显式模式（用于诊断溯源）
	SourceFile          string             // 命中规则所在配置文件路径（可选）
}

// OpenSSHMatchResult 承载单次 OpenSSH Tier-4 折叠结果与显式主机匹配元数据；零值恒无效且失败关闭。
//
//xops:opaque
//xops:failclosed
type OpenSSHMatchResult struct {
	layer               option.OptionLayer
	matchedExplicitHost bool
	matchedLiteralAlias bool
	matchedPattern      string
	sourceFile          string
	valid               bool
}

// NewOpenSSHMatchResult 校验选项层并构造不可变 OpenSSHMatchResult。
func NewOpenSSHMatchResult(spec OpenSSHMatchResultSpec) (OpenSSHMatchResult, error) {
	if err := spec.Layer.Validate(); err != nil {
		return OpenSSHMatchResult{}, domi18n.WrapSentinel(ErrInvalidArgument, err)
	}
	explicit := spec.MatchedExplicitHost || spec.MatchedLiteralAlias
	return OpenSSHMatchResult{
		layer:               spec.Layer,
		matchedExplicitHost: explicit,
		matchedLiteralAlias: spec.MatchedLiteralAlias,
		matchedPattern:      spec.MatchedPattern,
		sourceFile:          spec.SourceFile,
		valid:               true,
	}, nil
}

func (r OpenSSHMatchResult) IsValid() bool { return r.valid }
func (r OpenSSHMatchResult) IsZero() bool  { return !r.IsValid() }
func (r OpenSSHMatchResult) Layer() option.OptionLayer {
	return pc.PickIf(r.IsValid(), r.layer, option.UnsetOptionLayer())
}
func (r OpenSSHMatchResult) MatchedExplicitHost() bool { return r.IsValid() && r.matchedExplicitHost }
func (r OpenSSHMatchResult) MatchedLiteralAlias() bool { return r.IsValid() && r.matchedLiteralAlias }
func (r OpenSSHMatchResult) MatchedPattern() string    { return pc.OrZero(r.IsValid(), r.matchedPattern) }
func (r OpenSSHMatchResult) SourceFile() string        { return pc.OrZero(r.IsValid(), r.sourceFile) }

// MatchingOpenSSHConfigSource 是 OpenSSHConfigSource 的具名可选扩展接口，
// 在单次配置折叠中同步返回生效选项层与显式主机/通配符/Match 匹配标记，支撑四级统一解析层识别通配符节点。
type MatchingOpenSSHConfigSource interface {
	OpenSSHConfigSource
	ResolveTier4Match(ctx context.Context, target option.OriginalHostSpec, endpoint algebraic.Option[netaddr.Endpoint], opts Tier4ResolveOptions) (OpenSSHMatchResult, error)
}

// ResolveTier4Match 优先委托 MatchingOpenSSHConfigSource.ResolveTier4Match；
// 对未实现该接口的源失败关闭回退至 ResolveTier4WithOptions 且 MatchedExplicitHost=false。
func ResolveTier4Match(
	ctx context.Context,
	src OpenSSHConfigSource,
	target option.OriginalHostSpec,
	endpoint algebraic.Option[netaddr.Endpoint],
	opts Tier4ResolveOptions,
) (OpenSSHMatchResult, error) {
	if ctx == nil {
		return OpenSSHMatchResult{}, ErrNilContext
	}
	if src == nil {
		return OpenSSHMatchResult{}, domi18n.EF(ErrInvalidArgument, domi18n.KeyCommonFieldNil, domi18n.Str("field", "openssh_config_source"))
	}
	if u, hasU := opts.User.Get(); hasU && !u.IsValid() {
		return OpenSSHMatchResult{}, domi18n.EF(ErrInvalidArgument, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "User"))
	}
	if matcher, ok := src.(MatchingOpenSSHConfigSource); ok {
		return matcher.ResolveTier4Match(ctx, target, endpoint, opts)
	}
	layer, err := ResolveTier4WithOptions(ctx, src, target, endpoint, opts)
	if err != nil {
		return OpenSSHMatchResult{}, err
	}
	return NewOpenSSHMatchResult(OpenSSHMatchResultSpec{Layer: layer})
}
