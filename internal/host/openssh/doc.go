// Package openssh 实现 XOps v2 本机只读 OpenSSH 配置适配器
// （ports.OpenSSHConfigSource / ports.CanonicalOpenSSHConfigSource，ADR-004 / ADR-019 E1）。
//
// 核心工程与安全不变量：
//   - 所有 ~/.ssh/config 与递归 Include 文件读取严格通过 ports.OperatorReadFS 完成，
//     glob 目录枚举仅通过可选 ports.ScopedRootFS 执行，全包零裸 os.Open / os.ReadDir 与零 nolint 抑制指令；
//   - 递归 Include 强制执行祖先路径环路检测、最大嵌套深度上限、最大文件数上限与单文件字节上限；
//   - 单份配置（含递归 Include）中全部命中的 Host / Match 块指令严格按遭遇序自上而下经
//     option.OptionLayer.ApplyParsedOption 折叠进同一个 t4 OptionLayer（完整覆盖全部 57 项已注册
//     OpenSSH 选项，含 5 项 Canonicalize* 规范化选项、四态 ForwardAgentSpec 及 27 项扩展指令），
//     绝不按块构造再 FoldOptionLayers，确保 SendEnv / -PATTERN、IdentityFile none 封口、
//     LocalForward/RemoteForward/DynamicForward 去重追加、SetEnv 首现胜出及 ClearAllForwardings
//     四层求值语义与 ssh -G 完全一致；
//   - Match canonical / Match !canonical 严格随 Tier4ResolveOptions.CanonicalPass（OpenSSH post_canon）求值，
//     Match exec 与未知 Match 条件严格失败关闭（永不执行外部命令、永不静默放行）。
package openssh

import (
	"context"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/i18n"
)

const (
	defaultMaxFileBytes     int64 = 4 << 20  // 单个 OpenSSH 配置文件默认上限 4 MiB
	maxAllowedFileBytes     int64 = 32 << 20 // 单个 OpenSSH 配置文件硬上限 32 MiB
	defaultMaxIncludeDepth        = 16       // 默认递归 Include 最大深度
	maxAllowedIncludeDepth        = 32       // 递归 Include 硬上限
	defaultMaxIncludedFiles       = 256      // 默认单次加载最多 Include 文件数
	maxAllowedIncludedFiles       = 1024     // Include 文件数硬上限
)

// 本包导出的规范化哨兵错误，供上层以 errors.Is 精确识别 OpenSSH 配置故障。
var (
	// ErrIncludeCycle 表示 OpenSSH Include 存在直接或间接循环引用。
	ErrIncludeCycle = i18n.Sentinel(i18n.KeyHostOpenSSHIncludeCycle)
	// ErrIncludeDepthExceeded 表示 OpenSSH Include 嵌套深度超过安全上限。
	ErrIncludeDepthExceeded = i18n.Sentinel(i18n.KeyHostOpenSSHIncludeDepthExceeded)
	// ErrInvalidConfig 表示 OpenSSH 配置文件语法或已注册选项值非法。
	ErrInvalidConfig = i18n.Sentinel(i18n.KeyHostOpenSSHInvalidConfig)
)

// SourceSpec 是构造只读 OpenSSHConfigSource 的显式入参规格。
type SourceSpec struct {
	// ConfigPath 指定主配置文件路径（如 ~/.ssh/config）；必须有效。
	ConfigPath pathalg.LocalSourcePath
	// IncludeBaseDir 指定相对 Include 路径的解析基准目录；未提供时回退至 ConfigPath.Dir()。
	IncludeBaseDir algebraic.Option[pathalg.LocalDir]
	// HomeDir 指定展开 Include 中 ~/ 前缀的本机主目录；留空时尝试取 LocalIdentity.HomeDir()。
	HomeDir string
	// LocalIdentity 指定本机用户/主机元信息，用于 Match user / localuser 判定（可选）。
	LocalIdentity algebraic.Option[ports.LocalIdentityInfo]
	// Reader 为必选的操作员只读源端口，承载所有实际文件读取。
	Reader ports.OperatorReadFS
	// ScopedFS 为沙箱目录端口，用于在 Include 含通配符时安全枚举目录项（零裸 os.ReadDir）；
	// 若配置中出现通配符 Include 而 ScopedFS 为 nil，则严格失败关闭返回 ports.ErrInvalidArgument。
	ScopedFS ports.ScopedRootFS
	// SymlinkPolicy 控制读取配置文件时的符号链接策略（零值为最严 SymlinkReject）。
	SymlinkPolicy pathalg.SymlinkPolicy
	// MaxFileBytes 限制单文件最大读取字节数（0 使用默认 4 MiB，负数失败关闭）。
	MaxFileBytes int64
	// MaxIncludeDepth 限制递归 Include 最大深度（0 使用默认 16，负数失败关闭）。
	MaxIncludeDepth int
	// MaxIncludedFiles 限制单次展开最多加载的配置文件总数（0 使用默认 256，负数失败关闭）。
	MaxIncludedFiles int
}

// ConfigSource 实现 ports.OpenSSHConfigSource 与 ports.CanonicalOpenSSHConfigSource，
// 提供 ~/.ssh/config 只读虚拟节点列举及两轮（CanonicalPass=false/true）Tier-4 选项折叠。
// 其零值恒无效并失败关闭；所有配置均在每次调用时实时只读解析，不持有可变全局缓存。
//
//xops:opaque
//xops:failclosed
type ConfigSource struct {
	configPath       pathalg.LocalSourcePath
	includeBaseDir   pathalg.LocalDir
	homeDir          string
	localIdentity    algebraic.Option[ports.LocalIdentityInfo]
	reader           ports.OperatorReadFS
	scopedFS         ports.ScopedRootFS
	symlinkPolicy    pathalg.SymlinkPolicy
	maxFileBytes     int64
	maxIncludeDepth  int
	maxIncludedFiles int
	valid            bool
}

// 编译期接口契约断言（ADR-004 / ADR-019 E1 / 统一解析层）。
var (
	_ ports.CanonicalOpenSSHConfigSource = (*ConfigSource)(nil)
	_ ports.MatchingOpenSSHConfigSource  = (*ConfigSource)(nil)
)

// NewConfigSource 严格校验所有入参边界后构造只读 OpenSSH ConfigSource。
func NewConfigSource(spec SourceSpec) (*ConfigSource, error) {
	if !spec.ConfigPath.IsValid() || spec.Reader == nil || !spec.SymlinkPolicy.IsValid() {
		return nil, i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostInvalidField, i18n.Str("field", "ConfigPath/Reader/SymlinkPolicy"))
	}
	baseDir, err := resolveIncludeBaseDir(spec.ConfigPath, spec.IncludeBaseDir)
	if err != nil {
		return nil, err
	}
	if id, ok := spec.LocalIdentity.Get(); ok && !id.IsValid() {
		return nil, i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostInvalidField, i18n.Str("field", "LocalIdentity"))
	}
	maxBytes, maxDepth, maxFiles, err := normalizeSourceLimits(spec)
	if err != nil {
		return nil, err
	}
	home := strings.TrimSpace(spec.HomeDir)
	if home == "" {
		if id, ok := spec.LocalIdentity.Get(); ok {
			home = id.HomeDir()
		}
	}
	return &ConfigSource{
		configPath:       spec.ConfigPath,
		includeBaseDir:   baseDir,
		homeDir:          home,
		localIdentity:    spec.LocalIdentity,
		reader:           spec.Reader,
		scopedFS:         spec.ScopedFS,
		symlinkPolicy:    spec.SymlinkPolicy,
		maxFileBytes:     maxBytes,
		maxIncludeDepth:  maxDepth,
		maxIncludedFiles: maxFiles,
		valid:            true,
	}, nil
}

func zeroVal[T any]() (z T) { return z }

func resolveIncludeBaseDir(cfgPath pathalg.LocalSourcePath, optBase algebraic.Option[pathalg.LocalDir]) (pathalg.LocalDir, error) {
	if base, ok := optBase.Get(); ok {
		if !base.IsValid() {
			return zeroVal[pathalg.LocalDir](), i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostInvalidField, i18n.Str("field", "IncludeBaseDir"))
		}
		return base, nil
	}
	dir := cfgPath.Dir()
	if !dir.IsValid() {
		return zeroVal[pathalg.LocalDir](), i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostInvalidField, i18n.Str("field", "ConfigPath.Dir"))
	}
	return dir, nil
}

func normalizeSourceLimits(spec SourceSpec) (maxBytes int64, maxDepth, maxFiles int, err error) {
	maxBytes = spec.MaxFileBytes
	if maxBytes == 0 {
		maxBytes = defaultMaxFileBytes
	}
	if maxBytes < 0 || maxBytes > maxAllowedFileBytes {
		return 0, 0, 0, i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostLimitOutOfRange, i18n.Str("field", "MaxFileBytes"), i18n.Int64("value", spec.MaxFileBytes), i18n.Int64("max", maxAllowedFileBytes))
	}
	maxDepth = spec.MaxIncludeDepth
	if maxDepth == 0 {
		maxDepth = defaultMaxIncludeDepth
	}
	if maxDepth < 0 || maxDepth > maxAllowedIncludeDepth {
		return 0, 0, 0, i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostLimitOutOfRange, i18n.Str("field", "MaxIncludeDepth"), i18n.Int("value", spec.MaxIncludeDepth), i18n.Int("max", maxAllowedIncludeDepth))
	}
	maxFiles = spec.MaxIncludedFiles
	if maxFiles == 0 {
		maxFiles = defaultMaxIncludedFiles
	}
	if maxFiles < 0 || maxFiles > maxAllowedIncludedFiles {
		return 0, 0, 0, i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostLimitOutOfRange, i18n.Str("field", "MaxIncludedFiles"), i18n.Int("value", spec.MaxIncludedFiles), i18n.Int("max", maxAllowedIncludedFiles))
	}
	return maxBytes, maxDepth, maxFiles, nil
}

// ListVirtualHosts 实时只读扫描主配置与无条件 Include，按首次出现顺序列举全部具体 Host 别名虚拟节点。
// 若主配置文件不存在则返回空切片与 nil；其他 I/O、策略或语法故障均严格失败关闭。
func (s *ConfigSource) ListVirtualHosts(ctx context.Context) ([]ports.OpenSSHVirtualHost, error) {
	if err := s.checkReady(ctx); err != nil {
		return nil, err
	}
	doc, exists, err := s.loadRootDocument(ctx)
	if err != nil || !exists {
		return nil, err
	}
	aliases := collectConcreteAliases(doc)
	if len(aliases) == 0 {
		return nil, nil
	}
	out := make([]ports.OpenSSHVirtualHost, 0, len(aliases))
	for _, cand := range aliases {
		vh, vErr := s.buildVirtualHost(doc, cand)
		if vErr != nil {
			return nil, vErr
		}
		out = append(out, vh)
	}
	return out, nil
}

// ResolveTier4 针对显式原始主机 target 与可选规范端点 endpoint，
// 以首轮选项（CanonicalPass=false）将配置树中所有命中的指令自上而下折叠进单一 t4 OptionLayer 并返回。
func (s *ConfigSource) ResolveTier4(ctx context.Context, target option.OriginalHostSpec, endpoint algebraic.Option[netaddr.Endpoint]) (option.OptionLayer, error) {
	return s.ResolveTier4WithOptions(ctx, target, endpoint, ports.Tier4ResolveOptions{})
}

// ResolveTier4WithOptions 实现 ports.CanonicalOpenSSHConfigSource，按显式解析轮次 opts
// （CanonicalPass=false 为规范化前首轮，CanonicalPass=true 启用 OpenSSH post_canon=1 语义）
// 将配置树中所有命中的指令自上而下经 ApplyParsedOption 折叠进单一 t4 OptionLayer 并返回。
func (s *ConfigSource) ResolveTier4WithOptions(
	ctx context.Context,
	target option.OriginalHostSpec,
	endpoint algebraic.Option[netaddr.Endpoint],
	opts ports.Tier4ResolveOptions,
) (option.OptionLayer, error) {
	if err := s.checkReady(ctx); err != nil {
		return option.UnsetOptionLayer(), err
	}
	if !target.IsValid() {
		return option.UnsetOptionLayer(), i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostInvalidField, i18n.Str("field", "target"))
	}
	if ep, hasEP := endpoint.Get(); hasEP && !ep.IsValid() {
		return option.UnsetOptionLayer(), i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostInvalidField, i18n.Str("field", "endpoint"))
	}
	if u, hasU := opts.User.Get(); hasU && !u.IsValid() {
		return option.UnsetOptionLayer(), i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostInvalidField, i18n.Str("field", "user"))
	}
	doc, exists, err := s.loadRootDocument(ctx)
	if err != nil || !exists {
		return option.UnsetOptionLayer(), err
	}
	return s.evaluateDocument(doc, target, endpoint, opts.User, opts.CanonicalPass)
}

// ResolveTier4Match 实现 ports.MatchingOpenSSHConfigSource，在单次配置折叠中同步返回
// 生效 Tier-4 选项层与 Pass-1 显式主机/通配符/Match 匹配标记（绝不因 Host */Match user 或 HostName 误提升）。
func (s *ConfigSource) ResolveTier4Match(
	ctx context.Context,
	target option.OriginalHostSpec,
	endpoint algebraic.Option[netaddr.Endpoint],
	opts ports.Tier4ResolveOptions,
) (ports.OpenSSHMatchResult, error) {
	if err := s.checkReady(ctx); err != nil {
		return zeroVal[ports.OpenSSHMatchResult](), err
	}
	if !target.IsValid() {
		return zeroVal[ports.OpenSSHMatchResult](), i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostInvalidField, i18n.Str("field", "target"))
	}
	if ep, hasEP := endpoint.Get(); hasEP && !ep.IsValid() {
		return zeroVal[ports.OpenSSHMatchResult](), i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostInvalidField, i18n.Str("field", "endpoint"))
	}
	if u, hasU := opts.User.Get(); hasU && !u.IsValid() {
		return zeroVal[ports.OpenSSHMatchResult](), i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostInvalidField, i18n.Str("field", "user"))
	}
	doc, exists, err := s.loadRootDocument(ctx)
	if err != nil {
		return zeroVal[ports.OpenSSHMatchResult](), err
	}
	if !exists {
		return ports.NewOpenSSHMatchResult(ports.OpenSSHMatchResultSpec{Layer: option.UnsetOptionLayer()})
	}
	return s.evaluateDocumentMatch(doc, target, endpoint, opts.User, opts.CanonicalPass)
}

func (s *ConfigSource) checkReady(ctx context.Context) error {
	if ctx == nil {
		return ports.ErrNilContext
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if s == nil || !s.valid {
		return i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostNotInitialized, i18n.Str("component", "OpenSSHConfigSource"))
	}
	return nil
}

func (s *ConfigSource) buildVirtualHost(doc *parsedFile, cand aliasCandidate) (ports.OpenSSHVirtualHost, error) {
	layer, err := s.evaluateDocument(doc, cand.origHost, algebraic.None[netaddr.Endpoint](), algebraic.None[option.Username](), false)
	if err != nil {
		return zeroVal[ports.OpenSSHVirtualHost](), err
	}
	ep := deriveVirtualHostEndpoint(cand.origHost, layer)
	return ports.NewOpenSSHVirtualHost(ports.OpenSSHVirtualHostSpec{
		Alias:      cand.alias,
		SourceFile: cand.sourceFile,
		Endpoint:   ep,
		User:       layer.User(),
		Proxy:      layer.Proxy(),
		Layer:      layer,
	})
}

func deriveVirtualHostEndpoint(orig option.OriginalHostSpec, layer option.OptionLayer) algebraic.Option[netaddr.Endpoint] {
	var host netaddr.CanonicalHost
	var hasHost bool
	if hnSpec, ok := layer.HostName().Get(); ok {
		if resolved, err := hnSpec.ResolveHostFor(orig); err == nil {
			host, hasHost = resolved, true
		}
	} else if canon, ok := orig.CanonicalHost(); ok {
		host, hasHost = canon, true
	}
	if !hasHost {
		return algebraic.None[netaddr.Endpoint]()
	}
	port := layer.Port().OrElse(netaddr.DefaultSSHPort)
	ep, err := netaddr.NewEndpoint(host, port)
	if err != nil {
		return algebraic.None[netaddr.Endpoint]()
	}
	return algebraic.Some(ep)
}
