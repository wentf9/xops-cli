// Package openssh 实现 XOps v2 纯离线只读 OpenSSH ssh_config(5) 配置解析与递归 Include 聚合内核
// （ADR-021 §5.5 / R-B8）。
//
// 本包仅服务于离线配置导入与幂等同步（如 internal/host/store.OpenSSHImporter），
// 不实现运行期节点发现或动态目标解析，亦不执行任何 DNS 查询与主机名规范化回算。
//
// 核心工程与安全不变量：
//   - 所有本地配置文件与递归 Include 读取严格经由 ports.OperatorReadFS 完成，
//     glob 目录枚举仅通过可选 ports.ScopedRootFS 执行，全包零裸 os.Open / os.ReadDir 与零 nolint 抑制指令；
//   - 递归 Include 强制执行祖先路径环路检测、最大嵌套深度、最大文件数、单文件字节与总累计字节上限，
//     并跨根文件及全部展开子文件按遭遇序聚合非致命 []StreamDiagnostic；
//   - 单份配置树中全部命中的 Host / Match 块指令严格按遭遇序自上而下经
//     option.OptionLayer.ApplyParsedOption 折叠进单一 OptionLayer（覆盖全部 52 项已注册 OpenSSH 选项），
//     绝不按块构造再 FoldOptionLayers，确保 SendEnv / -PATTERN、IdentityFile none 封口、
//     LocalForward/RemoteForward/DynamicForward 去重追加、SetEnv 首现胜出及 ClearAllForwardings
//     语义与 OpenSSH ssh_config(5) 一致；
//   - 已移除的 5 项 Canonicalize* 指令以及 Match canonical / Match exec 块均发射结构化非致命
//     StreamDiagnostic（双轨规范英文 + 延迟本地化消息），永不阻断存量配置导入、永不执行外部命令、永不静默放行。
package openssh

import (
	"slices"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/i18n"
)

const (
	defaultMaxFileBytes     int64 = 4 << 20  // 单个 OpenSSH 配置文件默认上限 4 MiB
	maxAllowedFileBytes     int64 = 32 << 20 // 单个 OpenSSH 配置文件硬上限 32 MiB
	defaultMaxTotalBytes    int64 = 16 << 20 // 单次离线解析跨全部 Include 文件默认总上限 16 MiB
	maxAllowedTotalBytes    int64 = 64 << 20 // 单次离线解析跨全部 Include 文件硬上限 64 MiB
	defaultMaxIncludeDepth        = 16       // 默认递归 Include 最大深度
	maxAllowedIncludeDepth        = 32       // 递归 Include 硬上限
	defaultMaxIncludedFiles       = 256      // 默认单次加载最多配置文件数（含根文件）
	maxAllowedIncludedFiles       = 1024     // 单次加载配置文件数硬上限
)

// 本包导出的规范化哨兵错误，供上层以 errors.Is 精确识别 OpenSSH 离线配置解析故障。
var (
	// ErrIncludeCycle 表示 OpenSSH Include 存在直接或间接循环引用。
	ErrIncludeCycle = i18n.Sentinel(i18n.KeyHostOpenSSHIncludeCycle)
	// ErrIncludeDepthExceeded 表示 OpenSSH Include 嵌套深度超过安全上限。
	ErrIncludeDepthExceeded = i18n.Sentinel(i18n.KeyHostOpenSSHIncludeDepthExceeded)
	// ErrInvalidConfig 表示 OpenSSH 配置文件语法或已注册选项值非法。
	ErrInvalidConfig = i18n.Sentinel(i18n.KeyHostOpenSSHInvalidConfig)
)

// FileParseSpec 是离线解析本机只读 OpenSSH 配置文件（ParseConfigFile）的显式入参规格（ADR-021 §5.5）。
// 零值代表最严默认策略：FollowIncludes=false（不展开本地 Include）、SymlinkPolicy=SymlinkReject（拒绝符号链接）。
type FileParseSpec struct {
	// Path 指定根配置文件路径（如 ~/.ssh/config）；必须有效，根文件缺失时返回包装 ports.ErrNotFound 的错误。
	Path pathalg.LocalSourcePath
	// IncludeBaseDir 指定相对 Include 路径的解析基准目录；未提供时回退至 Path.Dir()。
	IncludeBaseDir algebraic.Option[pathalg.LocalDir]
	// HomeDir 指定展开 Include 中 ~/ 前缀的本机主目录；留空时尝试回退至 LocalIdentity.HomeDir()。
	HomeDir string
	// LocalIdentity 指定本机用户/主机元信息，用于 Match user / localuser 判定与默认 HomeDir 回退（可选）。
	LocalIdentity algebraic.Option[ports.LocalIdentityInfo]
	// ReadFS 为必选的操作员只读源端口，承载所有实际文件读取（零裸 os.Open）。
	ReadFS ports.OperatorReadFS
	// ScopedFS 为可选沙箱目录端口，用于在 FollowIncludes==true 且 Include 含通配符时安全枚举目录项（零裸 os.ReadDir）；
	// 若展开阶段遇到通配符 Include 而 ScopedFS 为 nil，则严格失败关闭返回 ports.ErrInvalidArgument。
	ScopedFS ports.ScopedRootFS
	// SymlinkPolicy 控制读取配置文件时的符号链接策略（零值为最严 SymlinkReject）。
	SymlinkPolicy pathalg.SymlinkPolicy
	// FollowIncludes 控制是否递归展开 Include 指令；false 时跳过 Include 并发射 include_not_followed 非致命诊断。
	FollowIncludes bool
	// MaxFileBytes 限制单文件最大读取字节数（0 使用默认 4 MiB，硬上限 32 MiB，负数失败关闭）。
	MaxFileBytes int64
	// MaxTotalBytes 限制单次解析跨根文件及全部 Include 文件累计读取总字节数
	// （0 使用默认 max(16 MiB, MaxFileBytes)，硬上限 64 MiB，负数失败关闭）。
	MaxTotalBytes int64
	// MaxIncludeDepth 限制递归 Include 最大嵌套深度（0 使用默认 16，硬上限 32，负数失败关闭）。
	MaxIncludeDepth int
	// MaxIncludedFiles 限制单次展开最多加载的配置文件总数（含根文件；0 使用默认 256，硬上限 1024，负数失败关闭）。
	MaxIncludedFiles int
}

// StreamDiagnostic 描述离线解析 OpenSSH 配置（纯流或递归 Include 文件树）时产生的非致命结构化告警
// （例如跳过的 Include、已废弃的 Canonicalize* 选项，或按安全策略失败关闭忽略的 Match canonical / exec）。
// Message 恒为规范英文文本，Localized 携带用于人类可读终端渲染的延迟本地化结构化消息。
type StreamDiagnostic struct {
	Code      string
	File      string
	Line      int
	Subject   string
	Message   string
	Localized algebraic.Option[domi18n.Message]
}

// ParsedHost 表示从 OpenSSH ssh_config(5) 离线解析出的单条不可变具体主机记录（ADR-021 §5.5）。
// 零值恒无效并失败关闭（IsValid()==false）；仅由本包解析器内部构造，暴露具体别名、声明行模式列表、
// 来源文件路径、声明行号、推导端点、用户、代理路由及合并 Host */先匹配胜出规则后的完整 OptionLayer，
// 供上游离线导入器（如 internal/host/store.OpenSSHImporter）直接映射为 OriginManaged 与 SyncSource。
//
//xops:opaque
//xops:failclosed
type ParsedHost struct {
	alias        string
	hostPatterns []string
	originFile   string
	line         int
	endpoint     algebraic.Option[netaddr.Endpoint]
	layer        option.OptionLayer
	valid        bool
}

// IsValid 报告 ParsedHost 是否由解析器构造且包含合法别名与文件行号溯源。
func (h ParsedHost) IsValid() bool {
	return h.valid && h.alias != "" && h.originFile != "" && h.line > 0
}

// IsZero 报告 ParsedHost 是否为无效零值。
func (h ParsedHost) IsZero() bool { return !h.IsValid() }

// Alias 返回具体主机别名；无效零值返回空串。
func (h ParsedHost) Alias() string {
	if !h.IsValid() {
		return ""
	}
	return h.alias
}

// HostPatterns 返回声明该别名所在 Host 子句的完整模式列表防御性副本；无效零值返回 nil。
func (h ParsedHost) HostPatterns() []string {
	if !h.IsValid() {
		return nil
	}
	return slices.Clone(h.hostPatterns)
}

// OriginFile 返回声明该具体别名的实际配置文件路径（根文件、Include 子文件或流名）；无效零值返回空串。
func (h ParsedHost) OriginFile() string {
	if !h.IsValid() {
		return ""
	}
	return h.originFile
}

// Line 返回声明该具体别名所在 Host 子句的 1-based 行号；无效零值返回 0。
func (h ParsedHost) Line() int {
	if !h.IsValid() {
		return 0
	}
	return h.line
}

// Endpoint 返回根据折叠后的 HostName / Port 与原始别名推导出的可选网络端点；无法推导或无效零值返回 None。
func (h ParsedHost) Endpoint() algebraic.Option[netaddr.Endpoint] {
	if !h.IsValid() {
		return algebraic.None[netaddr.Endpoint]()
	}
	return h.endpoint
}

// User 返回折叠后生效的可选远端用户名；未设置或无效零值返回 None。
func (h ParsedHost) User() algebraic.Option[option.Username] {
	if !h.IsValid() {
		return algebraic.None[option.Username]()
	}
	return h.layer.User()
}

// Proxy 返回折叠后生效的代理路由（未设置或无效零值返回 ProxyUnset）。
func (h ParsedHost) Proxy() option.ProxyRoute {
	if !h.IsValid() {
		return option.NewProxyUnset()
	}
	return h.layer.Proxy()
}

// Layer 返回合并 Host * 及全部命中块先匹配胜出规则后的完整不可变 OptionLayer；无效零值返回 UnsetOptionLayer。
func (h ParsedHost) Layer() option.OptionLayer {
	if !h.IsValid() {
		return option.UnsetOptionLayer()
	}
	return h.layer
}

// Equal 严格按值比对两个 ParsedHost 是否均有效且全部字段完全相等。
func (h ParsedHost) Equal(other ParsedHost) bool {
	if !h.IsValid() || !other.IsValid() {
		return false
	}
	epA, okA := h.endpoint.Get()
	epB, okB := other.endpoint.Get()
	return h.alias == other.alias &&
		h.originFile == other.originFile &&
		h.line == other.line &&
		slices.Equal(h.hostPatterns, other.hostPatterns) &&
		okA == okB && (!okA || epA.Equal(epB)) &&
		h.layer.Equal(other.layer)
}

// ParsedStreamResult 封装离线解析 OpenSSH 配置（单份流或含递归 Include 的文件树）后的
// 全部不可变具体主机记录与跨文件聚合的非致命诊断告警。
type ParsedStreamResult struct {
	Hosts       []ParsedHost
	Diagnostics []StreamDiagnostic
}

func zeroVal[T any]() (z T) { return z }
