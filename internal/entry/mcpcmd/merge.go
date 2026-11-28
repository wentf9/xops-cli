package mcpcmd

import (
	"net/url"
	"slices"
	"strings"
	"unicode"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/i18n"
)

// DefaultHTTPListenAddr 定义 Streamable HTTP 传输未显式配置监听地址时的安全回环默认值。
const DefaultHTTPListenAddr = "127.0.0.1:8080"

// TokenSourceKind 标识 MCP Streamable HTTP Bearer 令牌的受控来源类别。
//
//xops:opaque
type TokenSourceKind uint8

const (
	TokenSourceNone TokenSourceKind = iota // 未配置 Bearer 鉴权（默认仅限回环使用）
	TokenSourceRef                         // 从 SecretVault 引用（<store>/<item>）读取
	TokenSourceFile                        // 从受控本地文件路径读取
	TokenSourceEnv                         // 从宿主环境变量名读取
)

// IsValid 报告 k 是否为合法的令牌来源枚举值。
func (k TokenSourceKind) IsValid() bool { return k <= TokenSourceEnv }

// String 返回令牌来源类别的规范小写名称。
func (k TokenSourceKind) String() string {
	switch k {
	case TokenSourceNone:
		return "none"
	case TokenSourceRef:
		return "token_ref"
	case TokenSourceFile:
		return "token_file"
	case TokenSourceEnv:
		return "token_env"
	default:
		return "invalid"
	}
}

// AuthSource 描述单层（config.yaml mcp 段或 CLI 选项）声明的 MCP HTTP Bearer 令牌来源；
// TokenRef / TokenFile / TokenEnv 三者严格互斥且全程零明文。
type AuthSource struct {
	TokenRef  algebraic.Option[secret.Ref]
	TokenFile algebraic.Option[string]
	TokenEnv  algebraic.Option[string]
}

// IsSet 报告当前层是否显式声明了任意一种 Bearer 令牌来源。
func (a AuthSource) IsSet() bool {
	return a.TokenRef.IsSome() || a.TokenFile.IsSome() || a.TokenEnv.IsSome()
}

// Validate 严格校验三类 Bearer 令牌来源的互斥性与字段合法性，失败关闭返回 ErrInvalidConfig。
func (a AuthSource) Validate() (TokenSourceKind, error) {
	count := 0
	if a.TokenRef.IsSome() {
		count++
	}
	if a.TokenFile.IsSome() {
		count++
	}
	if a.TokenEnv.IsSome() {
		count++
	}
	if count > 1 {
		return TokenSourceNone, i18n.EF(ErrInvalidConfig, i18n.KeyMCPTokenSourcesExclusive)
	}
	if ref, ok := a.TokenRef.Get(); ok {
		if !ref.IsValid() {
			return TokenSourceNone, invalidMCPField("token_ref")
		}
		return TokenSourceRef, nil
	}
	if rawFile, ok := a.TokenFile.Get(); ok {
		if !isSafeTokenFile(rawFile) {
			return TokenSourceNone, invalidMCPField("token_file")
		}
		return TokenSourceFile, nil
	}
	if rawEnv, ok := a.TokenEnv.Get(); ok {
		if !isSafeEnvVarName(rawEnv) {
			return TokenSourceNone, invalidMCPField("token_env")
		}
		return TokenSourceEnv, nil
	}
	return TokenSourceNone, nil
}

func (a AuthSource) normalized() AuthSource {
	out := a
	if f, ok := a.TokenFile.Get(); ok {
		out.TokenFile = algebraic.Some(strings.TrimSpace(f))
	}
	if e, ok := a.TokenEnv.Get(); ok {
		out.TokenEnv = algebraic.Some(strings.TrimSpace(e))
	}
	return out
}

// LaunchOptions 描述单层（config.yaml mcp 段或 CLI 命令行标志）声明的 MCP 启动覆盖项。
// 所有可覆写维度均采用 algebraic.Option 或显式 Set 标志，确保未指定的 CLI 默认值不会覆盖 config.yaml 配置。
type LaunchOptions struct {
	Transport               algebraic.Option[TransportKind]
	ListenAddr              algebraic.Option[string]
	PublicURL               algebraic.Option[string]
	TransferRoot            algebraic.Option[pathalg.LocalDir]
	ArtifactRoot            algebraic.Option[pathalg.LocalDir]
	AllowNonLoopbackHTTP    algebraic.Option[bool]
	HTTPAllowedOrigins      []string
	HTTPAllowedOriginsSet   bool
	HTTPAllowedHosts        []string
	HTTPAllowedHostsSet     bool
	HTTPReadHeaderTimeout   algebraic.Option[algebraic.Duration]
	HTTPShutdownTimeout     algebraic.Option[algebraic.Duration]
	MaxHTTPSessions         algebraic.Option[int]
	MaxTrackedHandles       algebraic.Option[int]
	MaxMessageBytes         algebraic.Option[int64]
	HTTPChunkSize           algebraic.Option[int64]
	MaxAuthConcurrency      algebraic.Option[int]
	PruneSupersededJournals algebraic.Option[bool]
	FailOnCorruptJournal    algebraic.Option[bool]
	Auth                    AuthSource
}

// ResolvedLaunchOptions 封装按「CLI 标志 > config.yaml mcp 段 > 安全默认值」合并并校验通过的最终 MCP 启动配置。
type ResolvedLaunchOptions struct {
	Transport               TransportKind
	ListenAddr              string
	PublicURL               string
	TransferRoot            algebraic.Option[pathalg.LocalDir]
	ArtifactRoot            algebraic.Option[pathalg.LocalDir]
	AllowNonLoopbackHTTP    bool
	HTTPAllowedOrigins      []string
	HTTPAllowedHosts        []string
	HTTPReadHeaderTimeout   algebraic.Option[algebraic.Duration]
	HTTPShutdownTimeout     algebraic.Option[algebraic.Duration]
	MaxHTTPSessions         int
	MaxTrackedHandles       int
	MaxMessageBytes         int64
	HTTPChunkSize           int64
	MaxAuthConcurrency      int
	PruneSupersededJournals bool
	FailOnCorruptJournal    bool
	AuthKind                TokenSourceKind
	Auth                    AuthSource
}

// ResolveLaunchOptions 独立校验 YAML 基线层与 CLI 覆写层，并按严格优先级「CLI > config.yaml mcp > 默认值」合并。
// 任意一层存在互斥令牌冲突、非法枚举、空路径、非法 URL 或非正数值均严格失败关闭。
func ResolveLaunchOptions(yamlBase, cliOverrides LaunchOptions) (ResolvedLaunchOptions, error) {
	yamlAuthKind, err := validateLaunchOptions(yamlBase)
	if err != nil {
		return ResolvedLaunchOptions{}, err
	}
	cliAuthKind, err := validateLaunchOptions(cliOverrides)
	if err != nil {
		return ResolvedLaunchOptions{}, err
	}
	out := ResolvedLaunchOptions{
		Transport:               pickOpt(cliOverrides.Transport, yamlBase.Transport, TransportStdio),
		ListenAddr:              strings.TrimSpace(pickOpt(cliOverrides.ListenAddr, yamlBase.ListenAddr, "")),
		PublicURL:               strings.TrimSpace(pickOpt(cliOverrides.PublicURL, yamlBase.PublicURL, "")),
		TransferRoot:            firstSome(cliOverrides.TransferRoot, yamlBase.TransferRoot),
		ArtifactRoot:            firstSome(cliOverrides.ArtifactRoot, yamlBase.ArtifactRoot),
		AllowNonLoopbackHTTP:    pickOpt(cliOverrides.AllowNonLoopbackHTTP, yamlBase.AllowNonLoopbackHTTP, false),
		HTTPAllowedOrigins:      pickSlice(cliOverrides.HTTPAllowedOrigins, cliOverrides.HTTPAllowedOriginsSet, yamlBase.HTTPAllowedOrigins, yamlBase.HTTPAllowedOriginsSet),
		HTTPAllowedHosts:        pickSlice(cliOverrides.HTTPAllowedHosts, cliOverrides.HTTPAllowedHostsSet, yamlBase.HTTPAllowedHosts, yamlBase.HTTPAllowedHostsSet),
		HTTPReadHeaderTimeout:   firstSome(cliOverrides.HTTPReadHeaderTimeout, yamlBase.HTTPReadHeaderTimeout),
		HTTPShutdownTimeout:     firstSome(cliOverrides.HTTPShutdownTimeout, yamlBase.HTTPShutdownTimeout),
		MaxHTTPSessions:         pickOpt(cliOverrides.MaxHTTPSessions, yamlBase.MaxHTTPSessions, 0),
		MaxTrackedHandles:       pickOpt(cliOverrides.MaxTrackedHandles, yamlBase.MaxTrackedHandles, 0),
		MaxMessageBytes:         pickOpt(cliOverrides.MaxMessageBytes, yamlBase.MaxMessageBytes, 0),
		HTTPChunkSize:           pickOpt(cliOverrides.HTTPChunkSize, yamlBase.HTTPChunkSize, 0),
		MaxAuthConcurrency:      pickOpt(cliOverrides.MaxAuthConcurrency, yamlBase.MaxAuthConcurrency, 0),
		PruneSupersededJournals: pickOpt(cliOverrides.PruneSupersededJournals, yamlBase.PruneSupersededJournals, false),
		FailOnCorruptJournal:    pickOpt(cliOverrides.FailOnCorruptJournal, yamlBase.FailOnCorruptJournal, false),
		AuthKind:                yamlAuthKind,
		Auth:                    yamlBase.Auth.normalized(),
	}
	if cliOverrides.Auth.IsSet() {
		out.AuthKind = cliAuthKind
		out.Auth = cliOverrides.Auth.normalized()
	}
	if out.Transport == TransportHTTP && out.ListenAddr == "" {
		out.ListenAddr = DefaultHTTPListenAddr
	}
	return out, nil
}

// ApplyToServerConfig 将合并后的启动选项投影至 engine.MCPConfig（保留 base 中已设置的 ServerName、ServerVersion、TokenVerifier 等字段）。
func (r ResolvedLaunchOptions) ApplyToServerConfig(base engine.MCPConfig) engine.MCPConfig {
	out := base
	if r.TransferRoot.IsSome() {
		out.TransferRoot = r.TransferRoot
	}
	if r.ArtifactRoot.IsSome() {
		out.ArtifactRoot = r.ArtifactRoot
	}
	if r.PublicURL != "" {
		out.PublicURL = r.PublicURL
	}
	out.AllowNonLoopbackHTTP = r.AllowNonLoopbackHTTP
	out.HTTPAllowedOrigins = slices.Clone(r.HTTPAllowedOrigins)
	out.HTTPAllowedHosts = slices.Clone(r.HTTPAllowedHosts)
	if r.HTTPReadHeaderTimeout.IsSome() {
		out.HTTPReadHeaderTimeout = r.HTTPReadHeaderTimeout
	}
	if r.HTTPShutdownTimeout.IsSome() {
		out.HTTPShutdownTimeout = r.HTTPShutdownTimeout
	}
	if r.MaxHTTPSessions > 0 {
		out.MaxHTTPSessions = r.MaxHTTPSessions
	}
	if r.MaxTrackedHandles > 0 {
		out.MaxTrackedHandles = r.MaxTrackedHandles
	}
	if r.MaxMessageBytes > 0 {
		out.MaxMessageBytes = r.MaxMessageBytes
	}
	if r.HTTPChunkSize > 0 {
		out.HTTPChunkSize = r.HTTPChunkSize
	}
	if r.MaxAuthConcurrency > 0 {
		out.MaxAuthConcurrency = r.MaxAuthConcurrency
	}
	out.PruneSupersededJournals = r.PruneSupersededJournals
	out.FailOnCorruptJournal = r.FailOnCorruptJournal
	return out
}

func validateLaunchOptions(o LaunchOptions) (TokenSourceKind, error) {
	if err := validateLaunchEndpoints(o); err != nil {
		return TokenSourceNone, err
	}
	if err := validateLaunchLimits(o); err != nil {
		return TokenSourceNone, err
	}
	return o.Auth.Validate()
}

func validateLaunchEndpoints(o LaunchOptions) error {
	if tr, ok := o.Transport.Get(); ok && !tr.IsValid() {
		return i18n.EF(ErrInvalidTransport, i18n.KeyMCPInvalidTransportValue, i18n.Str("value", tr.String()))
	}
	if addr, ok := o.ListenAddr.Get(); ok && strings.TrimSpace(addr) == "" {
		return invalidMCPField("listen_addr")
	}
	if rawURL, ok := o.PublicURL.Get(); ok {
		if err := validatePublicURL(rawURL); err != nil {
			return err
		}
	}
	if dir, ok := o.TransferRoot.Get(); ok && !dir.IsValid() {
		return invalidMCPField("transfer_root")
	}
	if dir, ok := o.ArtifactRoot.Get(); ok && !dir.IsValid() {
		return invalidMCPField("artifact_root")
	}
	return nil
}

func validateLaunchLimits(o LaunchOptions) error {
	if d, ok := o.HTTPReadHeaderTimeout.Get(); ok && !d.IsPositive() {
		return invalidMCPField("header_timeout")
	}
	if d, ok := o.HTTPShutdownTimeout.Get(); ok && !d.IsPositive() {
		return invalidMCPField("shutdown_timeout")
	}
	if v, ok := o.MaxHTTPSessions.Get(); ok && v <= 0 {
		return invalidMCPField("max_sessions")
	}
	if v, ok := o.MaxTrackedHandles.Get(); ok && v <= 0 {
		return invalidMCPField("max_tracked_handles")
	}
	if v, ok := o.MaxMessageBytes.Get(); ok && v <= 0 {
		return invalidMCPField("max_message_bytes")
	}
	if v, ok := o.HTTPChunkSize.Get(); ok && v <= 0 {
		return invalidMCPField("http_chunk_size")
	}
	if v, ok := o.MaxAuthConcurrency.Get(); ok && v <= 0 {
		return invalidMCPField("max_auth_concurrency")
	}
	return nil
}

func invalidMCPField(field string) error {
	return i18n.EF(ErrInvalidConfig, i18n.KeyMCPInvalidField, i18n.Str("field", field))
}

func validatePublicURL(raw string) error {
	if hasControlChar(raw) {
		return invalidMCPField("public_url")
	}
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return invalidMCPField("public_url")
	}
	u, err := url.Parse(trimmed)
	if err != nil || u.Host == "" || u.User != nil || (u.Scheme != "http" && u.Scheme != "https") {
		return invalidMCPField("public_url")
	}
	return nil
}

func isSafeTokenFile(raw string) bool {
	if hasControlChar(raw) {
		return false
	}
	return strings.TrimSpace(raw) != ""
}

func isSafeEnvVarName(raw string) bool {
	if hasControlChar(raw) {
		return false
	}
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return false
	}
	for _, r := range trimmed {
		if r == '=' || unicode.IsSpace(r) {
			return false
		}
	}
	return true
}

func hasControlChar(s string) bool {
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return true
		}
	}
	return false
}

func firstSome[T any](primary, fallback algebraic.Option[T]) algebraic.Option[T] {
	if primary.IsSome() {
		return primary
	}
	return fallback
}

func pickOpt[T any](primary, fallback algebraic.Option[T], def T) T {
	if v, ok := primary.Get(); ok {
		return v
	}
	if v, ok := fallback.Get(); ok {
		return v
	}
	return def
}

func pickSlice(cliVals []string, cliSet bool, yamlVals []string, yamlSet bool) []string {
	if cliSet || len(cliVals) > 0 {
		return slices.Clone(cliVals)
	}
	if yamlSet || len(yamlVals) > 0 {
		return slices.Clone(yamlVals)
	}
	return nil
}
