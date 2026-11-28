package yamlcodec

import (
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/fsm"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/internal/i18n"
)

const (
	mcpMaxAllowedMessageBytes    int64 = 32 << 20
	mcpMinHTTPChunkSize          int64 = 4 << 10
	mcpMaxAllowedAuthConcurrency int   = 4096
)

// MCPConfigDTO 与 MCPAuthDTO 定义 YAML vNext version: 2 顶层持久化 mcp 配置段的强判别式 DTO：
//   - 完整覆盖 engine.MCPConfig 全部沙箱、监听、反代 public_url、限流与超时字段（全部时长使用 *algebraic.Duration）；
//   - mcp.auth 仅允许 token_ref / token_file / token_env 三种严格互斥来源，严禁明文 token 字段（KnownFields(true) 失败关闭）。
type (
	//xops:dto
	MCPAuthDTO struct {
		TokenRef  *SecretRefDTO `yaml:"token_ref,omitempty"`
		TokenFile string        `yaml:"token_file,omitempty"`
		TokenEnv  string        `yaml:"token_env,omitempty"`
	}
	//xops:dto
	MCPConfigDTO struct {
		Transport               string              `yaml:"transport,omitempty"`
		Listen                  string              `yaml:"listen,omitempty"`
		PublicURL               string              `yaml:"public_url,omitempty"`
		TransferRoot            string              `yaml:"transfer_root,omitempty"`
		ArtifactRoot            string              `yaml:"artifact_root,omitempty"`
		AllowNonLoopback        *bool               `yaml:"allow_non_loopback,omitempty"`
		AllowedOrigins          []string            `yaml:"allowed_origins,omitempty"`
		AllowedHosts            []string            `yaml:"allowed_hosts,omitempty"`
		HeaderTimeout           *algebraic.Duration `yaml:"header_timeout,omitempty"`
		ShutdownTimeout         *algebraic.Duration `yaml:"shutdown_timeout,omitempty"`
		MaxSessions             *int                `yaml:"max_sessions,omitempty"`
		MaxTrackedHandles       *int                `yaml:"max_tracked_handles,omitempty"`
		MaxAuthConcurrency      *int                `yaml:"max_auth_concurrency,omitempty"`
		MaxMessageBytes         *int64              `yaml:"max_message_bytes,omitempty"`
		HTTPChunkSize           *int64              `yaml:"http_chunk_size,omitempty"`
		PruneSupersededJournals *bool               `yaml:"prune_superseded_journals,omitempty"`
		FailOnCorruptJournal    *bool               `yaml:"fail_on_corrupt_journal,omitempty"`
		Auth                    *MCPAuthDTO         `yaml:"auth,omitempty"`
	}
)

func validateMCPConfigDTO(m *MCPConfigDTO) error {
	if m == nil {
		return nil
	}
	if err := validateMCPTransportAndEndpoints(m); err != nil {
		return err
	}
	if err := validateMCPBoundsAndTimeouts(m); err != nil {
		return err
	}
	return validateMCPAuthDTO(m.Auth)
}

func validateMCPTransportAndEndpoints(m *MCPConfigDTO) error {
	if !isEmptyOrIn(m.Transport, "stdio", "http", "streamable-http", "streamable_http") || hasForbiddenControl(m.Transport) {
		return i18n.E(i18n.KeyHostYAMLInvalidFieldValue, i18n.Str("field", "mcp.transport"), i18n.BoundStr("value", m.Transport))
	}
	if err := validateMCPListenAddr(m.Listen); err != nil {
		return err
	}
	if err := validateMCPPublicURL(m.PublicURL); err != nil {
		return err
	}
	if err := validateMCPOptionalPath("mcp.transfer_root", m.TransferRoot); err != nil {
		return err
	}
	if err := validateMCPOptionalPath("mcp.artifact_root", m.ArtifactRoot); err != nil {
		return err
	}
	if err := validateMCPStringList("mcp.allowed_origins", m.AllowedOrigins); err != nil {
		return err
	}
	return validateMCPStringList("mcp.allowed_hosts", m.AllowedHosts)
}

func validateMCPBoundsAndTimeouts(m *MCPConfigDTO) error {
	if err := validatePositiveDurationPtr("mcp.header_timeout", m.HeaderTimeout); err != nil {
		return err
	}
	if err := validatePositiveDurationPtr("mcp.shutdown_timeout", m.ShutdownTimeout); err != nil {
		return err
	}
	if m.MaxSessions != nil && *m.MaxSessions <= 0 {
		return i18n.E(i18n.KeyHostInvalidField, i18n.Str("field", "mcp.max_sessions"))
	}
	if m.MaxTrackedHandles != nil && *m.MaxTrackedHandles <= 0 {
		return i18n.E(i18n.KeyHostInvalidField, i18n.Str("field", "mcp.max_tracked_handles"))
	}
	if m.MaxAuthConcurrency != nil && (*m.MaxAuthConcurrency <= 0 || *m.MaxAuthConcurrency > mcpMaxAllowedAuthConcurrency) {
		return i18n.E(i18n.KeyHostLimitOutOfRange, i18n.Str("field", "mcp.max_auth_concurrency"), i18n.Int("value", *m.MaxAuthConcurrency), i18n.Int("max", mcpMaxAllowedAuthConcurrency))
	}
	if m.MaxMessageBytes != nil && (*m.MaxMessageBytes <= 0 || *m.MaxMessageBytes > mcpMaxAllowedMessageBytes) {
		return i18n.E(i18n.KeyHostLimitOutOfRange, i18n.Str("field", "mcp.max_message_bytes"), i18n.Int64("value", *m.MaxMessageBytes), i18n.Int64("max", mcpMaxAllowedMessageBytes))
	}
	if m.HTTPChunkSize != nil && (*m.HTTPChunkSize < mcpMinHTTPChunkSize || uint64(*m.HTTPChunkSize) > fsm.MaxTransferChunkBytes) {
		return i18n.E(i18n.KeyHostInvalidField, i18n.Str("field", "mcp.http_chunk_size"))
	}
	return nil
}

func validateMCPAuthDTO(auth *MCPAuthDTO) error {
	if auth == nil {
		return nil
	}
	count := 0
	if auth.TokenRef != nil {
		count++
	}
	if auth.TokenFile != "" {
		count++
	}
	if auth.TokenEnv != "" {
		count++
	}
	if count != 1 {
		return i18n.E(i18n.KeyHostYAMLInvalidFieldCombo, i18n.Str("kind", "mcp.auth"))
	}
	if auth.TokenRef != nil {
		if _, err := decodeSecretRefDTO(auth.TokenRef); err != nil {
			return i18n.Wrap(err, i18n.KeyHostInvalidField, i18n.Str("field", "mcp.auth.token_ref"))
		}
		return nil
	}
	if auth.TokenFile != "" {
		return validateMCPOptionalPath("mcp.auth.token_file", auth.TokenFile)
	}
	if !isValidEnvVarName(auth.TokenEnv) {
		return i18n.E(i18n.KeyHostYAMLInvalidFieldValue, i18n.Str("field", "mcp.auth.token_env"), i18n.BoundStr("value", auth.TokenEnv))
	}
	return nil
}

func validatePositiveDurationPtr(field string, d *algebraic.Duration) error {
	if d != nil && !d.IsPositive() {
		return i18n.E(i18n.KeyHostDurationMustBePositive, i18n.BoundStr("field", field))
	}
	return nil
}

func validateMCPOptionalPath(field, raw string) error {
	if raw == "" {
		return nil
	}
	if strings.TrimSpace(raw) == "" || hasForbiddenControl(raw) {
		return i18n.E(i18n.KeyHostYAMLInvalidFieldValue, i18n.Str("field", field), i18n.BoundStr("value", raw))
	}
	return nil
}

func validateMCPStringList(field string, items []string) error {
	for _, it := range items {
		if strings.TrimSpace(it) == "" || hasForbiddenControl(it) {
			return i18n.E(i18n.KeyHostYAMLInvalidFieldValue, i18n.Str("field", field), i18n.BoundStr("value", it))
		}
	}
	return nil
}

func validateMCPListenAddr(raw string) error {
	if raw == "" {
		return nil
	}
	t := strings.TrimSpace(raw)
	if t == "" || hasForbiddenControl(raw) {
		return i18n.E(i18n.KeyHostYAMLInvalidFieldValue, i18n.Str("field", "mcp.listen"), i18n.BoundStr("value", raw))
	}
	idx := strings.LastIndexByte(t, ':')
	if idx < 0 || !isValidTCPPortString(t[idx+1:], true) {
		return i18n.E(i18n.KeyHostYAMLInvalidFieldValue, i18n.Str("field", "mcp.listen"), i18n.BoundStr("value", raw))
	}
	host := t[:idx]
	if host == "" {
		return nil
	}
	return validateAuthorityHost(host, "mcp.listen", raw)
}

// validateMCPPublicURL 与 core/internal/mcpruntime.parseCanonicalPublicURL 对齐校验：
// 仅允许显式 http:// 或 https:// 规范 origin（可选根路径 "/"），禁止凭据、子路径、查询串、片段、通配符与控制字符。
func validateMCPPublicURL(raw string) error {
	if raw == "" {
		return nil
	}
	if strings.ContainsAny(raw, "*\\ \t\r\n?#@") || hasForbiddenControl(raw) {
		return i18n.E(i18n.KeyHostYAMLInvalidFieldValue, i18n.Str("field", "mcp.public_url"), i18n.BoundStr("value", raw))
	}
	authority, ok := stripHTTPOriginScheme(raw)
	if !ok {
		return i18n.E(i18n.KeyHostYAMLInvalidFieldValue, i18n.Str("field", "mcp.public_url"), i18n.BoundStr("value", raw))
	}
	authority = strings.TrimSuffix(authority, "/")
	if authority == "" || strings.ContainsRune(authority, '/') || strings.HasSuffix(authority, ":") {
		return i18n.E(i18n.KeyHostYAMLInvalidFieldValue, i18n.Str("field", "mcp.public_url"), i18n.BoundStr("value", raw))
	}
	host, port, validSplit := splitAuthorityHostPort(authority)
	if !validSplit || (port != "" && !isValidTCPPortString(port, false)) {
		return i18n.E(i18n.KeyHostYAMLInvalidFieldValue, i18n.Str("field", "mcp.public_url"), i18n.BoundStr("value", raw))
	}
	return validateAuthorityHost(host, "mcp.public_url", raw)
}

func stripHTTPOriginScheme(raw string) (string, bool) {
	low := strings.ToLower(raw)
	switch {
	case strings.HasPrefix(low, "http://"):
		return raw[len("http://"):], true
	case strings.HasPrefix(low, "https://"):
		return raw[len("https://"):], true
	default:
		return "", false
	}
}

func splitAuthorityHostPort(authority string) (host, port string, ok bool) {
	if strings.HasPrefix(authority, "[") {
		end := strings.IndexByte(authority, ']')
		if end <= 1 {
			return "", "", false
		}
		host = authority[:end+1]
		rest := authority[end+1:]
		if rest == "" {
			return host, "", true
		}
		if !strings.HasPrefix(rest, ":") {
			return "", "", false
		}
		return host, rest[1:], true
	}
	if h, p, hasColon := strings.Cut(authority, ":"); hasColon {
		if strings.ContainsRune(p, ':') {
			return "", "", false
		}
		return h, p, true
	}
	return authority, "", true
}

func validateAuthorityHost(host, field, raw string) error {
	if host == "" {
		return i18n.E(i18n.KeyHostYAMLInvalidFieldValue, i18n.Str("field", field), i18n.BoundStr("value", raw))
	}
	if strings.HasPrefix(host, "[") {
		if !strings.HasSuffix(host, "]") {
			return i18n.E(i18n.KeyHostYAMLInvalidFieldValue, i18n.Str("field", field), i18n.BoundStr("value", raw))
		}
		ch, err := netaddr.ParseCanonicalHost(host)
		if err != nil || !ch.IsIPv6() {
			return i18n.E(i18n.KeyHostYAMLInvalidFieldValue, i18n.Str("field", field), i18n.BoundStr("value", raw))
		}
		return nil
	}
	if strings.ContainsAny(host, ":[]") {
		return i18n.E(i18n.KeyHostYAMLInvalidFieldValue, i18n.Str("field", field), i18n.BoundStr("value", raw))
	}
	if _, err := netaddr.ParseCanonicalHost(host); err != nil {
		return i18n.E(i18n.KeyHostYAMLInvalidFieldValue, i18n.Str("field", field), i18n.BoundStr("value", raw))
	}
	return nil
}

func isValidTCPPortString(raw string, allowZero bool) bool {
	if len(raw) == 0 || len(raw) > 5 {
		return false
	}
	n := 0
	for i := range len(raw) {
		if raw[i] < '0' || raw[i] > '9' {
			return false
		}
		n = n*10 + int(raw[i]-'0')
	}
	minPort := 1
	if allowZero {
		minPort = 0
	}
	return n >= minPort && n <= 65535
}
