package yamlcodec

import (
	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/i18n"
)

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
		EnabledTools            []string            `yaml:"enabled_tools,omitempty"`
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
	if err := validateListenAddr("mcp.listen", m.Listen); err != nil {
		return err
	}
	if err := validateHTTPOriginURL("mcp.public_url", m.PublicURL); err != nil {
		return err
	}
	if err := validateOptionalNonBlankText("mcp.transfer_root", m.TransferRoot); err != nil {
		return err
	}
	if err := validateOptionalNonBlankText("mcp.artifact_root", m.ArtifactRoot); err != nil {
		return err
	}
	if err := validateNonBlankTextList("mcp.allowed_origins", m.AllowedOrigins); err != nil {
		return err
	}
	if err := validateNonBlankTextList("mcp.allowed_hosts", m.AllowedHosts); err != nil {
		return err
	}
	return validateMCPEnabledTools(m.EnabledTools)
}

func validateMCPEnabledTools(items []string) error {
	if items == nil {
		return nil
	}
	if len(items) == 0 {
		return i18n.E(i18n.KeyHostInvalidField, i18n.Str("field", "mcp.enabled_tools"))
	}
	for _, item := range items {
		if hasForbiddenControl(item) || !isIn(
			item,
			"core", "all",
			"nodes", "terminal_exec", "terminal_session", "file", "transfer", "tunnel", "gui",
		) {
			return i18n.E(i18n.KeyHostYAMLInvalidFieldValue, i18n.Str("field", "mcp.enabled_tools"), i18n.BoundStr("value", item))
		}
	}
	return nil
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
	if m.MaxAuthConcurrency != nil && (*m.MaxAuthConcurrency <= 0 || *m.MaxAuthConcurrency > ports.MCPMaxAuthConcurrency) {
		return i18n.E(i18n.KeyHostLimitOutOfRange, i18n.Str("field", "mcp.max_auth_concurrency"), i18n.Int("value", *m.MaxAuthConcurrency), i18n.Int("max", ports.MCPMaxAuthConcurrency))
	}
	if m.MaxMessageBytes != nil && (*m.MaxMessageBytes <= 0 || *m.MaxMessageBytes > ports.MCPMaxMessageBytes) {
		return i18n.E(i18n.KeyHostLimitOutOfRange, i18n.Str("field", "mcp.max_message_bytes"), i18n.Int64("value", *m.MaxMessageBytes), i18n.Int64("max", ports.MCPMaxMessageBytes))
	}
	if m.HTTPChunkSize != nil && (*m.HTTPChunkSize < ports.MCPMinHTTPChunkSize || *m.HTTPChunkSize > ports.MCPMaxHTTPChunkSize) {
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
		return validateOptionalNonBlankText("mcp.auth.token_file", auth.TokenFile)
	}
	if !isValidEnvVarName(auth.TokenEnv) {
		return i18n.E(i18n.KeyHostYAMLInvalidFieldValue, i18n.Str("field", "mcp.auth.token_env"), i18n.BoundStr("value", auth.TokenEnv))
	}
	return nil
}
