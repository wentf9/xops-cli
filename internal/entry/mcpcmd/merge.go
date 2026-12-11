package mcpcmd

import (
	"slices"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/i18n"
)

const DefaultHTTPListenAddr = "127.0.0.1:8080"

//xops:opaque
type TokenSourceKind uint8

const (
	TokenSourceNone TokenSourceKind = iota
	TokenSourceRef
	TokenSourceFile
	TokenSourceEnv
)

func (k TokenSourceKind) IsValid() bool { return k <= TokenSourceEnv }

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

type AuthSource struct {
	TokenRef  algebraic.Option[secret.Ref]
	TokenFile algebraic.Option[string]
	TokenEnv  algebraic.Option[string]
}

func (a AuthSource) IsSet() bool {
	return a.TokenRef.IsSome() || a.TokenFile.IsSome() || a.TokenEnv.IsSome()
}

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
	return out
}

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
	EnabledTools            []string
	EnabledToolsSet         bool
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

type ResolvedLaunchOptions struct {
	Transport               TransportKind
	ListenAddr              string
	PublicURL               string
	TransferRoot            algebraic.Option[pathalg.LocalDir]
	ArtifactRoot            algebraic.Option[pathalg.LocalDir]
	AllowNonLoopbackHTTP    bool
	HTTPAllowedOrigins      []string
	HTTPAllowedHosts        []string
	EnabledTools            []string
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

func ResolveLaunchOptions(yamlBase, cliOverrides LaunchOptions) (ResolvedLaunchOptions, error) {
	yamlAuthKind, err := validateLaunchOptions(yamlBase)
	if err != nil {
		return ResolvedLaunchOptions{}, err
	}
	cliAuthKind, err := validateLaunchOptions(cliOverrides)
	if err != nil {
		return ResolvedLaunchOptions{}, err
	}
	enabledTools, err := resolveLaunchEnabledTools(yamlBase, cliOverrides)
	if err != nil {
		return ResolvedLaunchOptions{}, err
	}
	out := ResolvedLaunchOptions{
		Transport:               pickOpt(cliOverrides.Transport, yamlBase.Transport, TransportStdio),
		ListenAddr:              pickOpt(cliOverrides.ListenAddr, yamlBase.ListenAddr, ""),
		PublicURL:               pickOpt(cliOverrides.PublicURL, yamlBase.PublicURL, ""),
		TransferRoot:            firstSome(cliOverrides.TransferRoot, yamlBase.TransferRoot),
		ArtifactRoot:            firstSome(cliOverrides.ArtifactRoot, yamlBase.ArtifactRoot),
		AllowNonLoopbackHTTP:    pickOpt(cliOverrides.AllowNonLoopbackHTTP, yamlBase.AllowNonLoopbackHTTP, false),
		HTTPAllowedOrigins:      pickSlice(cliOverrides.HTTPAllowedOrigins, cliOverrides.HTTPAllowedOriginsSet, yamlBase.HTTPAllowedOrigins, yamlBase.HTTPAllowedOriginsSet),
		HTTPAllowedHosts:        pickSlice(cliOverrides.HTTPAllowedHosts, cliOverrides.HTTPAllowedHostsSet, yamlBase.HTTPAllowedHosts, yamlBase.HTTPAllowedHostsSet),
		EnabledTools:            enabledTools,
		HTTPReadHeaderTimeout:   firstSome(cliOverrides.HTTPReadHeaderTimeout, yamlBase.HTTPReadHeaderTimeout),
		HTTPShutdownTimeout:     firstSome(cliOverrides.HTTPShutdownTimeout, yamlBase.HTTPShutdownTimeout),
		MaxHTTPSessions:         pickOpt(cliOverrides.MaxHTTPSessions, yamlBase.MaxHTTPSessions, 0),
		MaxTrackedHandles:       pickOpt(cliOverrides.MaxTrackedHandles, yamlBase.MaxTrackedHandles, 0),
		MaxMessageBytes:         pickOpt(cliOverrides.MaxMessageBytes, yamlBase.MaxMessageBytes, 0),
		HTTPChunkSize:           pickOpt(cliOverrides.HTTPChunkSize, yamlBase.HTTPChunkSize, 0),
		MaxAuthConcurrency:      pickOpt(cliOverrides.MaxAuthConcurrency, yamlBase.MaxAuthConcurrency, 0),
		PruneSupersededJournals: pickOpt(cliOverrides.PruneSupersededJournals, yamlBase.PruneSupersededJournals, true),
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
	if r.EnabledTools != nil {
		out.EnabledTools = slices.Clone(r.EnabledTools)
	}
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
	if addr, ok := o.ListenAddr.Get(); ok {
		if err := validateListenAddr(addr); err != nil {
			return err
		}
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
	if err := validateStrictTextList("allowed_origins", o.HTTPAllowedOrigins); err != nil {
		return err
	}
	if err := validateStrictTextList("allowed_hosts", o.HTTPAllowedHosts); err != nil {
		return err
	}
	return validateLaunchEnabledTools(o.EnabledTools, o.EnabledToolsSet)
}

func validateLaunchEnabledTools(items []string, set bool) error {
	if !set && items == nil {
		return nil
	}
	raw := items
	if raw == nil {
		raw = []string{}
	}
	if _, err := engine.ResolveMCPEnabledTools(raw); err != nil {
		return invalidMCPField("enabled_tools")
	}
	return nil
}

func resolveLaunchEnabledTools(yamlBase, cliOverrides LaunchOptions) ([]string, error) {
	raw := pickSlice(cliOverrides.EnabledTools, cliOverrides.EnabledToolsSet, yamlBase.EnabledTools, yamlBase.EnabledToolsSet)
	if raw == nil {
		return engine.MCPDefaultCoreToolNames(), nil
	}
	resolved, err := engine.ResolveMCPEnabledTools(raw)
	if err != nil {
		return nil, invalidMCPField("enabled_tools")
	}
	return resolved, nil
}

func validateStrictTextList(field string, items []string) error {
	for _, item := range items {
		if security.HasForbiddenStrictText(item) || strings.TrimSpace(item) == "" {
			return invalidMCPField(field)
		}
	}
	return nil
}

func validateLaunchLimits(o LaunchOptions) error {
	if err := validateLaunchTimeouts(o); err != nil {
		return err
	}
	return validateLaunchBounds(o)
}

func validateLaunchTimeouts(o LaunchOptions) error {
	if d, ok := o.HTTPReadHeaderTimeout.Get(); ok && !d.IsPositive() {
		return invalidMCPField("header_timeout")
	}
	if d, ok := o.HTTPShutdownTimeout.Get(); ok && !d.IsPositive() {
		return invalidMCPField("shutdown_timeout")
	}
	return nil
}

func validateLaunchBounds(o LaunchOptions) error {
	if v, ok := o.MaxHTTPSessions.Get(); ok && v <= 0 {
		return invalidMCPField("max_sessions")
	}
	if v, ok := o.MaxTrackedHandles.Get(); ok && v <= 0 {
		return invalidMCPField("max_tracked_handles")
	}
	if v, ok := o.MaxMessageBytes.Get(); ok && (v <= 0 || v > engine.MCPMaxMessageBytes) {
		return invalidMCPField("max_message_bytes")
	}
	if v, ok := o.HTTPChunkSize.Get(); ok && (v < engine.MCPMinHTTPChunkSize || v > engine.MCPMaxHTTPChunkSize) {
		return invalidMCPField("http_chunk_size")
	}
	if v, ok := o.MaxAuthConcurrency.Get(); ok && (v <= 0 || v > engine.MCPMaxAuthConcurrency) {
		return invalidMCPField("max_auth_concurrency")
	}
	return nil
}

func invalidMCPField(field string) error {
	return i18n.EF(ErrInvalidConfig, i18n.KeyMCPInvalidField, i18n.Str("field", field))
}

func validateListenAddr(raw string) error {
	if raw == "" || security.HasForbiddenStrictText(raw) {
		return invalidMCPField("listen_addr")
	}
	if err := netaddr.ValidateListenAddr(raw); err != nil {
		return invalidMCPField("listen_addr")
	}
	return nil
}

func validatePublicURL(raw string) error {
	if raw == "" || security.HasForbiddenStrictText(raw) {
		return invalidMCPField("public_url")
	}
	if err := netaddr.ValidateHTTPOriginURL(raw); err != nil {
		return invalidMCPField("public_url")
	}
	return nil
}

func isSafeTokenFile(raw string) bool {
	return !security.HasForbiddenStrictText(raw) && strings.TrimSpace(raw) != ""
}

func isSafeEnvVarName(raw string) bool {
	return !security.HasForbiddenStrictText(raw) && security.IsValidEnvVarName(raw)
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
