package main

import (
	"context"
	"path/filepath"
	"slices"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/entry/cli"
	"github.com/wentf9/xops-cli/internal/entry/mcpcmd"
	"github.com/wentf9/xops-cli/internal/host/pathwire"
	"github.com/wentf9/xops-cli/internal/host/store"
	"github.com/wentf9/xops-cli/internal/host/sys"
	"github.com/wentf9/xops-cli/internal/i18n"
)

const (
	defaultMCPTransferDirName = pathwire.DefaultMCPTransferDirName
	defaultMCPArtifactDirName = pathwire.DefaultMCPArtifactDirName
)

type mcpLaunchRuntime struct {
	Env           ports.EnvPort
	Entropy       ports.Entropy
	ScopedFS      ports.ScopedRootFS
	VaultRouter   ports.SecretVault
	VaultKeyFiles []string
	SSHKeyFiles   []string
	MCPDoc        *store.MCPConfigDTO
	HomeDir       pathalg.LocalDir
	StateDir      pathalg.LocalDir
	WorkDir       algebraic.Option[pathalg.LocalDir]
}

type preparedMCPLaunch struct {
	ServerCfg   engine.MCPConfig
	Transport   mcpcmd.TransportKind
	ListenAddr  string
	ShutTimeout algebraic.Option[algebraic.Duration]
	Verifier    *secret.Verifier
}

func prepareMCPLaunch(
	rt *wiredRuntime,
	req cli.MCPStartRequest,
	buildInfo cli.BuildInfo,
) (preparedMCPLaunch, error) {
	var workDirOpt algebraic.Option[pathalg.LocalDir]
	if wd, wdErr := resolveWorkDir(); wdErr == nil && wd.IsValid() && wd.IsAbs() {
		workDirOpt = algebraic.Some(wd)
	}
	return prepareMCPLaunchWithRuntime(mcpLaunchRuntime{
		Env:           rt.engineCfg.Runtime.Env,
		Entropy:       rt.engineCfg.Runtime.Entropy,
		ScopedFS:      rt.engineCfg.Runtime.ScopedFS,
		VaultRouter:   rt.vaultRouter,
		VaultKeyFiles: rt.vaultKeyFiles,
		SSHKeyFiles:   rt.sshKeyFiles,
		MCPDoc:        rt.mcpDoc,
		HomeDir:       rt.homeDir,
		StateDir:      rt.stateDir,
		WorkDir:       workDirOpt,
	}, req, buildInfo)
}

func prepareMCPLaunchWithRuntime(
	rt mcpLaunchRuntime,
	req cli.MCPStartRequest,
	buildInfo cli.BuildInfo,
) (preparedMCPLaunch, error) {
	yamlBase, err := mcpDTOToLaunchOptions(rt.MCPDoc, rt.StateDir, rt.HomeDir)
	if err != nil {
		return preparedMCPLaunch{}, err
	}
	overrides, err := resolveCLIMCPOverrideRoots(req, rt.WorkDir, rt.HomeDir)
	if err != nil {
		return preparedMCPLaunch{}, err
	}
	resolved, err := mcpcmd.ResolveLaunchOptions(yamlBase, overrides)
	if err != nil {
		return preparedMCPLaunch{}, err
	}
	if err := applyDefaultMCPSandboxRoots(&resolved, rt.StateDir); err != nil {
		return preparedMCPLaunch{}, err
	}
	var tf resolvedTokenFile
	if resolved.AuthKind == mcpcmd.TokenSourceFile {
		rawTF, _ := resolved.Auth.TokenFile.Get()
		tf, err = resolveMCPTokenFile(rawTF, req.Overrides.Auth.IsSet(), rt.StateDir, rt.HomeDir)
		if err != nil {
			return preparedMCPLaunch{}, err
		}
	}
	if err := validateMCPSandboxExclusionWithSSHKeys(rt.VaultKeyFiles, rt.SSHKeyFiles, tf.FullPath, resolved.TransferRoot, resolved.ArtifactRoot); err != nil {
		return preparedMCPLaunch{}, err
	}
	var tokenVerifier func(ctx context.Context, token []byte) (bool, error)
	var verifier *secret.Verifier
	if resolved.Transport == mcpcmd.TransportHTTP && resolved.AuthKind != mcpcmd.TokenSourceNone {
		tokenVerifier, verifier, err = buildMCPTokenVerifier(rt, resolved, tf)
		if err != nil {
			return preparedMCPLaunch{}, err
		}
	}
	baseCfg := engine.MCPConfig{
		ServerName:    "xops-mcp",
		ServerVersion: buildInfo.Normalized().Version,
		TokenVerifier: tokenVerifier,
	}
	return preparedMCPLaunch{
		ServerCfg:   resolved.ApplyToServerConfig(baseCfg),
		Transport:   resolved.Transport,
		ListenAddr:  resolved.ListenAddr,
		ShutTimeout: resolved.HTTPShutdownTimeout,
		Verifier:    verifier,
	}, nil
}

func resolveCLIMCPOverrideRoots(
	req cli.MCPStartRequest,
	workDirOpt algebraic.Option[pathalg.LocalDir],
	homeDir pathalg.LocalDir,
) (mcpcmd.LaunchOptions, error) {
	overrides := req.Overrides
	tr, err := resolveCLIMCPRootDir(req.TransferRootRaw, overrides.TransferRoot, workDirOpt, homeDir, i18n.KeyCmdTargetMCPTransferRoot)
	if err != nil {
		return mcpcmd.LaunchOptions{}, err
	}
	ar, err := resolveCLIMCPRootDir(req.ArtifactRootRaw, overrides.ArtifactRoot, workDirOpt, homeDir, i18n.KeyCmdTargetMCPArtifactRoot)
	if err != nil {
		return mcpcmd.LaunchOptions{}, err
	}
	overrides.TransferRoot = tr
	overrides.ArtifactRoot = ar
	return overrides, nil
}

func resolveCLIMCPRootDir(
	rawOpt algebraic.Option[string],
	dirOpt algebraic.Option[pathalg.LocalDir],
	workDirOpt algebraic.Option[pathalg.LocalDir],
	homeDir pathalg.LocalDir,
	targetKey domi18n.MessageID,
) (algebraic.Option[pathalg.LocalDir], error) {
	raw, hasRaw := rawOpt.Get()
	if !hasRaw {
		dir, hasDir := dirOpt.Get()
		if !hasDir || !dir.IsValid() || dir.IsAbs() {
			return dirOpt, nil
		}
		raw = dir.String()
	}
	baseDir, err := resolveCLIMCPRootBaseDir(workDirOpt)
	if err != nil {
		return algebraic.None[pathalg.LocalDir](), i18n.WrapS(engine.ErrInvalidConfig, err, i18n.KeyCmdInvalidDirPath, i18n.Msg("target", i18n.NewMessage(targetKey)), i18n.BoundStr("path", raw))
	}
	resolved, err := pathwire.ResolveDirUnderBase(raw, "", baseDir, homeDir)
	if err != nil {
		return algebraic.None[pathalg.LocalDir](), i18n.WrapS(engine.ErrInvalidConfig, err, i18n.KeyCmdInvalidDirPath, i18n.Msg("target", i18n.NewMessage(targetKey)), i18n.BoundStr("path", raw))
	}
	return algebraic.Some(resolved), nil
}

func resolveCLIMCPRootBaseDir(workDirOpt algebraic.Option[pathalg.LocalDir]) (pathalg.LocalDir, error) {
	if wd, ok := workDirOpt.Get(); ok && wd.IsValid() && wd.IsAbs() {
		return wd, nil
	}
	return sys.WorkingDir()
}

func applyDefaultMCPSandboxRoots(resolved *mcpcmd.ResolvedLaunchOptions, stateDir pathalg.LocalDir) error {
	effTransfer, effArtifact, err := pathwire.ResolveDefaultMCPSandboxRoots(stateDir, resolved.TransferRoot, resolved.ArtifactRoot)
	if err != nil {
		return err
	}
	resolved.TransferRoot, resolved.ArtifactRoot = effTransfer, effArtifact
	return nil
}

func mcpDTOToLaunchOptions(dto *store.MCPConfigDTO, stateDir, homeDir pathalg.LocalDir) (mcpcmd.LaunchOptions, error) {
	if dto == nil {
		return mcpcmd.LaunchOptions{}, nil
	}
	var out mcpcmd.LaunchOptions
	if err := applyMCPDTOEndpoints(&out, dto, stateDir, homeDir); err != nil {
		return mcpcmd.LaunchOptions{}, err
	}
	applyMCPDTOLimitsAndFlags(&out, dto)
	if err := applyMCPDTOAuth(&out, dto.Auth); err != nil {
		return mcpcmd.LaunchOptions{}, err
	}
	return out, nil
}

func applyMCPDTOEndpoints(out *mcpcmd.LaunchOptions, dto *store.MCPConfigDTO, stateDir, homeDir pathalg.LocalDir) error {
	if raw := strings.TrimSpace(dto.Transport); raw != "" {
		tk, err := mcpcmd.ParseTransportKind(raw)
		if err != nil {
			return i18n.Wrap(err, i18n.KeyCmdConfigInvalidValue, i18n.Str("field", "mcp.transport"), i18n.BoundStr("value", dto.Transport))
		}
		out.Transport = algebraic.Some(tk)
	}
	if raw := strings.TrimSpace(dto.Listen); raw != "" {
		out.ListenAddr = algebraic.Some(raw)
	}
	if raw := strings.TrimSpace(dto.PublicURL); raw != "" {
		out.PublicURL = algebraic.Some(raw)
	}
	if raw := strings.TrimSpace(dto.TransferRoot); raw != "" {
		dir, err := resolveLocalDirPath(raw, stateDir, homeDir)
		if err != nil {
			return i18n.Wrap(err, i18n.KeyCmdInvalidDirPath, i18n.Msg("target", i18n.NewMessage(i18n.KeyCmdTargetMCPTransferRoot)), i18n.BoundStr("path", dto.TransferRoot))
		}
		out.TransferRoot = algebraic.Some(dir)
	}
	if raw := strings.TrimSpace(dto.ArtifactRoot); raw != "" {
		dir, err := resolveLocalDirPath(raw, stateDir, homeDir)
		if err != nil {
			return i18n.Wrap(err, i18n.KeyCmdInvalidDirPath, i18n.Msg("target", i18n.NewMessage(i18n.KeyCmdTargetMCPArtifactRoot)), i18n.BoundStr("path", dto.ArtifactRoot))
		}
		out.ArtifactRoot = algebraic.Some(dir)
	}
	return nil
}

func optFromPtr[T any](p *T) algebraic.Option[T] {
	if p == nil {
		return algebraic.None[T]()
	}
	return algebraic.Some(*p)
}

func applyMCPDTOLimitsAndFlags(out *mcpcmd.LaunchOptions, dto *store.MCPConfigDTO) {
	out.AllowNonLoopbackHTTP = optFromPtr(dto.AllowNonLoopback)
	if len(dto.AllowedOrigins) > 0 {
		out.HTTPAllowedOrigins, out.HTTPAllowedOriginsSet = slices.Clone(dto.AllowedOrigins), true
	}
	if len(dto.AllowedHosts) > 0 {
		out.HTTPAllowedHosts, out.HTTPAllowedHostsSet = slices.Clone(dto.AllowedHosts), true
	}
	if dto.EnabledTools != nil {
		out.EnabledTools, out.EnabledToolsSet = slices.Clone(dto.EnabledTools), true
	}
	out.HTTPReadHeaderTimeout = optFromPtr(dto.HeaderTimeout)
	out.HTTPShutdownTimeout = optFromPtr(dto.ShutdownTimeout)
	out.MaxHTTPSessions = optFromPtr(dto.MaxSessions)
	out.MaxTrackedHandles = optFromPtr(dto.MaxTrackedHandles)
	out.MaxAuthConcurrency = optFromPtr(dto.MaxAuthConcurrency)
	out.MaxMessageBytes = optFromPtr(dto.MaxMessageBytes)
	out.HTTPChunkSize = optFromPtr(dto.HTTPChunkSize)
	out.PruneSupersededJournals = optFromPtr(dto.PruneSupersededJournals)
	out.FailOnCorruptJournal = optFromPtr(dto.FailOnCorruptJournal)
}

func applyMCPDTOAuth(out *mcpcmd.LaunchOptions, auth *store.MCPAuthDTO) error {
	if auth == nil {
		return nil
	}
	if auth.TokenRef != nil {
		ref, err := secret.NewRef(auth.TokenRef.Store, auth.TokenRef.Item)
		if err != nil {
			return i18n.Wrap(err, i18n.KeyCmdConfigDecodeFailed, i18n.Str("field", "mcp.auth.token_ref"))
		}
		out.Auth.TokenRef = algebraic.Some(ref)
	}
	if raw := strings.TrimSpace(auth.TokenFile); raw != "" {
		out.Auth.TokenFile = algebraic.Some(raw)
	}
	if raw := strings.TrimSpace(auth.TokenEnv); raw != "" {
		out.Auth.TokenEnv = algebraic.Some(raw)
	}
	return nil
}

func resolveMCPTokenFile(raw string, fromCLI bool, stateDir, homeDir pathalg.LocalDir) (resolvedTokenFile, error) {
	expanded := pathwire.ExpandTildePrefix(strings.TrimSpace(raw), homeDir)
	var dir pathalg.LocalDir
	var dest pathalg.LocalRootedDest
	var err error
	if fromCLI && !filepath.IsAbs(filepath.FromSlash(expanded)) {
		abs, absErr := filepath.Abs(filepath.FromSlash(expanded))
		if absErr != nil {
			return resolvedTokenFile{}, i18n.Wrap(absErr, i18n.KeyCmdInvalidDirPath, i18n.Msg("target", i18n.NewMessage(i18n.KeyCmdTargetMCPTokenFile)), i18n.BoundStr("path", raw))
		}
		dir, dest, err = pathwire.SplitAbsoluteFilePath(abs)
	} else {
		dir, dest, err = pathwire.SplitScopedFilePath(expanded, stateDir, homeDir)
	}
	if err != nil {
		return resolvedTokenFile{}, i18n.Wrap(err, i18n.KeyCmdInvalidDirPath, i18n.Msg("target", i18n.NewMessage(i18n.KeyCmdTargetMCPTokenFile)), i18n.BoundStr("path", raw))
	}
	return resolvedTokenFile{Raw: raw, RootDir: dir, FileName: dest, FullPath: pathwire.JoinLocalDirDestString(dir, dest)}, nil
}

func validateMCPSandboxExclusion(
	vaultKeyFiles []string,
	tokenFilePath string,
	transferRoot, artifactRoot algebraic.Option[pathalg.LocalDir],
) error {
	return validateMCPSandboxExclusionWithSSHKeys(vaultKeyFiles, nil, tokenFilePath, transferRoot, artifactRoot)
}

func validateMCPSandboxExclusionWithSSHKeys(
	vaultKeyFiles []string,
	sshKeyFiles []string,
	tokenFilePath string,
	transferRoot, artifactRoot algebraic.Option[pathalg.LocalDir],
) error {
	return pathwire.ValidateMCPSandboxExclusion(pathwire.MCPSandboxExclusionInput{
		TransferRoot:  transferRoot,
		ArtifactRoot:  artifactRoot,
		VaultKeyFiles: vaultKeyFiles,
		SSHKeyFiles:   sshKeyFiles,
		TokenFilePath: tokenFilePath,
		Sentinel:      engine.ErrInvalidConfig,
	})
}
