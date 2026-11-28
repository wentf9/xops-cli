package main

import (
	"context"
	"path/filepath"
	"slices"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/core/osfs"
	"github.com/wentf9/xops-cli/internal/entry/cli"
	"github.com/wentf9/xops-cli/internal/entry/mcpcmd"
	"github.com/wentf9/xops-cli/internal/host/store"
	"github.com/wentf9/xops-cli/internal/i18n"
)

type preparedMCPLaunch struct {
	serverCfg   engine.MCPConfig
	transport   mcpcmd.TransportKind
	listenAddr  string
	shutTimeout algebraic.Option[algebraic.Duration]
	verifier    *secret.Verifier
}

type resolvedTokenFile struct {
	raw      string
	rootDir  pathalg.LocalDir
	fileName pathalg.LocalRootedDest
	fullPath string
}

// prepareMCPLaunch 完成 MCP 启动期的四重安全装配（ADR-018 §3.1 / §3.6）：
//  1. 将持久化 config.yaml mcp 段映射为 mcpcmd.LaunchOptions，按「CLI > config.yaml mcp > 默认值」无损合并；
//  2. 强制执行沙箱互斥硬校验：所有离线 Vault key_file 与 mcp.auth.token_file 的规范物理路径（含软链解引用）
//     严禁落于 TransferRoot / ArtifactRoot 或其任意子目录内；
//  3. 为 HTTP 模式按三选一互斥来源（token_ref / token_file / token_env）构造零明文白名单 TokenVerifier；
//  4. 返回可选 *secret.Verifier 句柄供调用方登记至 LIFO 停机栈（严格晚于 MCPServer.Close 排空后 Wipe）。
func prepareMCPLaunch(
	rt *wiredRuntime,
	req cli.MCPStartRequest,
	buildInfo cli.BuildInfo,
) (preparedMCPLaunch, error) {
	yamlBase, err := mcpDTOToLaunchOptions(rt.mcpDoc, rt.stateDir, rt.homeDir)
	if err != nil {
		return preparedMCPLaunch{}, err
	}
	resolved, err := mcpcmd.ResolveLaunchOptions(yamlBase, req.Overrides)
	if err != nil {
		return preparedMCPLaunch{}, err
	}
	var tf resolvedTokenFile
	if resolved.AuthKind == mcpcmd.TokenSourceFile {
		rawTF, _ := resolved.Auth.TokenFile.Get()
		tf, err = resolveMCPTokenFile(rawTF, req.Overrides.Auth.IsSet(), rt.stateDir, rt.homeDir)
		if err != nil {
			return preparedMCPLaunch{}, err
		}
	}
	if err := validateMCPSandboxExclusion(rt.vaultKeyFiles, tf.fullPath, resolved.TransferRoot, resolved.ArtifactRoot); err != nil {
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
		serverCfg:   resolved.ApplyToServerConfig(baseCfg),
		transport:   resolved.Transport,
		listenAddr:  resolved.ListenAddr,
		shutTimeout: resolved.HTTPShutdownTimeout,
		verifier:    verifier,
	}, nil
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
	expanded := expandTildePrefix(strings.TrimSpace(raw), homeDir)
	var dir pathalg.LocalDir
	var dest pathalg.LocalRootedDest
	var err error
	if fromCLI && !filepath.IsAbs(filepath.FromSlash(expanded)) {
		abs, absErr := filepath.Abs(filepath.FromSlash(expanded))
		if absErr != nil {
			return resolvedTokenFile{}, i18n.Wrap(absErr, i18n.KeyCmdInvalidDirPath, i18n.Msg("target", i18n.NewMessage(i18n.KeyCmdTargetMCPTokenFile)), i18n.BoundStr("path", raw))
		}
		dir, dest, err = splitAbsoluteFilePath(abs)
	} else {
		dir, dest, err = splitScopedFilePath(expanded, stateDir, homeDir)
	}
	if err != nil {
		return resolvedTokenFile{}, i18n.Wrap(err, i18n.KeyCmdInvalidDirPath, i18n.Msg("target", i18n.NewMessage(i18n.KeyCmdTargetMCPTokenFile)), i18n.BoundStr("path", raw))
	}
	return resolvedTokenFile{raw: raw, rootDir: dir, fileName: dest, fullPath: joinLocalDirDestString(dir, dest)}, nil
}

type sandboxRoot struct {
	name string
	raw  string
}

// validateMCPSandboxExclusion 在启动期经 osfs.IsPathWithinRoot 对所有离线 Vault key_file 与 MCP token_file
// 执行抗悬空符号链接的逐分量物理路径包含性校验（含软链死循环与不透明重解析点失败关闭），
// 严禁任何敏感文件落于 TransferRoot 或 ArtifactRoot 内。
func validateMCPSandboxExclusion(
	vaultKeyFiles []string,
	tokenFilePath string,
	transferRoot, artifactRoot algebraic.Option[pathalg.LocalDir],
) error {
	roots := collectSandboxRoots(transferRoot, artifactRoot)
	if len(roots) == 0 {
		return nil
	}
	for _, kf := range vaultKeyFiles {
		if err := ensureOutsideSandboxRoots("vault_key_file", kf, roots); err != nil {
			return err
		}
	}
	if tokenFilePath != "" {
		return ensureOutsideSandboxRoots("mcp_token_file", tokenFilePath, roots)
	}
	return nil
}

func collectSandboxRoots(transferRoot, artifactRoot algebraic.Option[pathalg.LocalDir]) []sandboxRoot {
	var roots []sandboxRoot
	if dir, ok := transferRoot.Get(); ok {
		roots = append(roots, sandboxRoot{name: "transfer_root", raw: dir.String()})
	}
	if dir, ok := artifactRoot.Get(); ok {
		roots = append(roots, sandboxRoot{name: "artifact_root", raw: dir.String()})
	}
	return roots
}

func ensureOutsideSandboxRoots(kind, targetPath string, roots []sandboxRoot) error {
	for _, r := range roots {
		inside, err := osfs.IsPathWithinRoot(targetPath, r.raw)
		if err != nil {
			return i18n.WrapS(engine.ErrInvalidConfig, err, i18n.KeyCmdInvalidDirPath, i18n.Str("target", kind), i18n.BoundStr("path", targetPath))
		}
		if inside {
			return i18n.EF(
				engine.ErrInvalidConfig,
				i18n.KeyCmdMCPSecretInSandbox,
				i18n.Str("kind", kind),
				i18n.BoundStr("path", targetPath),
				i18n.Str("sandbox", r.name),
				i18n.BoundStr("root", r.raw),
			)
		}
	}
	return nil
}
