package main

import (
	"context"
	"errors"
	"io/fs"
	"path/filepath"
	"runtime"
	"slices"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/engine"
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

type sandboxRootCheck struct {
	name string
	raw  string
	phys string
}

// validateMCPSandboxExclusion 在启动期对所有离线 Vault key_file 与 MCP token_file 执行规范物理路径
// containment 校验（解析存在父目录软链并按平台大小写规则归一化），严禁敏感文件落于 TransferRoot 或 ArtifactRoot 内。
func validateMCPSandboxExclusion(
	vaultKeyFiles []string,
	tokenFilePath string,
	transferRoot, artifactRoot algebraic.Option[pathalg.LocalDir],
) error {
	roots, err := collectCanonicalSandboxRoots(transferRoot, artifactRoot)
	if err != nil || len(roots) == 0 {
		return err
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

func collectCanonicalSandboxRoots(transferRoot, artifactRoot algebraic.Option[pathalg.LocalDir]) ([]sandboxRootCheck, error) {
	var roots []sandboxRootCheck
	for _, item := range [2]struct {
		name string
		opt  algebraic.Option[pathalg.LocalDir]
	}{{"transfer_root", transferRoot}, {"artifact_root", artifactRoot}} {
		dir, ok := item.opt.Get()
		if !ok {
			continue
		}
		phys, err := canonicalizePhysicalPath(dir.String())
		if err != nil {
			return nil, i18n.WrapS(engine.ErrInvalidConfig, err, i18n.KeyCmdInvalidDirPath, i18n.Str("target", item.name), i18n.BoundStr("path", dir.String()))
		}
		roots = append(roots, sandboxRootCheck{name: item.name, raw: dir.String(), phys: phys})
	}
	return roots, nil
}

func ensureOutsideSandboxRoots(kind, targetPath string, roots []sandboxRootCheck) error {
	physTarget, err := canonicalizePhysicalPath(targetPath)
	if err != nil {
		return i18n.WrapS(engine.ErrInvalidConfig, err, i18n.KeyCmdInvalidDirPath, i18n.Str("target", kind), i18n.BoundStr("path", targetPath))
	}
	for _, r := range roots {
		if isPathContainedInRoot(physTarget, r.phys) {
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

// canonicalizePhysicalPath 逐级向上寻找最深已存在祖先路径并执行 filepath.EvalSymlinks，
// 再拼回尚未创建的尾段并经 filepath.Clean 归一化，彻底封堵子目录或父目录符号链接绕过。
func canonicalizePhysicalPath(raw string) (string, error) {
	cleaned := filepath.Clean(filepath.FromSlash(raw))
	if !filepath.IsAbs(cleaned) {
		abs, err := filepath.Abs(cleaned)
		if err != nil {
			return "", err
		}
		cleaned = filepath.Clean(abs)
	}
	cur := cleaned
	var tail []string
	for {
		resolved, err := filepath.EvalSymlinks(cur)
		if err == nil {
			slices.Reverse(tail)
			parts := append([]string{filepath.Clean(resolved)}, tail...)
			return filepath.Clean(filepath.Join(parts...)), nil
		}
		if !errors.Is(err, fs.ErrNotExist) {
			return "", err
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return cleaned, nil
		}
		tail = append(tail, filepath.Base(cur))
		cur = parent
	}
}

func isPathContainedInRoot(physTarget, physRoot string) bool {
	target := normalizePathForContainment(physTarget)
	root := normalizePathForContainment(physRoot)
	if root == "" || target == "" {
		return false
	}
	if strings.HasSuffix(root, "/") {
		return strings.HasPrefix(target, root)
	}
	return target == root || strings.HasPrefix(target, root+"/")
}

func normalizePathForContainment(phys string) string {
	slash := filepath.ToSlash(filepath.Clean(phys))
	if runtime.GOOS == "windows" || runtime.GOOS == "darwin" {
		slash = strings.ToLower(slash)
	}
	if len(slash) > 1 && !isWindowsDriveRoot(slash) {
		slash = strings.TrimRight(slash, "/")
	}
	return slash
}

func isWindowsDriveRoot(slash string) bool {
	return len(slash) == 3 && slash[1] == ':' && slash[2] == '/'
}
