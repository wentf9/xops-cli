package main

import (
	"path"
	"slices"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/host/store"
	"github.com/wentf9/xops-cli/internal/i18n"
)

type runtimeMode uint8

const (
	runtimeModeCLI runtimeMode = iota + 1
	runtimeModeMCP
)

type resolvedPolicyConfig struct {
	profile          engine.PolicyProfile
	guardrail        engine.GuardrailConfig
	globalOptions    option.OptionLayer
	defaultExecution algebraic.Option[execution.LaunchProfile]
	auditRootDir     pathalg.LocalDir
	auditFileOpt     algebraic.Option[pathalg.LocalRootedDest]
}

// resolveDocumentConfig 将持久化 YAML vNext ConfigDocument 解码为运行期 Tier-3 GlobalOptions、
// 顶层全局默认执行配置（6 级 execution 继承链 Global 层）、生效 PolicyProfile（CLI --policy 覆写优先，
// 缺省回落配置档默认值）、GuardrailConfig（含 ProtectedPatterns、BlockedPatterns 与 NodeOverrides）
// 与受控审计日志存储位置。
func resolveDocumentConfig(
	doc store.ConfigDocument,
	cliOverride engine.PolicyProfile,
	mode runtimeMode,
	stateDir, homeDir pathalg.LocalDir,
) (resolvedPolicyConfig, error) {
	globalOpts, err := decodeGlobalOptions(doc.Options)
	if err != nil {
		return resolvedPolicyConfig{}, err
	}
	defaultExec, err := decodeDefaultExecution(doc.Execution)
	if err != nil {
		return resolvedPolicyConfig{}, err
	}
	profile, err := resolveEffectiveProfile(cliOverride, doc.Policy, mode)
	if err != nil {
		return resolvedPolicyConfig{}, err
	}
	guardrail, err := buildGuardrailFromPolicy(doc.Policy)
	if err != nil {
		return resolvedPolicyConfig{}, err
	}
	auditRoot, auditFileOpt, err := resolveAuditLocation(stateDir, homeDir, doc.Policy)
	if err != nil {
		return resolvedPolicyConfig{}, err
	}
	return resolvedPolicyConfig{
		profile:          profile,
		guardrail:        guardrail,
		globalOptions:    globalOpts,
		defaultExecution: defaultExec,
		auditRootDir:     auditRoot,
		auditFileOpt:     auditFileOpt,
	}, nil
}

func decodeDefaultExecution(dto *store.LaunchProfileDTO) (algebraic.Option[execution.LaunchProfile], error) {
	if dto == nil {
		return algebraic.None[execution.LaunchProfile](), nil
	}
	prof, err := store.DecodeLaunchProfileDTO(dto)
	if err != nil {
		return algebraic.None[execution.LaunchProfile](), i18n.Wrap(err, i18n.KeyCmdConfigDecodeFailed, i18n.Str("field", "execution"))
	}
	return prof, nil
}

func decodeGlobalOptions(dto *store.OptionLayerDTO) (option.OptionLayer, error) {
	if dto == nil {
		return option.UnsetOptionLayer(), nil
	}
	layer, err := store.DecodeOptionLayerDTO(dto)
	if err != nil {
		return option.UnsetOptionLayer(), i18n.Wrap(err, i18n.KeyCmdConfigDecodeFailed, i18n.Str("field", "options"))
	}
	return layer, nil
}

func resolveEffectiveProfile(cliOverride engine.PolicyProfile, pol *store.PolicyConfigDTO, mode runtimeMode) (engine.PolicyProfile, error) {
	if cliOverride.IsValid() {
		return cliOverride, nil
	}
	raw := ""
	field := "policy.cli_default"
	if pol != nil {
		if mode == runtimeModeMCP {
			raw = strings.TrimSpace(pol.MCPDefault)
			field = "policy.mcp_default"
		} else {
			raw = strings.TrimSpace(pol.CLIDefault)
		}
	}
	if raw != "" {
		parsed, err := engine.ParsePolicyProfile(raw)
		if err != nil {
			return engine.PolicyProfileInvalid, i18n.Wrap(err, i18n.KeyCmdConfigInvalidValue, i18n.Str("field", field), i18n.BoundStr("value", raw))
		}
		return parsed, nil
	}
	if mode == runtimeModeMCP {
		return engine.PolicyProfileStrictAgent, nil
	}
	return engine.PolicyProfileDirectOperator, nil
}

func buildGuardrailFromPolicy(pol *store.PolicyConfigDTO) (engine.GuardrailConfig, error) {
	cfg := engine.DefaultGuardrailConfig()
	if pol == nil || pol.Guardrail == nil {
		return cfg, nil
	}
	g := pol.Guardrail
	if err := applyGuardrailScalars(&cfg, g); err != nil {
		return engine.GuardrailConfig{}, err
	}
	if len(g.ProtectedPaths) > 0 {
		cfg.ProtectedPatterns = slices.Clone(g.ProtectedPaths)
	}
	if len(g.BlockedPatterns) > 0 {
		cfg.BlockedPatterns = slices.Clone(g.BlockedPatterns)
	}
	if len(g.NodeOverrides) > 0 {
		ov, err := store.DecodeNodeOverridesDTO(g.NodeOverrides)
		if err != nil {
			return engine.GuardrailConfig{}, i18n.Wrap(err, i18n.KeyCmdConfigDecodeFailed, i18n.Str("field", "policy.guardrail.node_overrides"))
		}
		cfg.NodeOverrides = algebraic.Some(ov)
	}
	if g.ApprovalTTL != nil {
		cfg.ApprovalTTL = algebraic.Some(*g.ApprovalTTL)
	}
	return cfg, nil
}

func applyGuardrailScalars(cfg *engine.GuardrailConfig, g *store.GuardrailConfigDTO) error {
	if raw := strings.TrimSpace(g.ApprovalThreshold); raw != "" {
		lvl, err := security.ParseRiskLevel(raw)
		if err != nil {
			return i18n.Wrap(err, i18n.KeyCmdConfigInvalidValue, i18n.Str("field", "policy.guardrail.approval_threshold"), i18n.BoundStr("value", raw))
		}
		cfg.ApprovalThreshold = lvl
	}
	if raw := strings.TrimSpace(g.NoElicitFallback); raw != "" {
		fb, err := engine.ParseNoElicitFallback(raw)
		if err != nil {
			return i18n.Wrap(err, i18n.KeyCmdConfigInvalidValue, i18n.Str("field", "policy.guardrail.no_elicit_fallback"), i18n.BoundStr("value", raw))
		}
		cfg.NoElicitFallback = fb
	}
	return nil
}

func resolveAuditLocation(
	stateDir, homeDir pathalg.LocalDir,
	pol *store.PolicyConfigDTO,
) (pathalg.LocalDir, algebraic.Option[pathalg.LocalRootedDest], error) {
	if pol == nil || pol.Guardrail == nil || strings.TrimSpace(pol.Guardrail.AuditLog) == "" {
		return stateDir, algebraic.None[pathalg.LocalRootedDest](), nil
	}
	raw := expandTildePrefix(strings.TrimSpace(pol.Guardrail.AuditLog), homeDir)
	if rel, err := pathalg.ParseLocalRootedDest(raw); err == nil {
		return stateDir, algebraic.Some(rel), nil
	}
	// 若绝对路径位于 stateDir 内（如 ~/.xops/audit.jsonl 或 ~/.xops/logs/audit.jsonl），
	// 保持 RootDir=stateDir 并转为相对 LocalRootedDest，确保进程锁始终锚定 ~/.xops/run/*.lock。
	if relUnderState, inside := stripAuditStatePrefix(raw, stateDir); inside {
		relDest, err := pathalg.ParseLocalRootedDest(relUnderState)
		if err != nil {
			return zeroVal[pathalg.LocalDir](), algebraic.None[pathalg.LocalRootedDest](), i18n.Wrap(err, i18n.KeyCmdInvalidDirPath, i18n.Str("target", "policy.guardrail.audit_log"), i18n.BoundStr("path", raw))
		}
		return stateDir, algebraic.Some(relDest), nil
	}
	rootDir, fileOpt, err := splitAbsoluteAuditLocation(raw)
	if err != nil {
		return zeroVal[pathalg.LocalDir](), algebraic.None[pathalg.LocalRootedDest](), err
	}
	// 禁止将裸 homeDir（如 ~/xops-audit.jsonl）作为 FileSink.RootDir：
	// Windows 下 %USERPROFILE% 含继承 ACL 会触发 EnsureOwnerOnlyDirectory 失败，Unix 下会污染 ~/run/*.lock。
	if rootDir.Equal(homeDir) {
		return zeroVal[pathalg.LocalDir](), algebraic.None[pathalg.LocalRootedDest](), i18n.E(i18n.KeyCmdAuditLogInHomeDir, i18n.BoundStr("path", pol.Guardrail.AuditLog))
	}
	return rootDir, fileOpt, nil
}

func stripAuditStatePrefix(raw string, stateDir pathalg.LocalDir) (string, bool) {
	normRaw := path.Clean(strings.ReplaceAll(raw, `\`, "/"))
	normState := strings.TrimRight(path.Clean(strings.ReplaceAll(stateDir.String(), `\`, "/")), "/")
	if normState == "" {
		return "", false
	}
	// Windows 盘符大小写无关比对。
	cmpRaw, cmpState := foldWindowsDrivePrefix(normRaw), foldWindowsDrivePrefix(normState)
	if !strings.HasPrefix(cmpRaw, cmpState+"/") {
		return "", false
	}
	rel := normRaw[len(normState)+1:]
	if rel == "" {
		return "", false
	}
	return rel, true
}

func foldWindowsDrivePrefix(p string) string {
	if len(p) >= 2 && p[1] == ':' && p[0] >= 'A' && p[0] <= 'Z' {
		return strings.ToLower(p[:1]) + p[1:]
	}
	return p
}

func splitAbsoluteAuditLocation(raw string) (pathalg.LocalDir, algebraic.Option[pathalg.LocalRootedDest], error) {
	norm := strings.ReplaceAll(raw, `\`, "/")
	dirPart := path.Dir(norm)
	basePart := path.Base(norm)
	if dirPart == "." || dirPart == "" || basePart == "." || basePart == "/" || basePart == "" {
		return zeroVal[pathalg.LocalDir](), algebraic.None[pathalg.LocalRootedDest](), i18n.E(i18n.KeyCmdInvalidDirPath, i18n.Str("target", "policy.guardrail.audit_log"), i18n.BoundStr("path", raw))
	}
	// Windows 盘符根目录（如 "C:"）补全斜杠以满足 ParseLocalDir。
	if len(dirPart) == 2 && dirPart[1] == ':' {
		dirPart += "/"
	}
	rootDir, err := pathalg.ParseLocalDir(dirPart)
	if err != nil {
		return zeroVal[pathalg.LocalDir](), algebraic.None[pathalg.LocalRootedDest](), i18n.Wrap(err, i18n.KeyCmdInvalidDirPath, i18n.Msg("target", i18n.NewMessage(i18n.KeyCmdTargetAuditLogDir)), i18n.BoundStr("path", raw))
	}
	fileDest, err := pathalg.ParseLocalRootedDest(basePart)
	if err != nil {
		return zeroVal[pathalg.LocalDir](), algebraic.None[pathalg.LocalRootedDest](), i18n.Wrap(err, i18n.KeyCmdInvalidDirPath, i18n.Msg("target", i18n.NewMessage(i18n.KeyCmdTargetAuditLogFile)), i18n.BoundStr("path", raw))
	}
	return rootDir, algebraic.Some(fileDest), nil
}

func expandTildePrefix(raw string, homeDir pathalg.LocalDir) string {
	if strings.HasPrefix(raw, "~/") || strings.HasPrefix(raw, `~\`) {
		return strings.TrimRight(homeDir.String(), `/\`) + "/" + raw[2:]
	}
	return raw
}

func joinRootedDestDir(base pathalg.LocalDir, rel pathalg.LocalRootedDest) (pathalg.LocalDir, error) {
	cur := base
	for comp := range strings.SplitSeq(rel.String(), "/") {
		if comp == "" {
			continue
		}
		var err error
		cur, err = cur.JoinComponent(comp)
		if err != nil {
			return zeroVal[pathalg.LocalDir](), err
		}
	}
	return cur, nil
}

// resolveLocalDirPath 将配置中的目录路径展开 "~/" 前缀并归一化为 pathalg.LocalDir；
// 相对 LocalRootedDest 锚定于 stateDir（~/.xops），绝对路径直接解析。
func resolveLocalDirPath(raw string, stateDir, homeDir pathalg.LocalDir) (pathalg.LocalDir, error) {
	expanded := expandTildePrefix(strings.TrimSpace(raw), homeDir)
	if rel, err := pathalg.ParseLocalRootedDest(expanded); err == nil {
		return joinRootedDestDir(stateDir, rel)
	}
	return pathalg.ParseLocalDir(expanded)
}

// splitScopedFilePath 将本地文件路径（支持 "~/" 展开、相对 stateDir 的 LocalRootedDest 或绝对路径）
// 拆解为 (parentDir pathalg.LocalDir, fileName pathalg.LocalRootedDest)，供 ScopedRootFS 无 OperatorReadFS 读取。
func splitScopedFilePath(raw string, stateDir, homeDir pathalg.LocalDir) (pathalg.LocalDir, pathalg.LocalRootedDest, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return zeroVal[pathalg.LocalDir](), zeroVal[pathalg.LocalRootedDest](), pathalg.ErrInvalidLocalSource
	}
	expanded := expandTildePrefix(trimmed, homeDir)
	if rel, err := pathalg.ParseLocalRootedDest(expanded); err == nil {
		return stateDir, rel, nil
	}
	return splitAbsoluteFilePath(expanded)
}

func splitAbsoluteFilePath(raw string) (pathalg.LocalDir, pathalg.LocalRootedDest, error) {
	norm := strings.ReplaceAll(raw, `\`, "/")
	dirPart := path.Dir(norm)
	basePart := path.Base(norm)
	if dirPart == "." || dirPart == "" || basePart == "." || basePart == "/" || basePart == "" {
		return zeroVal[pathalg.LocalDir](), zeroVal[pathalg.LocalRootedDest](), pathalg.ErrInvalidLocalSource
	}
	if len(dirPart) == 2 && dirPart[1] == ':' {
		dirPart += "/"
	}
	rootDir, err := pathalg.ParseLocalDir(dirPart)
	if err != nil {
		return zeroVal[pathalg.LocalDir](), zeroVal[pathalg.LocalRootedDest](), err
	}
	fileDest, err := pathalg.ParseLocalRootedDest(basePart)
	if err != nil {
		return zeroVal[pathalg.LocalDir](), zeroVal[pathalg.LocalRootedDest](), err
	}
	return rootDir, fileDest, nil
}

func joinLocalDirDestString(dir pathalg.LocalDir, dest pathalg.LocalRootedDest) string {
	if joined, err := dir.JoinDest(dest); err == nil {
		return joined.String()
	}
	return strings.TrimRight(dir.String(), "/") + "/" + dest.String()
}
