package apply

import (
	"errors"
	"maps"
	"runtime"
	"slices"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/osfs"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/host/store/yamlcodec"
	"github.com/wentf9/xops-cli/internal/host/vault/helper"
	"github.com/wentf9/xops-cli/internal/i18n"
)

type mcpSandboxRoot struct {
	name string
	raw  string
}

func isExternalHelperStoreKind(kind string) bool {
	return strings.EqualFold(strings.TrimSpace(kind), "external_helper")
}

// trySkipExternalHelperDryLoad 兑现 --keep-helpers-as-v2 诚实 Dry-Load 契约：
// 对目标 store kind == "external_helper" 的凭据引用，仅校验引用与存储配置合法性（复用 ProcessSpec 静态校验），
// 跳过运行期 WithSecret protocol-v2 子进程探活（避免探测尚未升级的 v1 helper 导致落盘后撕裂），
// 并向 ApplyResult.Diagnostics 追加显式结构化诊断告警。
func (s *applyState) trySkipExternalHelperDryLoad(doc yamlcodec.ConfigDocument, ref secret.Ref) (bool, error) {
	if doc.Vault == nil {
		return false, nil
	}
	dto, ok := doc.Vault.Stores[ref.Store()]
	if !ok || !isExternalHelperStoreKind(dto.Kind) {
		return false, nil
	}
	if !ref.IsValid() {
		return false, i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostInvalidSecretRef)
	}
	if err := validateExternalHelperDryLoadConfig(ref.Store(), dto); err != nil {
		return false, err
	}
	s.result.Diagnostics = append(s.result.Diagnostics, ApplyDiagnostic{
		Phase: "dry_load",
		Code:  DiagCodeExternalHelperProbeSkipped,
		Store: ref.Store(),
		Item:  ref.Item(),
		Message: i18n.NewMessage(
			i18n.KeyMigrateTransformLegacyStoreRehome,
			i18n.BoundStr("store", ref.Store()),
			i18n.Str("kind", "external_helper"),
		),
	})
	return true, nil
}

func validateExternalHelperDryLoadConfig(storeName string, dto yamlcodec.VaultStoreDTO) error {
	if strings.TrimSpace(dto.Command) == "" {
		return i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostYAMLInvalidFieldValue,
			i18n.BoundStr("field", "vault.stores."+storeName+".command"), i18n.BoundStr("value", dto.Command))
	}
	timeout := algebraic.Some(algebraic.FromStdDuration(helper.DefaultHelperTimeout))
	if dto.Timeout != nil {
		timeout = algebraic.Some(*dto.Timeout)
	}
	_, err := ports.NewProcessSpec(ports.ProcessSpecInput{
		Command:        dto.Command,
		Args:           slices.Clone(dto.Args),
		Timeout:        timeout,
		MaxOutputBytes: algebraic.Some(helper.MaxHelperResponseBytes),
	})
	return err
}

// validateMCPSandboxExclusion 与 cmd/xops/mcp_wire.go 同源强制校验 MCP 沙箱互斥边界：
// 当 config.yaml 声明 mcp.transfer_root 或 mcp.artifact_root 时，所有目标 offline_aead 的 key_file
// 及 mcp.auth.token_file 严禁落于任一沙箱目录内（经 osfs.IsPathWithinRoot 抗悬空符号链接检查），
// 命中立即 fail-closed 返回 ErrDryLoadFailed（同时在阶段 1 写盘前预检与阶段 3 Dry-Load 双重执行）。
func validateMCPSandboxExclusion(
	doc yamlcodec.ConfigDocument,
	targetDir, homeDir pathalg.LocalDir,
	extraKeyPaths []string,
) error {
	if doc.MCP == nil {
		return nil
	}
	roots, err := collectMCPSandboxRoots(doc.MCP, targetDir, homeDir)
	if err != nil || len(roots) == 0 {
		return err
	}
	keyPaths, err := collectTargetVaultKeyPaths(doc.Vault, targetDir, homeDir, extraKeyPaths)
	if err != nil {
		return err
	}
	for _, kf := range keyPaths {
		if err := ensurePathOutsideMCPSandbox("vault_key_file", kf, roots); err != nil {
			return err
		}
	}
	return checkMCPTokenFileOutsideSandbox(doc.MCP.Auth, targetDir, homeDir, roots)
}

func collectMCPSandboxRoots(mcp *yamlcodec.MCPConfigDTO, targetDir, homeDir pathalg.LocalDir) ([]mcpSandboxRoot, error) {
	var roots []mcpSandboxRoot
	if raw := strings.TrimSpace(mcp.TransferRoot); raw != "" {
		dir, err := resolveDirUnderBase(raw, "", targetDir, homeDir)
		if err != nil {
			return nil, dryLoadWrap(i18n.Wrap(err, i18n.KeyCmdInvalidDirPath,
				i18n.Msg("target", i18n.NewMessage(i18n.KeyCmdTargetMCPTransferRoot)), i18n.BoundStr("path", mcp.TransferRoot)))
		}
		roots = append(roots, mcpSandboxRoot{name: "transfer_root", raw: dir.String()})
	}
	if raw := strings.TrimSpace(mcp.ArtifactRoot); raw != "" {
		dir, err := resolveDirUnderBase(raw, "", targetDir, homeDir)
		if err != nil {
			return nil, dryLoadWrap(i18n.Wrap(err, i18n.KeyCmdInvalidDirPath,
				i18n.Msg("target", i18n.NewMessage(i18n.KeyCmdTargetMCPArtifactRoot)), i18n.BoundStr("path", mcp.ArtifactRoot)))
		}
		roots = append(roots, mcpSandboxRoot{name: "artifact_root", raw: dir.String()})
	}
	return roots, nil
}

func collectTargetVaultKeyPaths(
	vaultCfg *yamlcodec.VaultConfigDTO,
	targetDir, homeDir pathalg.LocalDir,
	extraKeyPaths []string,
) ([]string, error) {
	var out []string
	seen := make(map[string]bool)
	if vaultCfg != nil {
		for _, storeName := range slices.Sorted(maps.Keys(vaultCfg.Stores)) {
			full, err := resolveVaultStoreKeyPath(storeName, vaultCfg.Stores[storeName], targetDir, homeDir)
			if err != nil {
				return nil, err
			}
			out = appendUniqueNonEmpty(out, seen, full)
		}
	}
	for _, raw := range extraKeyPaths {
		out = appendUniqueNonEmpty(out, seen, raw)
	}
	return out, nil
}

func resolveVaultStoreKeyPath(storeName string, dto yamlcodec.VaultStoreDTO, targetDir, homeDir pathalg.LocalDir) (string, error) {
	if !isOfflineStoreKind(dto.Kind) || !isKeyFileUnlock(dto.Unlock) {
		return "", nil
	}
	kfDir, kfDest, err := SplitScopedFilePath(dto.KeyFile, targetDir, homeDir)
	if err != nil {
		return "", dryLoadWrap(i18n.Wrap(err, i18n.KeyCmdInvalidDirPath,
			i18n.Msg("target", i18n.NewMessage(i18n.KeyCmdTargetVaultKeyFile, i18n.BoundStr("name", storeName))),
			i18n.BoundStr("path", dto.KeyFile)))
	}
	return joinLocalDirDestString(kfDir, kfDest), nil
}

func appendUniqueNonEmpty(dst []string, seen map[string]bool, raw string) []string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || seen[trimmed] {
		return dst
	}
	seen[trimmed] = true
	return append(dst, trimmed)
}

func checkMCPTokenFileOutsideSandbox(
	auth *yamlcodec.MCPAuthDTO,
	targetDir, homeDir pathalg.LocalDir,
	roots []mcpSandboxRoot,
) error {
	if auth == nil || strings.TrimSpace(auth.TokenFile) == "" {
		return nil
	}
	tfDir, tfDest, err := SplitScopedFilePath(auth.TokenFile, targetDir, homeDir)
	if err != nil {
		return dryLoadWrap(i18n.Wrap(err, i18n.KeyCmdInvalidDirPath,
			i18n.Msg("target", i18n.NewMessage(i18n.KeyCmdTargetMCPTokenFile)), i18n.BoundStr("path", auth.TokenFile)))
	}
	return ensurePathOutsideMCPSandbox("mcp_token_file", joinLocalDirDestString(tfDir, tfDest), roots)
}

func ensurePathOutsideMCPSandbox(kind, targetPath string, roots []mcpSandboxRoot) error {
	for _, r := range roots {
		inside, err := osfs.IsPathWithinRoot(targetPath, r.raw)
		if err != nil {
			return dryLoadWrap(i18n.Wrap(err, i18n.KeyCmdInvalidDirPath, i18n.Str("target", kind), i18n.BoundStr("path", targetPath)))
		}
		if inside {
			return i18n.EF(
				ErrDryLoadFailed,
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

// verifyPrivateKeyPaths 在阶段 3 Dry-Load 中对全部非模板（不含 "%"）、非 "none" 的具体 private_key 路径
// 经 ScopedRootFS 只读 Lstat 执行安全自检：
//   - 若路径存在但为符号链接、非常规文件或 Unix 存在组/其他权限（perm & 0o077 != 0），立即 fail-closed 返回 ErrDryLoadFailed；
//   - 若路径不存在（或含 "~/" 且未注入 HomeDir），记录结构化 DiagCodePrivateKeyMissing 告警而不误杀纯配置迁移夹具。
func (s *applyState) verifyPrivateKeyPaths(doc yamlcodec.ConfigDocument) error {
	return verifyPrivateKeyPathsWithEnv(s.env, doc, s.recordMissingPrivateKeyDiag)
}

func verifyPrivateKeyPathsWithEnv(env resolvedApplyEnv, doc yamlcodec.ConfigDocument, onMissing func(idName, displayPath string)) error {
	for _, idName := range slices.Sorted(maps.Keys(doc.Inventory.Identities)) {
		ident := doc.Inventory.Identities[idName]
		if err := inspectAuthDTOPrivateKeys(env, idName, ident.Auth, onMissing); err != nil {
			return err
		}
	}
	return nil
}

func inspectAuthDTOPrivateKeys(env resolvedApplyEnv, idName string, auth yamlcodec.AuthMethodDTO, onMissing func(string, string)) error {
	switch strings.ToLower(strings.TrimSpace(auth.Kind)) {
	case "private_key":
		for _, kp := range auth.KeyPaths {
			if err := checkSinglePrivateKeyPath(env, idName, kp, onMissing); err != nil {
				return err
			}
		}
	case "composite":
		for _, sub := range auth.Methods {
			if err := inspectAuthDTOPrivateKeys(env, idName, sub, onMissing); err != nil {
				return err
			}
		}
	}
	return nil
}

func checkSinglePrivateKeyPath(env resolvedApplyEnv, idName, rawKeyPath string, onMissing func(string, string)) error {
	trimmed := strings.TrimSpace(rawKeyPath)
	if trimmed == "" || strings.EqualFold(trimmed, "none") || strings.ContainsRune(trimmed, '%') {
		return nil
	}
	if isTildePath(trimmed) && (!env.homeDir.IsValid() || !env.homeDir.IsAbs()) {
		notifyMissingPrivateKey(onMissing, idName, trimmed)
		return nil
	}
	keyDir, keyDest, err := SplitScopedFilePath(trimmed, env.req.TargetDir, env.homeDir)
	if err != nil {
		return dryLoadWrap(domi18n.Wrap(err, domi18n.KeyUCDoctorPrivKeyInspectFail, domi18n.BoundStr("path", trimmed)))
	}
	displayPath := joinLocalDirDestString(keyDir, keyDest)
	fileInfo, found, statErr := lstatOptionalScopedFile(env.req.ScopedFS, keyDir, keyDest)
	if statErr != nil {
		return dryLoadWrap(domi18n.Wrap(statErr, domi18n.KeyUCDoctorPrivKeyInspectFail, domi18n.BoundStr("path", displayPath)))
	}
	if !found {
		notifyMissingPrivateKey(onMissing, idName, displayPath)
		return nil
	}
	return validateExistingPrivateKeyFile(displayPath, fileInfo)
}

func lstatOptionalScopedFile(scopedFS ports.ScopedRootFS, dir pathalg.LocalDir, dest pathalg.LocalRootedDest) (ports.LocalFileInfo, bool, error) {
	var fileInfo ports.LocalFileInfo
	var found bool
	statErr := scopedFS.WithRoot(dir, func(root ports.RootHandle) error {
		info, lErr := root.Lstat(dest)
		if errors.Is(lErr, ports.ErrNotFound) {
			return nil
		}
		if lErr != nil {
			return lErr
		}
		fileInfo = info
		found = true
		return nil
	})
	if errors.Is(statErr, ports.ErrNotFound) {
		return zeroVal[ports.LocalFileInfo](), false, nil
	}
	return fileInfo, found, statErr
}

func notifyMissingPrivateKey(onMissing func(string, string), idName, displayPath string) {
	if onMissing != nil {
		onMissing(idName, displayPath)
	}
}

func validateExistingPrivateKeyFile(displayPath string, info ports.LocalFileInfo) error {
	if info.IsSymlink() {
		return dryLoadWrap(domi18n.Wrap(ports.ErrSymlinkRejected, domi18n.KeyUCDoctorPrivKeyInspectFail, domi18n.BoundStr("path", displayPath)))
	}
	if !info.IsRegular() {
		return dryLoadWrap(domi18n.Wrap(ports.ErrNotRegularFile, domi18n.KeyUCDoctorPrivKeyInspectFail, domi18n.BoundStr("path", displayPath)))
	}
	if runtime.GOOS != "windows" && info.Perm()&0o077 != 0 {
		permErr := domi18n.WrapSentinel(ports.ErrPermissionDenied, osfs.ErrInsecurePermissions)
		return dryLoadWrap(domi18n.Wrap(permErr, domi18n.KeyUCDoctorPrivKeyInspectFail, domi18n.BoundStr("path", displayPath)))
	}
	return nil
}

func (s *applyState) recordMissingPrivateKeyDiag(idName, displayPath string) {
	s.result.Diagnostics = append(s.result.Diagnostics, ApplyDiagnostic{
		Phase: "dry_load",
		Code:  DiagCodePrivateKeyMissing,
		Item:  idName,
		Message: domi18n.NewMessage(
			domi18n.KeyUCDoctorPrivKeyInspectFail,
			domi18n.BoundStr("path", displayPath),
		),
	})
}
