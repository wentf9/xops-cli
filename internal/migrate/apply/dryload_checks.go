package apply

import (
	"errors"
	"maps"
	"slices"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/osfs"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/host/pathwire"
	"github.com/wentf9/xops-cli/internal/host/store/yamlcodec"
	"github.com/wentf9/xops-cli/internal/host/vault/helper"
	"github.com/wentf9/xops-cli/internal/i18n"
)

func isExternalHelperStoreKind(kind string) bool {
	return strings.EqualFold(strings.TrimSpace(kind), "external_helper")
}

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
		Phase: ApplyPhaseDryLoad,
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

func validateMCPSandboxExclusion(
	doc yamlcodec.ConfigDocument,
	targetDir, homeDir pathalg.LocalDir,
	extraKeyPaths []string,
) error {
	transferOpt, artifactOpt, tokenPath, err := resolveExplicitMCPSandboxInputs(doc.MCP, targetDir, homeDir)
	if err != nil {
		return err
	}
	keyPaths, err := collectTargetVaultKeyPaths(doc.Vault, targetDir, homeDir, extraKeyPaths)
	if err != nil {
		return err
	}
	if len(keyPaths) == 0 && tokenPath == "" {
		return nil
	}
	return pathwire.ValidateMCPSandboxExclusion(pathwire.MCPSandboxExclusionInput{
		BaseDir:       targetDir,
		TransferRoot:  transferOpt,
		ArtifactRoot:  artifactOpt,
		VaultKeyFiles: keyPaths,
		TokenFilePath: tokenPath,
		Sentinel:      ErrDryLoadFailed,
	})
}

func resolveExplicitMCPSandboxInputs(
	mcp *yamlcodec.MCPConfigDTO,
	targetDir, homeDir pathalg.LocalDir,
) (transferOpt, artifactOpt algebraic.Option[pathalg.LocalDir], tokenPath string, err error) {
	if mcp == nil {
		return transferOpt, artifactOpt, "", nil
	}
	if raw := strings.TrimSpace(mcp.TransferRoot); raw != "" {
		dir, rErr := resolveDirUnderBase(raw, "", targetDir, homeDir)
		if rErr != nil {
			return transferOpt, artifactOpt, "", dryLoadWrap(i18n.Wrap(rErr, i18n.KeyCmdInvalidDirPath,
				i18n.Msg("target", i18n.NewMessage(i18n.KeyCmdTargetMCPTransferRoot)), i18n.BoundStr("path", mcp.TransferRoot)))
		}
		transferOpt = algebraic.Some(dir)
	}
	if raw := strings.TrimSpace(mcp.ArtifactRoot); raw != "" {
		dir, rErr := resolveDirUnderBase(raw, "", targetDir, homeDir)
		if rErr != nil {
			return transferOpt, artifactOpt, "", dryLoadWrap(i18n.Wrap(rErr, i18n.KeyCmdInvalidDirPath,
				i18n.Msg("target", i18n.NewMessage(i18n.KeyCmdTargetMCPArtifactRoot)), i18n.BoundStr("path", mcp.ArtifactRoot)))
		}
		artifactOpt = algebraic.Some(dir)
	}
	if mcp.Auth != nil && strings.TrimSpace(mcp.Auth.TokenFile) != "" {
		tfDir, tfDest, sErr := SplitScopedFilePath(mcp.Auth.TokenFile, targetDir, homeDir)
		if sErr != nil {
			return transferOpt, artifactOpt, "", dryLoadWrap(i18n.Wrap(sErr, i18n.KeyCmdInvalidDirPath,
				i18n.Msg("target", i18n.NewMessage(i18n.KeyCmdTargetMCPTokenFile)), i18n.BoundStr("path", mcp.Auth.TokenFile)))
		}
		tokenPath = joinLocalDirDestString(tfDir, tfDest)
	}
	return transferOpt, artifactOpt, tokenPath, nil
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
		return algebraic.Zero[ports.LocalFileInfo](), false, nil
	}
	return fileInfo, found, statErr
}

func notifyMissingPrivateKey(onMissing func(string, string), idName, displayPath string) {
	if onMissing != nil {
		onMissing(idName, displayPath)
	}
}

func validateExistingPrivateKeyFile(displayPath string, info ports.LocalFileInfo) error {
	if err := osfs.ValidatePrivateKeyFileInfo(info); err != nil {
		return dryLoadWrap(domi18n.Wrap(err, domi18n.KeyUCDoctorPrivKeyInspectFail, domi18n.BoundStr("path", displayPath)))
	}
	return nil
}

func (s *applyState) recordMissingPrivateKeyDiag(idName, displayPath string) {
	s.result.Diagnostics = append(s.result.Diagnostics, ApplyDiagnostic{
		Phase: ApplyPhaseDryLoad,
		Code:  DiagCodePrivateKeyMissing,
		Item:  idName,
		Message: domi18n.NewMessage(
			domi18n.KeyUCDoctorPrivKeyInspectFail,
			domi18n.BoundStr("path", displayPath),
		),
	})
}
