package apply

import (
	"context"
	"errors"
	"io/fs"
	"maps"
	"slices"

	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/host/store"
	"github.com/wentf9/xops-cli/internal/host/store/yamlcodec"
	"github.com/wentf9/xops-cli/internal/i18n"
)

// runDryLoadSelfCheck 执行阶段 3（同源引擎级 Dry-Load 自检）：
//  1. 经 ScopedRootFS 从磁盘回读刚写出的 config.yaml；
//  2. 调用 internal/host/store.DecodeConfigDocumentYAML 校验全图拓扑、DAG 无环、Host/Node 别名冲突、
//     52 项 OptionLayer、Guardrail Glob 与顶层执行/MCP 段；
//  3. 联合校验 Inventory 5 位置与 MCP token_ref 全部 secret.Ref 的 ValidateSecretStores；
//  4. 逐条在目标 v2 Vault（key_file 离线库冷启动重读 vault.key 验签解密，macOS 同槽位校验已核验集合）
//     核验每条凭据真实存在且可读，任何缺失立即 fail-closed 返回 ErrDryLoadFailed。
func (s *applyState) runDryLoadSelfCheck(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return dryLoadWrap(err)
	}
	raw, err := s.readWrittenConfigYAML()
	if err != nil {
		return dryLoadWrap(err)
	}
	doc, graph, err := store.DecodeConfigDocumentYAML(raw)
	if err != nil {
		return dryLoadWrap(err)
	}
	if err := validateDecodedDocumentSections(doc); err != nil {
		return dryLoadWrap(err)
	}
	refs, pendingMCP, err := collectDocumentSecretRefs(doc, graph)
	if err != nil {
		return dryLoadWrap(err)
	}
	knownStores := collectDeclaredVaultStores(doc)
	if len(refs) > 0 {
		if err := graph.ValidateSecretStores(knownStores, pendingMCP...); err != nil {
			return dryLoadWrap(err)
		}
	}
	checked, err := s.verifyAllDryLoadSecrets(ctx, doc, refs)
	if err != nil {
		return err
	}
	s.result.DryLoadNodes = len(graph.Nodes())
	s.result.DryLoadSecretsChecked = checked
	s.result.DryLoadPassed = true
	return nil
}

func (s *applyState) readWrittenConfigYAML() ([]byte, error) {
	cfgDest, err := pathalg.ParseLocalRootedDest(TargetConfigFileName)
	if err != nil {
		return nil, err
	}
	limits, err := ports.NewReadLimits(MaxConfigReadBytes)
	if err != nil {
		return nil, err
	}
	var raw []byte
	err = s.env.req.ScopedFS.WithRoot(s.env.req.TargetDir, func(root ports.RootHandle) error {
		var rErr error
		raw, rErr = root.ReadAllBounded(cfgDest, limits)
		return rErr
	})
	return raw, err
}

func validateDecodedDocumentSections(doc yamlcodec.ConfigDocument) error {
	if doc.Options != nil {
		if _, err := store.DecodeOptionLayerDTO(doc.Options); err != nil {
			return err
		}
	}
	if doc.Execution != nil {
		if _, err := store.DecodeLaunchProfileDTO(doc.Execution); err != nil {
			return err
		}
	}
	if doc.Policy != nil && doc.Policy.Guardrail != nil {
		return validateDecodedGuardrail(doc.Policy.Guardrail)
	}
	return nil
}

func validateDecodedGuardrail(g *yamlcodec.GuardrailConfigDTO) error {
	for _, pat := range g.ProtectedPaths {
		if err := security.ValidateGlob(pat); err != nil {
			return err
		}
	}
	if len(g.BlockedPatterns) > 0 {
		if _, err := security.NewBlockedCommandMatcher(g.BlockedPatterns); err != nil {
			return err
		}
	}
	_, err := store.DecodeNodeOverridesDTO(g.NodeOverrides)
	return err
}

func collectDocumentSecretRefs(doc yamlcodec.ConfigDocument, graph inventory.Graph) ([]secret.Ref, []inventory.PendingSecretRef, error) {
	var pendingMCP []inventory.PendingSecretRef
	if doc.MCP != nil && doc.MCP.Auth != nil && doc.MCP.Auth.TokenRef != nil {
		tr := doc.MCP.Auth.TokenRef
		ref, err := secret.NewRef(tr.Store, tr.Item)
		if err != nil {
			return nil, nil, err
		}
		pendingMCP = append(pendingMCP, inventory.PendingSecretRef{
			OwnerID: "mcp.auth.token_ref",
			Ref:     ref,
		})
	}
	allRefs := graph.AllSecretReferences(pendingMCP...)
	if len(allRefs) == 0 {
		return nil, pendingMCP, nil
	}
	unique := make([]secret.Ref, 0, len(allRefs))
	seen := make(map[string]bool, len(allRefs))
	for _, sr := range allRefs {
		k := secretRefKey(sr.Ref.Store(), sr.Ref.Item())
		if seen[k] {
			continue
		}
		seen[k] = true
		unique = append(unique, sr.Ref)
	}
	slices.SortFunc(unique, secret.Ref.Compare)
	return unique, pendingMCP, nil
}

func collectDeclaredVaultStores(doc yamlcodec.ConfigDocument) []string {
	if doc.Vault != nil && len(doc.Vault.Stores) > 0 {
		return slices.Sorted(maps.Keys(doc.Vault.Stores))
	}
	if len(doc.Inventory.KnownStores) == 0 {
		return nil
	}
	out := slices.Clone(doc.Inventory.KnownStores)
	slices.Sort(out)
	return slices.Compact(out)
}

func (s *applyState) verifyAllDryLoadSecrets(
	ctx context.Context,
	doc yamlcodec.ConfigDocument,
	refs []secret.Ref,
) (int, error) {
	if len(refs) == 0 {
		return 0, nil
	}
	freshVaults := make(map[string]TargetVaultHandle)
	defer closeHandleMap(freshVaults)

	checked := 0
	for _, ref := range refs {
		if err := ctx.Err(); err != nil {
			return checked, dryLoadWrap(err)
		}
		if s.verifiedSameSlot[secretRefKey(ref.Store(), ref.Item())] {
			checked++
			continue
		}
		v, err := s.resolveDryLoadVault(ctx, doc, ref.Store(), freshVaults)
		if err != nil {
			return checked, dryLoadSecretMissingErr(ref, err)
		}
		checkErr := v.WithSecret(ctx, ref, func(box *secret.SecretBox) error {
			if !box.IsValid() {
				return ErrDryLoadFailed
			}
			return nil
		})
		if checkErr != nil {
			return checked, dryLoadSecretMissingErr(ref, checkErr)
		}
		checked++
	}
	return checked, nil
}

func (s *applyState) resolveDryLoadVault(
	ctx context.Context,
	doc yamlcodec.ConfigDocument,
	storeName string,
	freshVaults map[string]TargetVaultHandle,
) (ports.SecretVault, error) {
	if h, ok := freshVaults[storeName]; ok {
		return h.Vault, nil
	}
	var dto yamlcodec.VaultStoreDTO
	var hasDTO bool
	if doc.Vault != nil {
		dto, hasDTO = doc.Vault.Stores[storeName]
	}
	// 生产默认装配下对 key_file 离线库以全新只读实例冷启动验证：
	// 强制重新通过 osfs.ReadVerifiedPrivateFile 校验 32B vault.key 权限/内容并解包 vault.meta.json。
	if !s.env.customOp && hasDTO && isOfflineStoreKind(dto.Kind) && isKeyFileUnlock(dto.Unlock) {
		return s.openFreshDryLoadHandle(ctx, storeName, dto, freshVaults)
	}
	if h, ok := s.openedVaults[storeName]; ok {
		return h.Vault, nil
	}
	if !hasDTO {
		return nil, i18n.EF(ports.ErrSecretNotFound, i18n.KeyHostVaultStoreNotRegistered, i18n.BoundStr("name", storeName))
	}
	return s.openFreshDryLoadHandle(ctx, storeName, dto, freshVaults)
}

func (s *applyState) openFreshDryLoadHandle(
	ctx context.Context,
	storeName string,
	dto yamlcodec.VaultStoreDTO,
	freshVaults map[string]TargetVaultHandle,
) (ports.SecretVault, error) {
	h, err := s.env.opener(ctx, TargetVaultOpenRequest{
		StoreName: storeName,
		Store:     dto,
		TargetDir: s.env.req.TargetDir,
		HomeDir:   s.env.homeDir,
		ScopedFS:  s.env.req.ScopedFS,
		Entropy:   s.env.entropy,
		Clock:     s.env.clock,
		Env:       s.env.req.Env,
		Process:   s.env.req.Process,
		ForWrite:  false,
	})
	if err != nil {
		return nil, err
	}
	if h.Vault == nil {
		return nil, i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostNilDependency, i18n.Str("field", "TargetVaultHandle.Vault"))
	}
	if isOfflineStoreKind(dto.Kind) && !isKeyFileUnlock(dto.Unlock) && h.Control != nil {
		if s.env.req.TargetPassphraseProvider == nil {
			_ = closeSingleVaultHandle(h)
			return nil, i18n.EF(ports.ErrVaultLocked, i18n.KeyMigrateVaultPassphraseRequired, i18n.BoundStr("store", storeName))
		}
		unlockErr := s.env.req.TargetPassphraseProvider(ctx, storeName, func(pass *secret.SecretBox) error {
			return h.Control.Unlock(ctx, pass)
		})
		if unlockErr != nil {
			_ = closeSingleVaultHandle(h)
			return nil, unlockErr
		}
	}
	freshVaults[storeName] = h
	return h.Vault, nil
}

func closeHandleMap(handles map[string]TargetVaultHandle) {
	for _, name := range slices.Sorted(maps.Keys(handles)) {
		_ = closeSingleVaultHandle(handles[name])
	}
	clear(handles)
}

func dryLoadWrap(cause error) error {
	if errors.Is(cause, ErrDryLoadFailed) {
		return cause
	}
	return i18n.WrapS(ErrDryLoadFailed, cause, i18n.KeyMigrateApplyDryLoadFailed)
}

func dryLoadSecretMissingErr(ref secret.Ref, cause error) error {
	missing := i18n.Wrap(cause, i18n.KeyMigrateApplyDryLoadSecretMissing, i18n.BoundStr("store", ref.Store()), i18n.BoundStr("item", ref.Item()))
	return i18n.WrapS(ErrDryLoadFailed, missing, i18n.KeyMigrateApplyDryLoadFailed)
}

func permMode(raw uint32) fs.FileMode {
	return fs.FileMode(raw)
}
