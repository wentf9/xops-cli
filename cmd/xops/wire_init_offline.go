package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/core/osfs"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/host/pathwire"
	"github.com/wentf9/xops-cli/internal/host/store"
	"github.com/wentf9/xops-cli/internal/host/sys"
	"github.com/wentf9/xops-cli/internal/host/vault/offline"
	"github.com/wentf9/xops-cli/internal/i18n"
	"github.com/wentf9/xops-cli/internal/termstyle"
)

const (
	initMaxUnlockModeAttempts = 3
	initKeyFileReadMaxBytes   = 4096
	initVaultMetaFileName     = "vault.meta.json"
)

func inspectExistingOfflineVault(
	ctx context.Context,
	vaultDir pathalg.LocalDir,
	deps vaultWireDeps,
) (string, bool, error) {
	clk := deps.Clock
	if clk == nil {
		clk = sys.NewSystemClock()
	}
	probeVault, err := offline.NewVault(offline.Spec{
		ScopedFS:   deps.ScopedFS,
		RootDir:    vaultDir,
		Entropy:    deps.Entropy,
		Clock:      clk,
		StoreNames: []string{defaultOfflineStoreName},
		UnlockMode: offline.UnlockModePassphrase,
	})
	if err != nil {
		return "", false, i18n.Wrap(err, i18n.KeyCmdInitComponentFailed, i18n.Msg("component", i18n.NewMessage(i18n.KeyCmdCompDefaultOfflineVault)))
	}
	defer func() { _ = probeVault.Close() }()
	rep, err := probeVault.Inspect(ctx)
	if errors.Is(err, ports.ErrNotFound) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	switch rep.UnlockMode() {
	case ports.VaultUnlockModePassphrase:
		return string(offline.UnlockModePassphrase), true, nil
	case ports.VaultUnlockModeKeyFile:
		return string(offline.UnlockModeKeyFile), true, nil
	default:
		return "", false, ports.ErrCorruptData
	}
}

func initPassphraseOfflineVault(
	ctx context.Context,
	ui ports.InteractionPort,
	deps vaultWireDeps,
) (*offline.Vault, error) {
	offVault, _, err := instantiateOfflineVault(defaultOfflineStoreName, store.VaultStoreDTO{
		Kind:   defaultOfflineStoreKind,
		Unlock: string(offline.UnlockModePassphrase),
	}, deps)
	if err != nil {
		return nil, err
	}
	passReq, confirmReq, err := buildInitPassphrasePrompts()
	if err != nil {
		_ = offVault.Close()
		return nil, err
	}
	initErr := ui.PromptSecret(ctx, passReq, func(first *secret.SecretBox) error {
		return ui.PromptSecret(ctx, confirmReq, func(second *secret.SecretBox) error {
			if !first.Equal(second) {
				return domi18n.EF(engine.ErrInvalidRequest, domi18n.KeyUCCredPassphraseDiff)
			}
			return offVault.Init(ctx, first)
		})
	})
	if initErr != nil {
		_ = offVault.Close()
		return nil, initErr
	}
	return offVault, nil
}

func initKeyFileOfflineVault(
	ctx context.Context,
	configKeyFile string,
	deps vaultWireDeps,
) (*offline.Vault, error) {
	offVault, _, err := instantiateOfflineVault(defaultOfflineStoreName, store.VaultStoreDTO{
		Kind:    defaultOfflineStoreKind,
		Unlock:  string(offline.UnlockModeKeyFile),
		KeyFile: configKeyFile,
	}, deps)
	if err != nil {
		return nil, err
	}
	if err := offVault.InitWithKeyFile(ctx); err != nil {
		_ = offVault.Close()
		return nil, err
	}
	return offVault, nil
}

func buildInitPassphrasePrompts() (ports.SecretPromptRequest, ports.SecretPromptRequest, error) {
	passTitle := i18n.NewMessage(i18n.KeyInteractVaultInitTitle)
	passBody := i18n.NewMessage(i18n.KeyInteractVaultMasterPrompt)
	passReq, err := ports.NewSecretPromptRequest(ports.SecretPromptRequestSpec{
		Title:        passTitle.Canonical(),
		Prompt:       passBody.Canonical(),
		Subject:      defaultOfflineStoreName,
		AllowEmpty:   false,
		AllowAskpass: false,
		TitleMessage: algebraic.Some(passTitle),
		BodyMessage:  algebraic.Some(passBody),
	})
	if err != nil {
		return algebraic.Zero[ports.SecretPromptRequest](), algebraic.Zero[ports.SecretPromptRequest](), err
	}
	confirmTitle := i18n.NewMessage(i18n.KeyInteractVaultConfirmTitle)
	confirmBody := i18n.NewMessage(i18n.KeyInteractVaultConfirmPrompt)
	confirmReq, err := ports.NewSecretPromptRequest(ports.SecretPromptRequestSpec{
		Title:        confirmTitle.Canonical(),
		Prompt:       confirmBody.Canonical(),
		Subject:      defaultOfflineStoreName,
		AllowEmpty:   false,
		AllowAskpass: false,
		TitleMessage: algebraic.Some(confirmTitle),
		BodyMessage:  algebraic.Some(confirmBody),
	})
	if err != nil {
		return algebraic.Zero[ports.SecretPromptRequest](), algebraic.Zero[ports.SecretPromptRequest](), err
	}
	return passReq, confirmReq, nil
}

func splitInitKeyFilePath(raw string, stateDir, homeDir pathalg.LocalDir) (pathalg.LocalDir, pathalg.LocalRootedDest, error) {
	kfDir, kfDest, err := pathwire.SplitScopedFilePath(raw, stateDir, homeDir)
	if err != nil {
		return algebraic.Zero[pathalg.LocalDir](), algebraic.Zero[pathalg.LocalRootedDest](), i18n.WrapS(
			engine.ErrInvalidRequest,
			err,
			i18n.KeyCmdInvalidDirPath,
			i18n.Msg("target", i18n.NewMessage(i18n.KeyCmdTargetVaultKeyFile, i18n.BoundStr("name", defaultOfflineStoreName))),
			i18n.BoundStr("path", raw),
		)
	}
	return kfDir, kfDest, nil
}

func ensureKeyFileProvisioned(
	scopedFS ports.ScopedRootFS,
	entropy ports.Entropy,
	kfDir pathalg.LocalDir,
	kfDest pathalg.LocalRootedDest,
) (bool, error) {
	if err := scopedFS.EnsureRoot(kfDir, 0o700); err != nil {
		return false, err
	}
	rawKey := make([]byte, offline.KeyFileBytes)
	defer clear(rawKey)
	if _, err := io.ReadFull(entropy, rawKey); err != nil {
		return false, domi18n.WrapSentinel(ports.ErrEntropyShortRead, err)
	}
	err := writeKeyFileExclusive(scopedFS, kfDir, kfDest, rawKey)
	if errors.Is(err, ports.ErrAlreadyExists) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if tightener, ok := scopedFS.(ports.PermissionTightener); ok {
		if tErr := tightener.TightenOwnerOnly(kfDir, algebraic.Some(kfDest)); tErr != nil {
			removeKeyFile(scopedFS, kfDir, kfDest)
			return false, tErr
		}
	}
	return true, nil
}

func writeKeyFileExclusive(
	scopedFS ports.ScopedRootFS,
	kfDir pathalg.LocalDir,
	kfDest pathalg.LocalRootedDest,
	rawKey []byte,
) error {
	return scopedFS.WithRoot(kfDir, func(root ports.RootHandle) error {
		if parent, hasParent := kfDest.Parent(); hasParent {
			if mErr := root.MkdirAll(parent, 0o700); mErr != nil {
				return mErr
			}
		}
		return root.CreateExclusive(kfDest, 0o600, func(w io.Writer) error {
			n, wErr := w.Write(rawKey)
			if wErr == nil && n != len(rawKey) {
				return io.ErrShortWrite
			}
			return wErr
		})
	})
}

func verifyExistingKeyFile(scopedFS ports.ScopedRootFS, kfDir pathalg.LocalDir, kfDest pathalg.LocalRootedDest) error {
	limits, err := ports.NewReadLimits(initKeyFileReadMaxBytes)
	if err != nil {
		return err
	}
	return osfs.ReadVerifiedPrivateFile(scopedFS, kfDir, kfDest, limits, func(keyBox *secret.SecretBox) error {
		if !keyBox.IsValid() || keyBox.Len() != offline.KeyFileBytes {
			return domi18n.EF(
				engine.ErrInvalidRequest,
				domi18n.KeyCommonMismatch,
				domi18n.Str("field", "key_file_bytes"),
				domi18n.Str("expected", "32"),
				domi18n.Int("actual", keyBox.Len()),
			)
		}
		return nil
	})
}

func removeVaultMeta(scopedFS ports.ScopedRootFS, vaultDir pathalg.LocalDir) {
	if scopedFS == nil || !vaultDir.IsValid() {
		return
	}
	md, err := pathalg.ParseLocalRootedDest(initVaultMetaFileName)
	if err != nil {
		return
	}
	_ = scopedFS.WithRoot(vaultDir, func(root ports.RootHandle) error {
		return root.Remove(md)
	})
}

func removeKeyFile(scopedFS ports.ScopedRootFS, kfDir pathalg.LocalDir, kfDest pathalg.LocalRootedDest) {
	if scopedFS == nil || !kfDir.IsValid() || !kfDest.IsValid() {
		return
	}
	_ = scopedFS.WithRoot(kfDir, func(root ports.RootHandle) error {
		return root.Remove(kfDest)
	})
}

func promptInitUnlockMode(
	ctx context.Context,
	ui ports.InteractionPort,
	promptOut io.Writer,
	loc *i18n.Localizer,
	styler termstyle.Styler,
	fallbackUsed bool,
) (string, error) {
	if fallbackUsed {
		_, _ = fmt.Fprintln(promptOut, styler.Warn(loc.T(i18n.KeyCmdInitOfflineFallbackBanner)))
	}
	_, _ = fmt.Fprintln(promptOut, strings.TrimRight(loc.T(i18n.KeyCmdInitUnlockModeRiskGuide), "\n"))

	titleMsg := i18n.NewMessage(i18n.KeyCmdInitUnlockModeTitle)
	bodyMsg := i18n.NewMessage(i18n.KeyCmdInitUnlockModePrompt)
	promptReq, err := ports.NewTextPromptRequest(ports.TextPromptRequestSpec{
		Title: titleMsg.Canonical(), Prompt: bodyMsg.Canonical(), AllowEmpty: true,
		TitleMessage: algebraic.Some(titleMsg), BodyMessage: algebraic.Some(bodyMsg),
	})
	if err != nil {
		return "", err
	}
	for attempt := range initMaxUnlockModeAttempts {
		raw, pErr := ui.PromptText(ctx, promptReq)
		if pErr != nil {
			return "", pErr
		}
		switch strings.ToLower(strings.TrimSpace(raw)) {
		case "1", string(offline.UnlockModePassphrase):
			return string(offline.UnlockModePassphrase), nil
		case "2", string(offline.UnlockModeKeyFile):
			return string(offline.UnlockModeKeyFile), nil
		default:
			_, _ = fmt.Fprintln(promptOut, styler.Error(loc.T(i18n.KeyCmdInitUnlockModeInvalid)))
			if attempt == initMaxUnlockModeAttempts-1 {
				return "", i18n.EF(engine.ErrInvalidRequest, i18n.KeyCmdInitUnlockModeInvalid)
			}
		}
	}
	return "", i18n.EF(engine.ErrInvalidRequest, i18n.KeyCmdInitUnlockModeInvalid)
}

func mapInitErr(err error) error {
	if err == nil {
		return nil
	}
	err = mapPortsErr(err)
	switch {
	case errors.Is(err, ports.ErrInteractionCanceled) && !errors.Is(err, engine.ErrInteractionCanceled):
		return domi18n.WrapSentinel(engine.ErrInteractionCanceled, err)
	case errors.Is(err, ports.ErrInteractionUnavailable) && !errors.Is(err, engine.ErrInteractionUnavailable):
		return domi18n.WrapSentinel(engine.ErrInteractionUnavailable, err)
	case errors.Is(err, ports.ErrInvalidArgument) && !errors.Is(err, engine.ErrInvalidRequest):
		return domi18n.WrapSentinel(engine.ErrInvalidRequest, err)
	default:
		return err
	}
}
