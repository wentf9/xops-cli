package main

import (
	"context"
	"slices"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/entry/muxdaemon"
	"github.com/wentf9/xops-cli/internal/i18n"
)

type interactiveVaultTargetResolver interface {
	ResolveTarget(ctx context.Context, req engine.ResolveTargetRequest) (engine.ResolvedTarget, error)
}

type interactiveVaultController interface {
	ControlledStores() []string
	VaultStatus(ctx context.Context, req engine.VaultOpRequest) (engine.VaultStatus, error)
	VaultUnlockInteractive(ctx context.Context, req engine.InteractiveVaultOpRequest) error
}

var (
	_ interactiveVaultTargetResolver = (*engine.SessionFacade)(nil)
	_ interactiveVaultController     = (*engine.VaultFacade)(nil)
)

func unlockInteractiveVaults(
	ctx context.Context,
	resolver interactiveVaultTargetResolver,
	vault interactiveVaultController,
	interaction ports.InteractionPort,
	spec muxdaemon.HandshakeSpec,
	knownStores []string,
	requireExplicitStore bool,
) error {
	if !spec.InteractiveDetach || interaction == nil || !interaction.CanInteract() || resolver == nil || vault == nil {
		return nil
	}
	referencedStores := resolveTargetReferencedStores(ctx, resolver, spec)
	if len(referencedStores) == 0 {
		return nil
	}
	return unlockReferencedLockedVaults(ctx, vault, referencedStores, knownStores, requireExplicitStore)
}

func resolveTargetReferencedStores(ctx context.Context, resolver interactiveVaultTargetResolver, spec muxdaemon.HandshakeSpec) []string {
	resolved, rErr := resolver.ResolveTarget(ctx, engine.ResolveTargetRequest{
		Target:          spec.TargetSpec,
		CLIOptions:      spec.CLIOptions,
		AllowDNSResolve: true,
		AllowAdHocRules: true,
	})
	if rErr != nil {
		return nil
	}
	return engine.CollectReferencedVaultStores(resolved)
}

func unlockReferencedLockedVaults(
	ctx context.Context,
	vault interactiveVaultController,
	stores []string,
	knownStores []string,
	requireExplicitStore bool,
) error {
	controlled := vault.ControlledStores()
	checked := make(map[string]bool)
	tryUnlock := func(storeName string) (bool, error) {
		if checked[storeName] {
			return true, nil
		}
		st, sErr := vault.VaultStatus(ctx, engine.VaultOpRequest{Store: storeName})
		if sErr != nil {
			return false, sErr
		}
		checked[storeName] = true
		if st.State() == ports.VaultStateLocked && st.EffectiveUnlockMode() == ports.VaultUnlockModePassphrase && !st.NonInteractive() {
			if err := unlockSingleInteractiveVault(ctx, vault, storeName); err != nil {
				return true, err
			}
		}
		return true, nil
	}

	for _, storeName := range stores {
		if err := unlockSingleStore(ctx, storeName, controlled, knownStores, requireExplicitStore, tryUnlock); err != nil {
			return err
		}
	}
	return nil
}

func unlockSingleStore(
	ctx context.Context,
	storeName string,
	controlled []string,
	knownStores []string,
	requireExplicitStore bool,
	tryUnlock func(string) (bool, error),
) error {
	if storeName != "" && slices.Contains(controlled, storeName) {
		matched, err := tryUnlock(storeName)
		if matched || ctx.Err() != nil {
			return err
		}
		return nil
	}
	if storeName != "" && slices.Contains(knownStores, storeName) {
		return nil
	}
	matched, err := tryUnlock("")
	if matched || ctx.Err() != nil {
		return err
	}
	if !requireExplicitStore && slices.Contains(controlled, "offline") {
		offMatched, offErr := tryUnlock("offline")
		if offMatched || ctx.Err() != nil {
			return offErr
		}
	}
	return nil
}

func unlockSingleInteractiveVault(ctx context.Context, client interactiveVaultController, store string) error {
	titleMsg := i18n.NewMessage(i18n.KeyInteractVaultUnlockTitle)
	bodyMsg := i18n.NewMessage(i18n.KeyInteractVaultMasterPrompt)
	subject := "vault"
	if store != "" {
		subject = store
	}
	prompt, pErr := ports.NewSecretPromptRequest(ports.SecretPromptRequestSpec{
		Title:        titleMsg.Canonical(),
		Prompt:       bodyMsg.Canonical(),
		Subject:      subject,
		TitleMessage: algebraic.Some(titleMsg),
		BodyMessage:  algebraic.Some(bodyMsg),
	})
	if pErr != nil {
		return pErr
	}
	return client.VaultUnlockInteractive(ctx, engine.InteractiveVaultOpRequest{Store: store, Prompt: prompt})
}
