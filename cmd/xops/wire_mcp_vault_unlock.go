package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/entry/cli"
	"github.com/wentf9/xops-cli/internal/entry/mcpcmd"
	"github.com/wentf9/xops-cli/internal/host/sys"
	"github.com/wentf9/xops-cli/internal/host/sys/interact"
	"github.com/wentf9/xops-cli/internal/i18n"
)

const maxMCPUnlockPassphraseBytes = 1024

type mcpUnlockTarget struct {
	name   string
	ctrl   ports.VaultControlPort
	status ports.VaultStatus
}

// unlockMCPStartupVaults 仅在 MCP 启动引导阶段（绑定监听之前）完成口令离线库的进程内只读解锁，不暴露交互适配器给 MCP 运行时。
func unlockMCPStartupVaults(
	ctx context.Context,
	rt *wiredRuntime,
	req cli.MCPStartRequest,
	loc *i18n.Localizer,
) error {
	if ctx == nil {
		return ports.ErrNilContext
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	envName := strings.TrimSpace(req.UnlockPassphraseEnv)
	if req.UnlockPassphraseStdin && envName != "" {
		return i18n.EF(cli.ErrUsage, i18n.KeyCLIMCPUnlockSourcesExclusive)
	}
	effTransport, err := resolveEffectiveMCPTransport(rt, req)
	if err != nil {
		return err
	}
	if req.UnlockPassphraseStdin && effTransport != mcpcmd.TransportHTTP {
		return i18n.EF(cli.ErrUsage, i18n.KeyCLIMCPUnlockStdinForbidsStdio)
	}
	targets, err := resolveMCPUnlockTargets(ctx, rt, req.UnlockStores)
	if err != nil {
		return err
	}
	return dispatchMCPUnlockChannel(ctx, effTransport, rt.engineCfg.Runtime.Env, req, envName, targets, loc)
}

func dispatchMCPUnlockChannel(
	ctx context.Context,
	effTransport mcpcmd.TransportKind,
	env ports.EnvPort,
	req cli.MCPStartRequest,
	envName string,
	targets []mcpUnlockTarget,
	loc *i18n.Localizer,
) error {
	if len(targets) == 0 {
		if req.UnlockPassphraseStdin || envName != "" {
			return i18n.EF(engine.ErrInvalidRequest, i18n.KeyCmdMCPUnlockNoPassphraseStores)
		}
		return nil
	}
	if req.UnlockPassphraseStdin {
		return unlockMCPTargetFromStdin(ctx, targets, req.Stdin, req.Stderr, loc)
	}
	if envName != "" {
		return unlockMCPTargetFromEnv(ctx, targets, env, envName, req.Stderr, loc)
	}
	if ui := buildMCPBootstrapInteraction(effTransport, req, loc); ui != nil {
		return unlockMCPTargetsInteractive(ctx, targets, ui, req.Stderr, loc)
	}
	if req.UnlockVault {
		return i18n.EF(engine.ErrInteractionUnavailable, i18n.KeyCmdMCPUnlockTTYUnavailable)
	}
	writeMCPUnlockLine(req.Stderr, loc, i18n.KeyCmdMCPUnlockWarnLocked, i18n.BoundStr("stores", strings.Join(mcpUnlockTargetNames(targets), ", ")))
	return nil
}

func resolveEffectiveMCPTransport(rt *wiredRuntime, req cli.MCPStartRequest) (mcpcmd.TransportKind, error) {
	yamlBase, err := mcpDTOToLaunchOptions(rt.mcpDoc, rt.stateDir, rt.homeDir)
	if err != nil {
		return mcpcmd.TransportInvalid, err
	}
	resolved, err := mcpcmd.ResolveLaunchOptions(yamlBase, req.Overrides)
	if err != nil {
		return mcpcmd.TransportInvalid, err
	}
	return resolved.Transport, nil
}

func resolveMCPUnlockTargets(
	ctx context.Context,
	rt *wiredRuntime,
	requested []string,
) ([]mcpUnlockTarget, error) {
	ordered, byName := collectControlledMCPVaults(rt)
	if len(requested) > 0 {
		return resolveExplicitMCPUnlockTargets(ctx, requested, byName)
	}
	var locked []mcpUnlockTarget
	for _, name := range ordered {
		ctrl := byName[name]
		st, err := ctrl.Status(ctx)
		if err != nil {
			return nil, err
		}
		if st.State() == ports.VaultStateLocked && st.EffectiveUnlockMode() == ports.VaultUnlockModePassphrase {
			locked = append(locked, mcpUnlockTarget{name: name, ctrl: ctrl, status: st})
		}
	}
	return locked, nil
}

func resolveExplicitMCPUnlockTargets(
	ctx context.Context,
	requested []string,
	byName map[string]ports.VaultControlPort,
) ([]mcpUnlockTarget, error) {
	seen := make(map[string]struct{}, len(requested))
	var targets []mcpUnlockTarget
	for _, raw := range requested {
		name := strings.TrimSpace(raw)
		if name == "" {
			continue
		}
		if _, dup := seen[name]; dup {
			continue
		}
		seen[name] = struct{}{}
		target, include, err := resolveOneExplicitMCPUnlockTarget(ctx, name, byName)
		if err != nil {
			return nil, err
		}
		if include {
			targets = append(targets, target)
		}
	}
	return targets, nil
}

func resolveOneExplicitMCPUnlockTarget(
	ctx context.Context,
	name string,
	byName map[string]ports.VaultControlPort,
) (mcpUnlockTarget, bool, error) {
	ctrl, ok := byName[name]
	if !ok || ctrl == nil {
		return mcpUnlockTarget{}, false, i18n.EF(engine.ErrNotFound, i18n.KeyCmdMCPUnlockStoreNotFound, i18n.BoundStr("store", name))
	}
	st, err := ctrl.Status(ctx)
	if err != nil {
		return mcpUnlockTarget{}, false, err
	}
	if st.EffectiveUnlockMode() != ports.VaultUnlockModePassphrase {
		return mcpUnlockTarget{}, false, i18n.EF(
			engine.ErrInvalidRequest,
			i18n.KeyCmdMCPUnlockStoreNotPassphrase,
			i18n.BoundStr("store", name),
			i18n.Str("mode", st.EffectiveUnlockMode().String()),
		)
	}
	if st.State() == ports.VaultStateUninitialized {
		return mcpUnlockTarget{}, false, ports.ErrNotFound
	}
	if st.State() != ports.VaultStateLocked {
		return mcpUnlockTarget{}, false, nil
	}
	return mcpUnlockTarget{name: name, ctrl: ctrl, status: st}, true, nil
}

func collectControlledMCPVaults(rt *wiredRuntime) ([]string, map[string]ports.VaultControlPort) {
	if router := rt.engineCfg.Vault.ControlRouter; router != nil {
		names := router.ControlledStores()
		byName := make(map[string]ports.VaultControlPort, len(names))
		ordered := make([]string, 0, len(names))
		for _, name := range names {
			if ctrl, err := router.ControlFor(name); err == nil && ctrl != nil {
				byName[name] = ctrl
				ordered = append(ordered, name)
			}
		}
		slices.Sort(ordered)
		return ordered, byName
	}
	if ctrl := rt.engineCfg.Vault.Control; ctrl != nil {
		name := strings.TrimSpace(rt.engineCfg.Vault.DefaultStore)
		if name == "" {
			name = defaultOfflineStoreName
		}
		return []string{name}, map[string]ports.VaultControlPort{name: ctrl}
	}
	return nil, nil
}

func unlockMCPTargetFromStdin(
	ctx context.Context,
	targets []mcpUnlockTarget,
	stdin io.Reader,
	stderr io.Writer,
	loc *i18n.Localizer,
) error {
	if len(targets) != 1 {
		return errMCPUnlockMultiStore(targets)
	}
	raw, err := readMCPPassphraseStdinLine(ctx, stdin)
	if err != nil {
		return err
	}
	defer clear(raw[:cap(raw)])
	trimmed := bytes.TrimRight(raw, "\r\n")
	if err := secret.WithBytes(trimmed, func(box *secret.SecretBox) error {
		return targets[0].ctrl.Unlock(ctx, box)
	}); err != nil {
		return err
	}
	writeMCPUnlockLine(stderr, loc, i18n.KeyCmdMCPUnlockSuccess, i18n.BoundStr("store", targets[0].name))
	return nil
}

func readMCPPassphraseStdinLine(ctx context.Context, r io.Reader) ([]byte, error) {
	if r == nil {
		return nil, i18n.EF(engine.ErrInvalidRequest, i18n.KeyCmdMCPUnlockStdinEmpty)
	}
	raw, err := scanMCPPassphraseLine(ctx, r)
	if err != nil {
		return nil, err
	}
	trimmed := bytes.TrimRight(raw, "\r\n")
	if len(trimmed) > maxMCPUnlockPassphraseBytes {
		clear(raw[:cap(raw)])
		return nil, i18n.EF(engine.ErrLimitExceeded, i18n.KeyCmdMCPUnlockStdinTooLarge, i18n.Int("max", maxMCPUnlockPassphraseBytes))
	}
	if len(trimmed) == 0 {
		clear(raw[:cap(raw)])
		return nil, i18n.EF(engine.ErrInvalidRequest, i18n.KeyCmdMCPUnlockStdinEmpty)
	}
	return raw, nil
}

func scanMCPPassphraseLine(ctx context.Context, r io.Reader) ([]byte, error) {
	raw := make([]byte, 0, maxMCPUnlockPassphraseBytes+2)
	var one [1]byte
	defer clear(one[:])
	for {
		if err := ctx.Err(); err != nil {
			clear(raw[:cap(raw)])
			return nil, err
		}
		n, err := r.Read(one[:])
		if n > 0 {
			done, appErr := appendMCPPassphraseByte(&raw, one[0])
			if appErr != nil {
				return nil, appErr
			}
			if done {
				return raw, nil
			}
		}
		if errors.Is(err, io.EOF) {
			return raw, nil
		}
		if err != nil {
			clear(raw[:cap(raw)])
			return nil, err
		}
	}
}

func appendMCPPassphraseByte(raw *[]byte, b byte) (bool, error) {
	if b == '\n' {
		return true, nil
	}
	if len(*raw) >= maxMCPUnlockPassphraseBytes+2 {
		clear((*raw)[:cap(*raw)])
		return false, i18n.EF(engine.ErrLimitExceeded, i18n.KeyCmdMCPUnlockStdinTooLarge, i18n.Int("max", maxMCPUnlockPassphraseBytes))
	}
	*raw = append(*raw, b)
	return false, nil
}

func unlockMCPTargetFromEnv(
	ctx context.Context,
	targets []mcpUnlockTarget,
	env ports.EnvPort,
	envName string,
	stderr io.Writer,
	loc *i18n.Localizer,
) error {
	if len(targets) != 1 {
		return errMCPUnlockMultiStore(targets)
	}
	if env == nil {
		return i18n.EF(engine.ErrInvalidConfig, i18n.KeyCmdEnvNotInitialized)
	}
	val, ok := env.LookupEnv(envName)
	if !ok || val == "" {
		return i18n.EF(engine.ErrInvalidRequest, i18n.KeyCmdMCPUnlockEnvEmpty, i18n.BoundStr("env", envName))
	}
	raw := []byte(val)
	defer clear(raw)
	if err := secret.WithBytes(raw, func(box *secret.SecretBox) error {
		return targets[0].ctrl.Unlock(ctx, box)
	}); err != nil {
		return err
	}
	writeMCPUnlockLine(stderr, loc, i18n.KeyCmdMCPUnlockSuccess, i18n.BoundStr("store", targets[0].name))
	return nil
}

func buildMCPBootstrapInteraction(
	effTransport mcpcmd.TransportKind,
	req cli.MCPStartRequest,
	loc *i18n.Localizer,
) *interact.Interaction {
	inFile, inOK := req.Stdin.(*os.File)
	stderrFile, errOK := req.Stderr.(*os.File)
	if !inOK || !errOK || inFile == nil || stderrFile == nil {
		return nil
	}
	var ui *interact.Interaction
	switch effTransport {
	case mcpcmd.TransportHTTP:
		ui = buildMCPHTTPBootstrapInteraction(inFile, stderrFile)
	case mcpcmd.TransportStdio:
		if req.UnlockVault && inFile == os.Stdin && stderrFile == os.Stderr {
			ui = interact.NewTTYInteractionWithOut(stderrFile)
		}
	default:
		return nil
	}
	if ui == nil {
		return nil
	}
	ui.SetLocalizer(loc)
	ui.SetAskpassConfig(interact.AskpassConfig{Disabled: true})
	if !ui.CanInteract() {
		return nil
	}
	return ui
}

func buildMCPHTTPBootstrapInteraction(inFile, stderrFile *os.File) *interact.Interaction {
	inTTY := sys.IsStreamTTY(inFile)
	errTTY := sys.IsStreamTTY(stderrFile)
	if !inTTY && !errTTY {
		return nil
	}
	if inFile == os.Stdin && stderrFile == os.Stderr {
		return interact.NewTTYInteractionWithOut(stderrFile)
	}
	if !inTTY || !errTTY {
		return nil
	}
	ui, err := interact.NewFileInteraction(inFile, stderrFile)
	if err != nil {
		return nil
	}
	return ui
}

func unlockMCPTargetsInteractive(
	ctx context.Context,
	targets []mcpUnlockTarget,
	ui *interact.Interaction,
	stderr io.Writer,
	loc *i18n.Localizer,
) error {
	for _, target := range targets {
		titleMsg := domi18n.NewMessage(domi18n.KeyUCCredVaultUnlockTitle)
		bodyMsg := domi18n.NewMessage(domi18n.KeyUCCredVaultUnlockPrompt, domi18n.BoundStr("store", target.name))
		promptReq, err := ports.NewSecretPromptRequest(ports.SecretPromptRequestSpec{
			Title:        titleMsg.Canonical(),
			Prompt:       bodyMsg.Canonical(),
			Subject:      target.name,
			AllowEmpty:   false,
			AllowAskpass: false,
			TitleMessage: algebraic.Some(titleMsg),
			BodyMessage:  algebraic.Some(bodyMsg),
		})
		if err != nil {
			return domi18n.WrapSentinel(engine.ErrInvalidRequest, err)
		}
		if err := promptUnlockMCPTarget(ctx, target, ui, promptReq); err != nil {
			return err
		}
		writeMCPUnlockLine(stderr, loc, i18n.KeyCmdMCPUnlockSuccess, i18n.BoundStr("store", target.name))
	}
	return nil
}

func promptUnlockMCPTarget(
	ctx context.Context,
	target mcpUnlockTarget,
	ui *interact.Interaction,
	promptReq ports.SecretPromptRequest,
) error {
	promptCtx := ctx
	if pt, ok := target.status.PromptTimeout().Get(); ok && pt.IsPositive() {
		var cancel context.CancelFunc
		promptCtx, cancel = context.WithTimeout(ctx, pt.Std())
		defer cancel()
	}
	return ui.PromptSecret(promptCtx, promptReq, func(box *secret.SecretBox) error {
		return target.ctrl.Unlock(ctx, box)
	})
}

func errMCPUnlockMultiStore(targets []mcpUnlockTarget) error {
	return i18n.EF(
		engine.ErrInvalidRequest,
		i18n.KeyCmdMCPUnlockMultiStoreNeedFlag,
		i18n.BoundStr("stores", strings.Join(mcpUnlockTargetNames(targets), ", ")),
	)
}

func mcpUnlockTargetNames(targets []mcpUnlockTarget) []string {
	names := make([]string, 0, len(targets))
	for _, t := range targets {
		names = append(names, t.name)
	}
	return names
}

func writeMCPUnlockLine(w io.Writer, loc *i18n.Localizer, id domi18n.MessageID, args ...domi18n.Param) {
	if w == nil {
		return
	}
	var text string
	if loc != nil && loc.IsValid() {
		text = loc.T(id, args...)
	} else if defLoc, err := i18n.DefaultLocalizer(); err == nil && defLoc.IsValid() {
		text = defLoc.T(id, args...)
	} else {
		text = domi18n.NewMessage(id, args...).Canonical()
	}
	_, _ = fmt.Fprintln(w, text)
}
