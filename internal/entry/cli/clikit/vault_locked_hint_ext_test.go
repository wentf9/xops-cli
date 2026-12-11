package clikit_test

import (
	"bytes"
	"context"
	jsonv2 "encoding/json/v2"
	"errors"
	"strings"
	"testing"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/i18n"
	"github.com/wentf9/xops-cli/internal/termstyle"
)

func TestRuntime_FailVaultLockedHint_BilingualWrappedAndJSON(t *testing.T) {
	defer goleak.VerifyNone(t)

	cat, err := i18n.LoadCatalog()
	if err != nil {
		t.Fatalf("LoadCatalog: %v", err)
	}
	enHint := cat.For(domi18n.LocaleEn).T(i18n.KeyCLIHintVaultLocked)
	zhHint := cat.For(domi18n.LocaleZh).T(i18n.KeyCLIHintVaultLocked)

	errCases := []struct {
		name         string
		err          error
		wantJSONCode string
	}{
		{
			name:         "direct_engine_vault_locked",
			err:          engine.ErrVaultLocked,
			wantJSONCode: "vault_locked",
		},
		{
			name:         "wrapped_auth_failed_and_vault_locked",
			err:          errors.Join(engine.ErrAuthFailed, domi18n.EF(engine.ErrVaultLocked, domi18n.KeyEngineVaultLocked)),
			wantJSONCode: "vault_locked",
		},
		{
			name:         "wrapped_sentinel_auth_then_vault_locked",
			err:          domi18n.WrapSentinel(engine.ErrAuthFailed, engine.ErrVaultLocked),
			wantJSONCode: "vault_locked",
		},
		{
			name:         "wrapped_ports_vault_locked_sentinel",
			err:          domi18n.WrapSentinel(engine.ErrAuthFailed, domi18n.Sentinel(domi18n.KeyPortsVaultLocked)),
			wantJSONCode: "auth_failed",
		},
	}

	for _, tc := range errCases {
		t.Run(tc.name, func(t *testing.T) {
			assertVaultLockedFailBilingualAndJSON(t, cat, tc.err, tc.wantJSONCode, enHint, zhHint)
		})
	}

	assertNonVaultLockedNoHintAndNilSafety(t, cat, enHint)
}

func assertVaultLockedFailBilingualAndJSON(
	t *testing.T,
	cat *i18n.Catalog,
	targetErr error,
	wantJSONCode, enHint, zhHint string,
) {
	t.Helper()
	if !clikit.IsVaultLockedError(targetErr) {
		t.Fatalf("IsVaultLockedError(%v) = false, want true", targetErr)
	}
	assertVaultLockedHumanFail(t, cat, targetErr, enHint, zhHint)
	assertVaultLockedJSONFail(t, cat, targetErr, wantJSONCode)
}

func assertVaultLockedHumanFail(t *testing.T, cat *i18n.Catalog, targetErr error, enHint, zhHint string) {
	t.Helper()
	var outEN, errEN bytes.Buffer
	rtEN := &clikit.Runtime{Stdout: &outEN, Stderr: &errEN, Catalog: cat, Localizer: cat.For(domi18n.LocaleEn)}
	if code := rtEN.Fail(clikit.ExitSSHError, false, targetErr); code != clikit.ExitSSHError {
		t.Fatalf("EN Fail code=%d, want %d", code, clikit.ExitSSHError)
	}
	if outEN.Len() != 0 || !strings.Contains(errEN.String(), enHint) || strings.Contains(errEN.String(), "\x1b[") {
		t.Fatalf("EN human Fail mismatch: stdout=%q stderr=%q", outEN.String(), errEN.String())
	}

	var errColor bytes.Buffer
	rtColor := &clikit.Runtime{
		Stderr: &errColor, Catalog: cat, Localizer: cat.For(domi18n.LocaleEn),
		PreScannedColor: algebraic.Some(termstyle.ModeAlways),
	}
	_ = rtColor.Fail(clikit.ExitGeneral, false, targetErr)
	if !strings.Contains(errColor.String(), "\x1b[36m"+enHint+"\x1b[0m") {
		t.Fatalf("colored Fail stderr missing cyan hint: %q", errColor.String())
	}

	var outZH, errZH bytes.Buffer
	rtZH := &clikit.Runtime{Stdout: &outZH, Stderr: &errZH, Catalog: cat, Localizer: cat.For(domi18n.LocaleZh)}
	if code := rtZH.Fail(clikit.ExitGeneral, false, targetErr); code != clikit.ExitGeneral {
		t.Fatalf("ZH Fail code=%d, want %d", code, clikit.ExitGeneral)
	}
	if !strings.Contains(errZH.String(), zhHint) || !strings.Contains(errZH.String(), "xops creds unlock") {
		t.Fatalf("ZH human Fail stderr missing localized hint: %q", errZH.String())
	}
}

func assertVaultLockedJSONFail(t *testing.T, cat *i18n.Catalog, targetErr error, wantJSONCode string) {
	t.Helper()
	var outJSON, errJSON bytes.Buffer
	rtJSON := &clikit.Runtime{
		Stdout: &outJSON, Stderr: &errJSON, Catalog: cat, Localizer: cat.For(domi18n.LocaleEn),
		PreScannedColor: algebraic.Some(termstyle.ModeAlways),
	}
	if code := rtJSON.Fail(clikit.ExitGeneral, true, targetErr); code != clikit.ExitGeneral {
		t.Fatalf("JSON Fail code=%d, want %d", code, clikit.ExitGeneral)
	}
	if errJSON.Len() != 0 || strings.Contains(outJSON.String(), "xops creds unlock") || strings.Contains(outJSON.String(), "\x1b[") {
		t.Fatalf("JSON Fail polluted: stdout=%q stderr=%q", outJSON.String(), errJSON.String())
	}
	var env clikit.ErrorEnvelope
	if err := jsonv2.Unmarshal(outJSON.Bytes(), &env); err != nil || env.OK || env.ErrorCode != wantJSONCode {
		t.Fatalf("JSON Fail envelope mismatch: err=%v env=%+v wantCode=%q raw=%q", err, env, wantJSONCode, outJSON.String())
	}
}

func assertNonVaultLockedNoHintAndNilSafety(t *testing.T, cat *i18n.Catalog, enHint string) {
	t.Helper()
	if clikit.IsVaultLockedError(nil) || clikit.IsVaultLockedError(engine.ErrAuthFailed) || clikit.IsVaultLockedError(engine.ErrNotFound) {
		t.Fatal("IsVaultLockedError must be false for nil / non-vault-locked errors")
	}
	var errBuf bytes.Buffer
	rt := &clikit.Runtime{Stderr: &errBuf, Catalog: cat, Localizer: cat.For(domi18n.LocaleEn)}
	_ = rt.Fail(clikit.ExitGeneral, false, engine.ErrAuthFailed)
	if strings.Contains(errBuf.String(), enHint) {
		t.Fatalf("plain ErrAuthFailed must not emit vault-locked hint: %q", errBuf.String())
	}

	errBuf.Reset()
	rt.WriteErrorHints(engine.ErrVaultLocked)
	if strings.TrimSpace(errBuf.String()) != enHint {
		t.Fatalf("direct WriteErrorHints mismatch: got=%q want=%q", errBuf.String(), enHint)
	}

	var nilRT *clikit.Runtime
	nilRT.WriteErrorHints(engine.ErrVaultLocked)
	(&clikit.Runtime{}).WriteErrorHints(engine.ErrVaultLocked)
	rt.WriteErrorHints(nil)
}

func TestRuntime_WithEngine_NotConfiguredReturnsExitGeneral(t *testing.T) {
	defer goleak.VerifyNone(t)

	cat, err := i18n.LoadCatalog()
	if err != nil {
		t.Fatalf("LoadCatalog: %v", err)
	}
	cfgErr := i18n.EF(clikit.ErrNotConfigured, i18n.KeyCmdConfigNotInitialized, i18n.BoundStr("path", "/home/u/.xops/config.yaml"))
	legacyErr := i18n.EF(clikit.ErrNotConfigured, i18n.KeyCmdConfigNotInitializedWithLegacy,
		i18n.BoundStr("path", "/home/u/.xops/config.yaml"), i18n.BoundStr("legacy", "/home/u/.xops/xops_config.yaml"))

	for _, tc := range []struct {
		name    string
		loc     domi18n.Locale
		err     error
		wantSub []string
	}{
		{"en_missing", domi18n.LocaleEn, cfgErr, []string{"/home/u/.xops/config.yaml", "xops init"}},
		{"zh_missing", domi18n.LocaleZh, cfgErr, []string{"未找到配置文件", "xops init"}},
		{"en_legacy", domi18n.LocaleEn, legacyErr, []string{"xops init", "xops-migrate", "xops_config.yaml"}},
		{"zh_legacy", domi18n.LocaleZh, legacyErr, []string{"xops init", "xops-migrate", "旧版 ≤ v0.16.0 配置"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assertWithEngineNotConfiguredHuman(t, cat, tc.loc, tc.err, tc.wantSub)
		})
	}
	assertWithEngineNotConfiguredJSONAndFallback(t, cat, cfgErr)
}

func assertWithEngineNotConfiguredHuman(t *testing.T, cat *i18n.Catalog, loc domi18n.Locale, factoryErr error, wantSub []string) {
	t.Helper()
	var outBuf, errBuf bytes.Buffer
	fnCalled := false
	rt := &clikit.Runtime{
		Stdout: &outBuf, Stderr: &errBuf, Catalog: cat, Localizer: cat.For(loc),
		EngineFactory: func(context.Context, clikit.EngineInitOptions) (clikit.EngineHandle, error) {
			return clikit.EngineHandle{}, factoryErr
		},
	}
	code := rt.WithEngine(context.Background(), clikit.EngineInitOptions{}, clikit.ExitSSHError, false, func(clikit.EngineClients) int {
		fnCalled = true
		return clikit.ExitOK
	})
	if code != clikit.ExitGeneral || fnCalled || outBuf.Len() != 0 {
		t.Fatalf("WithEngine(not_configured human): code=%d fnCalled=%v out=%q err=%q", code, fnCalled, outBuf.String(), errBuf.String())
	}
	for _, sub := range wantSub {
		if !strings.Contains(errBuf.String(), sub) {
			t.Fatalf("stderr missing %q: %q", sub, errBuf.String())
		}
	}
}

func assertWithEngineNotConfiguredJSONAndFallback(t *testing.T, cat *i18n.Catalog, cfgErr error) {
	t.Helper()
	var outJSON, errJSON bytes.Buffer
	rtJSON := &clikit.Runtime{
		Stdout: &outJSON, Stderr: &errJSON, Catalog: cat, Localizer: cat.For(domi18n.LocaleEn),
		EngineFactory: func(context.Context, clikit.EngineInitOptions) (clikit.EngineHandle, error) {
			return clikit.EngineHandle{}, cfgErr
		},
	}
	if code := rtJSON.WithEngine(context.Background(), clikit.EngineInitOptions{}, clikit.ExitSSHError, true, func(clikit.EngineClients) int {
		t.Fatal("callback must not run on EngineFactory error")
		return clikit.ExitOK
	}); code != clikit.ExitGeneral {
		t.Fatalf("WithEngine(not_configured json): code=%d, want %d", code, clikit.ExitGeneral)
	}
	var env clikit.ErrorEnvelope
	if err := jsonv2.Unmarshal(outJSON.Bytes(), &env); err != nil || env.OK || env.ExitCode != clikit.ExitGeneral || env.ErrorCode != "not_configured" {
		t.Fatalf("JSON not_configured envelope mismatch: err=%v env=%+v raw=%q", err, env, outJSON.String())
	}

	var outOther, errOther bytes.Buffer
	rtOther := &clikit.Runtime{
		Stdout: &outOther, Stderr: &errOther, Catalog: cat, Localizer: cat.For(domi18n.LocaleEn),
		EngineFactory: func(context.Context, clikit.EngineInitOptions) (clikit.EngineHandle, error) {
			return clikit.EngineHandle{}, engine.ErrAuthFailed
		},
	}
	if code := rtOther.WithEngine(context.Background(), clikit.EngineInitOptions{}, clikit.ExitSSHError, false, func(clikit.EngineClients) int {
		return clikit.ExitOK
	}); code != clikit.ExitSSHError {
		t.Fatalf("WithEngine(non-not_configured): code=%d, want failCode=%d", code, clikit.ExitSSHError)
	}
}
