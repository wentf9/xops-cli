package sshfmt

import (
	"bytes"
	jsonv2 "encoding/json/v2"
	"errors"
	"strings"
	"testing"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/execution"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/i18n"
)

func TestFinishExecOutcome_VaultLockedHintAndPrivNonInteractiveGuard(t *testing.T) {
	defer goleak.VerifyNone(t)

	cat, err := i18n.LoadCatalog()
	if err != nil {
		t.Fatalf("LoadCatalog: %v", err)
	}
	enHint := cat.For(domi18n.LocaleEn).T(i18n.KeyCLIHintVaultLocked)
	zhHint := cat.For(domi18n.LocaleZh).T(i18n.KeyCLIHintVaultLocked)

	outcome, err := execution.NewOutcomeNotStarted(execution.StartPhaseDial, "auth_failed", "secret vault is locked")
	if err != nil {
		t.Fatalf("NewOutcomeNotStarted: %v", err)
	}
	wrappedErr := errors.Join(engine.ErrAuthFailed, engine.ErrVaultLocked)

	for _, tc := range []struct {
		name               string
		locale             domi18n.Locale
		privNonInteractive bool
		wantHint           string
	}{
		{"en_ssh_or_exec", domi18n.LocaleEn, false, enHint},
		{"zh_ssh_or_exec", domi18n.LocaleZh, false, zhHint},
		{"en_priv_non_interactive_vault_locked_not_masked", domi18n.LocaleEn, true, enHint},
		{"zh_priv_non_interactive_vault_locked_not_masked", domi18n.LocaleZh, true, zhHint},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assertExecOutcomeVaultLockedHuman(t, cat, tc.locale, outcome, wrappedErr, tc.privNonInteractive, tc.wantHint)
		})
	}

	assertExecOutcomePrivGuardAndJSON(t, cat, outcome, wrappedErr, enHint)
}

func assertExecOutcomeVaultLockedHuman(
	t *testing.T,
	cat *i18n.Catalog,
	locale domi18n.Locale,
	outcome execution.ExecutionOutcome,
	wrappedErr error,
	privNonInteractive bool,
	wantHint string,
) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	rt := &clikit.Runtime{Stdout: &stdout, Stderr: &stderr, Catalog: cat, Localizer: cat.For(locale)}
	if code := FinishExecOutcomeWithHintsAndTrace(rt, outcome, wrappedErr, "", "", false, "web-1", "", privNonInteractive, clikit.OperationTrace{}); code != clikit.ExitSSHError {
		t.Fatalf("code=%d want %d", code, clikit.ExitSSHError)
	}
	if stdout.Len() != 0 || !strings.Contains(stderr.String(), wantHint) || strings.Contains(stderr.String(), "NOPASSWD") {
		t.Fatalf("vault-locked human exec output mismatch: stdout=%q stderr=%q wantHint=%q", stdout.String(), stderr.String(), wantHint)
	}
}

func assertExecOutcomePrivGuardAndJSON(t *testing.T, cat *i18n.Catalog, outcome execution.ExecutionOutcome, wrappedErr error, enHint string) {
	t.Helper()
	var outPriv, errPriv bytes.Buffer
	rtPriv := &clikit.Runtime{Stdout: &outPriv, Stderr: &errPriv, Catalog: cat, Localizer: cat.For(domi18n.LocaleEn)}
	if code := FinishExecOutcomeWithHintsAndTrace(rtPriv, outcome, engine.ErrAuthFailed, "", "", false, "web-1", "", true, clikit.OperationTrace{}); code != clikit.ExitSSHError {
		t.Fatalf("plain priv auth failed code=%d want %d", code, clikit.ExitSSHError)
	}
	if !strings.Contains(errPriv.String(), "NOPASSWD") || strings.Contains(errPriv.String(), enHint) {
		t.Fatalf("plain priv non-interactive ErrAuthFailed hint mismatch: %q", errPriv.String())
	}

	var outJSON, errJSON bytes.Buffer
	rtJSON := &clikit.Runtime{Stdout: &outJSON, Stderr: &errJSON, Catalog: cat, Localizer: cat.For(domi18n.LocaleEn)}
	if code := FinishExecOutcomeWithHintsAndTrace(rtJSON, outcome, wrappedErr, "", "", true, "web-1", "", true, clikit.OperationTrace{}); code != clikit.ExitSSHError {
		t.Fatalf("json mode code=%d want %d", code, clikit.ExitSSHError)
	}
	if errJSON.Len() != 0 || strings.Contains(outJSON.String(), enHint) {
		t.Fatalf("json mode polluted: stdout=%q stderr=%q", outJSON.String(), errJSON.String())
	}
	var view clikit.ExecOutcomeView
	if err := jsonv2.Unmarshal(outJSON.Bytes(), &view); err != nil || view.OK || view.ErrorCode != "vault_locked" {
		t.Fatalf("json ExecOutcomeView mismatch: err=%v view=%+v raw=%q", err, view, outJSON.String())
	}
}

func TestRenderBatchExecResult_VaultLockedHintDeduplicatedAndJSONClean(t *testing.T) {
	defer goleak.VerifyNone(t)

	cat, err := i18n.LoadCatalog()
	if err != nil {
		t.Fatalf("LoadCatalog: %v", err)
	}
	enLoc := cat.For(domi18n.LocaleEn)
	zhLoc := cat.For(domi18n.LocaleZh)
	enHint := enLoc.T(i18n.KeyCLIHintVaultLocked)
	zhHint := zhLoc.T(i18n.KeyCLIHintVaultLocked)

	// Invalid report path -> delegates to rt.FailWithTrace.
	var zeroRep engine.BatchExecReport
	var outInv, errInv bytes.Buffer
	rtInv := &clikit.Runtime{Stdout: &outInv, Stderr: &errInv, Catalog: cat, Localizer: zhLoc}
	if code := RenderBatchExecResult(rtInv, zeroRep, engine.ErrVaultLocked, false, false); code != clikit.ExitGeneral {
		t.Fatalf("invalid report code=%d want %d", code, clikit.ExitGeneral)
	}
	if !strings.Contains(errInv.String(), zhHint) {
		t.Fatalf("invalid report ZH stderr missing vault-locked hint: %q", errInv.String())
	}

	// Valid report footer helper: node-only ErrVaultLocked (runErr==nil) prints hint once.
	var errNodeOnly bytes.Buffer
	rtNodeOnly := &clikit.Runtime{Stderr: &errNodeOnly, Catalog: cat, Localizer: enLoc}
	if _, override := writeBatchExecFooterErrAndHints(rtNodeOnly, enLoc, nil, true); override {
		t.Fatal("node-only vault locked must not override exit code")
	}
	if got := strings.Count(errNodeOnly.String(), enHint); got != 1 {
		t.Fatalf("node-only vault locked hint count=%d want 1; stderr=%q", got, errNodeOnly.String())
	}

	// Valid report footer helper: both runErr=ErrVaultLocked and hasNodeVaultLocked=true -> deduplicated to 1 hint.
	var errBoth bytes.Buffer
	rtBoth := &clikit.Runtime{Stderr: &errBoth, Catalog: cat, Localizer: enLoc}
	if _, override := writeBatchExecFooterErrAndHints(rtBoth, enLoc, errors.Join(engine.ErrAuthFailed, engine.ErrVaultLocked), true); override {
		t.Fatal("vault locked runErr must not override exit code")
	}
	if got := strings.Count(errBoth.String(), enHint); got != 1 {
		t.Fatalf("deduplicated vault locked hint count=%d want 1; stderr=%q", got, errBoth.String())
	}

	// JSON mode with invalid report -> clean ErrorEnvelope, empty stderr.
	var outJ, errJ bytes.Buffer
	rtJ := &clikit.Runtime{Stdout: &outJ, Stderr: &errJ, Catalog: cat, Localizer: enLoc}
	if code := RenderBatchExecResult(rtJ, zeroRep, engine.ErrVaultLocked, true, false); code != clikit.ExitGeneral {
		t.Fatalf("json invalid report code=%d want %d", code, clikit.ExitGeneral)
	}
	if errJ.Len() != 0 || strings.Contains(outJ.String(), enHint) {
		t.Fatalf("json invalid report polluted: stdout=%q stderr=%q", outJ.String(), errJ.String())
	}
}
