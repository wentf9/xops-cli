package cmdasset_test

import (
	"bytes"
	"context"
	jsonv2 "encoding/json/v2"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/entry/cli/cmdasset"
	"github.com/wentf9/xops-cli/internal/entry/cli/cmdasset/internal/assetfmt"
	"github.com/wentf9/xops-cli/internal/i18n"
	"github.com/wentf9/xops-cli/internal/termstyle"
)

func TestRunVault_UnlockSessionHint_BilingualColorAndJSON(t *testing.T) {
	defer goleak.VerifyNone(t)

	cat, err := i18n.LoadCatalog()
	if err != nil {
		t.Fatalf("LoadCatalog: %v", err)
	}
	enHint := cat.For(domi18n.LocaleEn).T(i18n.KeyCLIVaultUnlockSessionHint)
	zhHint := cat.For(domi18n.LocaleZh).T(i18n.KeyCLIVaultUnlockSessionHint)
	passStatus := mustDecodeStatus(t, `{"state":"unlocked","known_stores":["offline"],"unlock_mode":"passphrase"}`)
	stub := &m2AssetStub{vaultStatusResp: passStatus}

	cases := []struct {
		name         string
		locale       domi18n.Locale
		args         []string
		wantHeadline string
		wantHint     string
	}{
		{
			name:         "en_default_store",
			locale:       domi18n.LocaleEn,
			args:         []string{"unlock"},
			wantHeadline: "Vault unlocked",
			wantHint:     enHint,
		},
		{
			name:         "en_named_store",
			locale:       domi18n.LocaleEn,
			args:         []string{"unlock", "--store", "offline"},
			wantHeadline: "Vault store offline unlocked",
			wantHint:     enHint,
		},
		{
			name:         "zh_default_store",
			locale:       domi18n.LocaleZh,
			args:         []string{"unlock"},
			wantHeadline: "凭据库已解锁",
			wantHint:     zhHint,
		},
		{
			name:         "zh_named_store",
			locale:       domi18n.LocaleZh,
			args:         []string{"unlock", "--store", "offline"},
			wantHeadline: "凭据库存储 offline 已解锁",
			wantHint:     zhHint,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rt, out, errBuf := newM2AssetRuntime(stub, cat.For(tc.locale))
			if code := cmdasset.RunVault(context.Background(), rt, tc.args); code != clikit.ExitOK {
				t.Fatalf("vault %v failed: code=%d stderr=%q", tc.args, code, errBuf.String())
			}
			if errBuf.Len() != 0 {
				t.Fatalf("vault %v unexpected stderr: %q", tc.args, errBuf.String())
			}
			lines := strings.Split(strings.TrimSuffix(out.String(), "\n"), "\n")
			if len(lines) != 2 || lines[0] != tc.wantHeadline || lines[1] != tc.wantHint {
				t.Fatalf("vault %v output lines mismatch:\ngot =%q\nwant=[%q %q]", tc.args, lines, tc.wantHeadline, tc.wantHint)
			}
		})
	}

	assertUnlockColorAndInitIsolation(t, cat, stub, enHint)
	assertUnlockJSONClean(t, cat, stub)
	assertUnlockSuppressesSessionHintForKeyFileAndNonInteractive(t, cat, enHint)
}

func assertUnlockSuppressesSessionHintForKeyFileAndNonInteractive(t *testing.T, cat *i18n.Catalog, enHint string) {
	t.Helper()
	kfStatus := mustDecodeStatus(t, `{"state":"unlocked","known_stores":["offline"],"unlock_mode":"key_file"}`)
	niStatus := mustDecodeStatus(t, `{"state":"unlocked","known_stores":["offline"],"unlock_mode":"passphrase","non_interactive":true}`)
	for _, tc := range []struct {
		name string
		st   engine.VaultStatus
		args []string
		want string
	}{
		{"key_file_default", kfStatus, []string{"unlock"}, "Vault unlocked"},
		{"key_file_named", kfStatus, []string{"unlock", "--store", "offline"}, "Vault store offline unlocked"},
		{"passphrase_non_interactive", niStatus, []string{"unlock", "--store", "offline"}, "Vault store offline unlocked"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rt, out, errBuf := newM2AssetRuntime(&m2AssetStub{vaultStatusResp: tc.st}, cat.For(domi18n.LocaleEn))
			if code := cmdasset.RunVault(context.Background(), rt, tc.args); code != clikit.ExitOK {
				t.Fatalf("vault %v failed: code=%d stderr=%q", tc.args, code, errBuf.String())
			}
			if strings.Contains(out.String(), enHint) || strings.TrimSpace(out.String()) != tc.want {
				t.Fatalf("%s must not emit session agent hint: got=%q want=%q", tc.name, out.String(), tc.want)
			}
		})
	}
}

func assertUnlockColorAndInitIsolation(t *testing.T, cat *i18n.Catalog, stub *m2AssetStub, enHint string) {
	t.Helper()
	rtCol, outCol, errCol := newM2AssetRuntime(stub, cat.For(domi18n.LocaleEn))
	rtCol.PreScannedColor = algebraic.Some(termstyle.ModeAlways)
	if code := cmdasset.RunVault(context.Background(), rtCol, []string{"unlock", "--color=always"}); code != clikit.ExitOK {
		t.Fatalf("vault unlock --color=always failed: code=%d stderr=%q", code, errCol.String())
	}
	gotCol := outCol.String()
	if !strings.Contains(gotCol, "\x1b[32mVault unlocked\x1b[0m\n") || !strings.Contains(gotCol, "\x1b[36m"+enHint+"\x1b[0m\n") {
		t.Fatalf("vault unlock colored output mismatch: %q", gotCol)
	}
	rtPlain, outPlain, _ := newM2AssetRuntime(stub, cat.For(domi18n.LocaleEn))
	if code := cmdasset.RunVault(context.Background(), rtPlain, []string{"unlock", "--color=never"}); code != clikit.ExitOK {
		t.Fatalf("vault unlock --color=never failed: code=%d", code)
	}
	assertStripLinesEqual(t, "vault unlock", gotCol, outPlain.String())

	rtInit, outInit, _ := newM2AssetRuntime(stub, cat.For(domi18n.LocaleEn))
	if code := cmdasset.RunVault(context.Background(), rtInit, []string{"init"}); code != clikit.ExitOK {
		t.Fatalf("vault init failed: code=%d", code)
	}
	if strings.Contains(outInit.String(), enHint) || strings.TrimSpace(outInit.String()) != "Vault initialized" {
		t.Fatalf("vault init must not emit unlock session hint: %q", outInit.String())
	}
}

func assertUnlockJSONClean(t *testing.T, cat *i18n.Catalog, stub *m2AssetStub) {
	t.Helper()
	for _, tc := range []struct {
		args      []string
		wantStore string
	}{
		{args: []string{"unlock", "--json"}, wantStore: ""},
		{args: []string{"unlock", "--store", "offline", "--json"}, wantStore: "offline"},
	} {
		rt, out, errBuf := newM2AssetRuntime(stub, cat.For(domi18n.LocaleEn))
		rt.PreScannedColor = algebraic.Some(termstyle.ModeAlways)
		if code := cmdasset.RunVault(context.Background(), rt, tc.args); code != clikit.ExitOK {
			t.Fatalf("vault %v failed: code=%d stderr=%q", tc.args, code, errBuf.String())
		}
		if errBuf.Len() != 0 {
			t.Fatalf("vault %v JSON stderr must be empty: %q", tc.args, errBuf.String())
		}
		if strings.Contains(out.String(), "Session cached") || strings.Contains(out.String(), "\x1b[") {
			t.Fatalf("vault %v JSON stdout polluted: %q", tc.args, out.String())
		}
		var view struct {
			OK     bool   `json:"ok"`
			Action string `json:"action"`
			Store  string `json:"store"`
		}
		if err := jsonv2.Unmarshal(out.Bytes(), &view); err != nil {
			t.Fatalf("vault %v invalid JSON: err=%v raw=%q", tc.args, err, out.String())
		}
		if !view.OK || view.Action != "vault_unlock" || view.Store != tc.wantStore {
			t.Fatalf("vault %v JSON fields mismatch: %+v wantStore=%q", tc.args, view, tc.wantStore)
		}
	}
}

func TestRenderSagaResult_VaultLockedHintInBothBranchesAndJSONClean(t *testing.T) {
	defer goleak.VerifyNone(t)

	cat, err := i18n.LoadCatalog()
	if err != nil {
		t.Fatalf("LoadCatalog: %v", err)
	}
	enHint := cat.For(domi18n.LocaleEn).T(i18n.KeyCLIHintVaultLocked)
	zhHint := cat.For(domi18n.LocaleZh).T(i18n.KeyCLIHintVaultLocked)

	for _, tc := range []struct {
		name     string
		locale   domi18n.Locale
		runErr   error
		wantHint string
	}{
		{"pre_stage_fail_en", domi18n.LocaleEn, engine.ErrVaultLocked, enHint},
		{"uncertain_saga_text_zh", domi18n.LocaleZh, errors.Join(engine.ErrUncertainDurability, engine.ErrVaultLocked), zhHint},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assertSagaVaultLockedHumanAndJSON(t, cat, tc.locale, tc.runErr, tc.wantHint)
		})
	}
}

func assertSagaVaultLockedHumanAndJSON(t *testing.T, cat *i18n.Catalog, locale domi18n.Locale, runErr error, wantHint string) {
	t.Helper()
	var zeroRes engine.SagaResult
	var out, errBuf bytes.Buffer
	rt := &clikit.Runtime{Stdout: &out, Stderr: &errBuf, Catalog: cat, Localizer: cat.For(locale), ShutdownTimeout: time.Second}
	if code := assetfmt.RenderSagaResult(rt, "rotate_secret", zeroRes, runErr, false); code != clikit.ExitGeneral {
		t.Fatalf("RenderSagaResult human code=%d want %d", code, clikit.ExitGeneral)
	}
	if !strings.Contains(errBuf.String(), wantHint) {
		t.Fatalf("RenderSagaResult human stderr missing hint:\ngot=%q\nwant=%q", errBuf.String(), wantHint)
	}

	var outJ, errJ bytes.Buffer
	rtJ := &clikit.Runtime{Stdout: &outJ, Stderr: &errJ, Catalog: cat, Localizer: cat.For(locale), ShutdownTimeout: time.Second}
	if codeJ := assetfmt.RenderSagaResult(rtJ, "rotate_secret", zeroRes, runErr, true); codeJ != clikit.ExitGeneral {
		t.Fatalf("RenderSagaResult json code=%d want %d", codeJ, clikit.ExitGeneral)
	}
	if errJ.Len() != 0 || strings.Contains(outJ.String(), wantHint) {
		t.Fatalf("RenderSagaResult json polluted: stdout=%q stderr=%q", outJ.String(), errJ.String())
	}
	var decoded map[string]any
	if err := jsonv2.Unmarshal(outJ.Bytes(), &decoded); err != nil {
		t.Fatalf("RenderSagaResult json invalid: err=%v raw=%q", err, outJ.String())
	}
}

type totpUnlockOrderStub struct {
	*p3AssetStub
	events    []string
	unlockErr error
}

func (s *totpUnlockOrderStub) EnsureVaultStoreUnlockedInteractive(_ context.Context, store string) error {
	s.events = append(s.events, "unlock:"+store)
	return s.unlockErr
}

//xops:syncclosure
//xops:borrowed
func (s *totpUnlockOrderStub) WithPromptedSecret(_ context.Context, prompt engine.SecretPromptRequest, fn func(box *secret.SecretBox) error) error {
	s.events = append(s.events, "prompt")
	s.promptedSecret = true
	s.lastPromptReq = prompt
	return secret.WithBytes([]byte("JBSWY3DPEHPK3PXP"), func(box *secret.SecretBox) error {
		return fn(box)
	})
}

func (s *totpUnlockOrderStub) EnrollTOTP(ctx context.Context, req engine.EnrollTOTPRequest,
	//xops:borrowed
	seed *secret.SecretBox,
) (engine.EnrollTOTPResult, error) {
	s.events = append(s.events, "enroll")
	return s.p3AssetStub.EnrollTOTP(ctx, req, seed)
}

type totpUnlockWithDefaultStoreStub struct {
	*totpUnlockOrderStub
	defaultStore string
}

func (s *totpUnlockWithDefaultStoreStub) DefaultVaultStore() string {
	return s.defaultStore
}

func TestRunVaultEnrollTOTP_PreUnlocksBeforePromptingSeed(t *testing.T) {
	defer goleak.VerifyNone(t)

	cases := []struct {
		name         string
		args         []string
		defaultStore string
		withDefault  bool
		unlockErr    error
		wantCode     int
		wantEvents   []string
	}{
		{
			name:       "explicit_ref_store",
			args:       []string{"enroll-totp", "ops-id", "--ref", "offline/totp_seed"},
			wantCode:   clikit.ExitOK,
			wantEvents: []string{"unlock:offline", "prompt", "enroll"},
		},
		{
			name:       "explicit_store_flag",
			args:       []string{"enroll-totp", "ops-id", "--store", "secondary"},
			wantCode:   clikit.ExitOK,
			wantEvents: []string{"unlock:secondary", "prompt", "enroll"},
		},
		{
			name:         "default_store_provider_fallback",
			args:         []string{"enroll-totp", "ops-id"},
			defaultStore: "offline",
			withDefault:  true,
			wantCode:     clikit.ExitOK,
			wantEvents:   []string{"unlock:offline", "prompt", "enroll"},
		},
		{
			name:       "empty_store_fallback_without_provider",
			args:       []string{"enroll-totp", "ops-id"},
			wantCode:   clikit.ExitOK,
			wantEvents: []string{"unlock:", "prompt", "enroll"},
		},
		{
			name:       "unlock_error_aborts_before_prompt",
			args:       []string{"enroll-totp", "ops-id", "--store", "offline"},
			unlockErr:  engine.ErrVaultLocked,
			wantCode:   clikit.ExitGeneral,
			wantEvents: []string{"unlock:offline"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			base := &p3AssetStub{}
			orderStub := &totpUnlockOrderStub{p3AssetStub: base, unlockErr: tc.unlockErr}
			var runner any = orderStub
			if tc.withDefault {
				runner = &totpUnlockWithDefaultStoreStub{totpUnlockOrderStub: orderStub, defaultStore: tc.defaultStore}
			}
			rt, _, errBuf := newP3AssetRuntime(t, base, domi18n.LocaleEn)
			rt.EngineFactory = func(context.Context, clikit.EngineInitOptions) (clikit.EngineHandle, error) {
				return assetHandle(runner), nil
			}
			code := cmdasset.RunVault(context.Background(), rt, tc.args)
			if code != tc.wantCode {
				t.Fatalf("enroll-totp %v code=%d want %d stderr=%q", tc.args, code, tc.wantCode, errBuf.String())
			}
			if !slices.Equal(orderStub.events, tc.wantEvents) {
				t.Fatalf("enroll-totp %v call order mismatch:\ngot =%v\nwant=%v", tc.args, orderStub.events, tc.wantEvents)
			}
			if tc.unlockErr != nil && base.promptedSecret {
				t.Fatal("unlock 失败后严禁再提示输入 TOTP 种子")
			}
		})
	}
}
