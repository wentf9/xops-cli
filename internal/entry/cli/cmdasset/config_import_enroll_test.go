package cmdasset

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
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/i18n"
)

type spyConfigImportEnrollClient struct {
	calls   int
	lastReq engine.ImportEnrollRequest
	res     engine.ImportEnrollResult
	err     error
}

func (s *spyConfigImportEnrollClient) PlanImport(context.Context, engine.ImportRequest) (engine.ImportPreview, error) {
	return algebraic.Zero[engine.ImportPreview](), errors.New("unexpected PlanImport call")
}

func (s *spyConfigImportEnrollClient) ApplyImport(context.Context, engine.ImportRequest) (engine.ImportResult, error) {
	return algebraic.Zero[engine.ImportResult](), errors.New("unexpected ApplyImport call")
}

func (s *spyConfigImportEnrollClient) ImportWithPasswordEnroll(_ context.Context, req engine.ImportEnrollRequest) (engine.ImportEnrollResult, error) {
	s.calls++
	s.lastReq = req
	return s.res, s.err
}

func newEnrollTestRuntime(t *testing.T, loc domi18n.Locale, stdin string, spy *spyConfigImportEnrollClient) (*clikit.Runtime, *bytes.Buffer, *bytes.Buffer, *int) {
	t.Helper()
	cat, err := i18n.LoadCatalog()
	if err != nil {
		t.Fatalf("LoadCatalog: %v", err)
	}
	var outBuf, errBuf bytes.Buffer
	factoryCalls := 0
	rt := &clikit.Runtime{
		Stdin:     strings.NewReader(stdin),
		Stdout:    &outBuf,
		Stderr:    &errBuf,
		Catalog:   cat,
		Localizer: cat.For(loc),
		Hooks: clikit.SubEntryHooks{
			ReadOperatorFile: func(_ context.Context, _ pathalg.LocalSourcePath, _ pathalg.SymlinkPolicy, _ int64) ([]byte, error) {
				return []byte("name,host,user,password\nweb-1,192.0.2.1,ops,pw\n"), nil
			},
		},
		EngineFactory: func(context.Context, clikit.EngineInitOptions) (clikit.EngineHandle, error) {
			factoryCalls++
			return clikit.EngineHandle{
				Inventory: spy,
				Close:     func(context.Context) error { return nil },
			}, nil
		},
	}
	return rt, &outBuf, &errBuf, &factoryCalls
}

func TestRunConfigImportEnroll_ValidationAndStrictAgentDeny(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	cases := []struct {
		name     string
		args     []string
		stdin    string
		wantCode int
	}{
		{"store_without_enroll", []string{"import", "--store", "vault1", "--format", "csv"}, "name,host\n", clikit.ExitUsage},
		{"empty_store", []string{"import", "--enroll-passwords", "--store", " ", "--format", "csv"}, "name,host\n", clikit.ExitUsage},
		{"follow_includes", []string{"import", "--enroll-passwords", "--follow-includes", "/tmp/a.csv"}, "", clikit.ExitUsage},
		{"openssh_format", []string{"import", "--enroll-passwords", "--format", "openssh", "--stdin"}, "Host a\n", clikit.ExitUsage},
		{"strict_agent_denied", []string{"import", "--enroll-passwords", "--policy", "strict_agent", "--format", "csv", "--stdin"}, "name,host,user,password\n", clikit.ExitSSHError},
	}
	for _, tc := range cases {
		spy := &spyConfigImportEnrollClient{}
		rt, _, errBuf, factoryCalls := newEnrollTestRuntime(t, domi18n.LocaleEn, tc.stdin, spy)
		code := RunConfig(ctx, rt, tc.args)
		if code != tc.wantCode {
			t.Fatalf("%s: exit=%d want=%d stderr=%q", tc.name, code, tc.wantCode, errBuf.String())
		}
		if *factoryCalls != 0 || spy.calls != 0 {
			t.Fatalf("%s: must fail before engine init (factory=%d spy=%d)", tc.name, *factoryCalls, spy.calls)
		}
	}
	spyGlobal := &spyConfigImportEnrollClient{}
	rtGlobal, _, errGlobal, callsGlobal := newEnrollTestRuntime(t, domi18n.LocaleEn, "name,host,user,password\n", spyGlobal)
	rtGlobal.Global.Policy = engine.PolicyProfileStrictAgent
	if code := RunConfig(ctx, rtGlobal, []string{"import", "--enroll-passwords", "--format", "csv", "--stdin"}); code != clikit.ExitSSHError {
		t.Fatalf("global strict_agent exit=%d want=%d stderr=%q", code, clikit.ExitSSHError, errGlobal.String())
	}
	if *callsGlobal != 0 || spyGlobal.calls != 0 {
		t.Fatalf("global strict_agent must fail before engine init")
	}
}

func TestRunConfigImportEnroll_RenderPlanApplyHintAndFailureStates(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	rev, err := engine.ParseRevision("rev-7")
	if err != nil {
		t.Fatal(err)
	}
	rep := inventory.ImportReport{SourceFormat: "csv", AddCount: 1}

	planRes, err := engine.NewImportEnrollResult(engine.ImportEnrollResultSpec{
		TargetStore:       "primary",
		PlanOnly:          true,
		BaseRevision:      algebraic.Some(rev),
		Revision:          algebraic.Some(rev),
		Report:            rep,
		PasswordsToEnroll: 2,
	})
	if err != nil {
		t.Fatal(err)
	}
	spyPlan := &spyConfigImportEnrollClient{res: planRes}
	rtPlan, outPlan, errPlan, _ := newEnrollTestRuntime(t, domi18n.LocaleEn, "", spyPlan)
	if code := RunConfig(ctx, rtPlan, []string{"import", "/tmp/hosts.csv", "--enroll-passwords", "--store", "primary", "--plan"}); code != clikit.ExitOK {
		t.Fatalf("plan failed: code=%d stderr=%q", code, errPlan.String())
	}
	if !spyPlan.lastReq.PlanOnly || spyPlan.lastReq.TargetStore != "primary" || spyPlan.lastReq.Format != "csv" {
		t.Fatalf("unexpected forwarded request: %+v", spyPlan.lastReq)
	}
	if !strings.Contains(outPlan.String(), "2") || !strings.Contains(outPlan.String(), "primary") {
		t.Fatalf("plan output missing count/store: %q", outPlan.String())
	}
	if errPlan.Len() != 0 {
		t.Fatalf("plan must not emit cleanup hint on stderr: %q", errPlan.String())
	}

	applyRes, err := engine.NewImportEnrollResult(engine.ImportEnrollResultSpec{
		TargetStore:       "primary",
		Applied:           true,
		BaseRevision:      algebraic.Some(rev),
		Revision:          algebraic.Some(rev),
		Report:            rep,
		PasswordsToEnroll: 1,
		EnrolledPasswords: 1,
		ReusedPasswords:   1,
		OldSecretsDeleted: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	spyFile := &spyConfigImportEnrollClient{res: applyRes}
	rtFile, outFile, errFile, _ := newEnrollTestRuntime(t, domi18n.LocaleEn, "", spyFile)
	if code := RunConfig(ctx, rtFile, []string{"import", "/tmp/hosts.csv", "--enroll-passwords", "--json"}); code != clikit.ExitOK {
		t.Fatalf("file apply failed: code=%d stderr=%q", code, errFile.String())
	}
	var doc struct {
		OK                bool   `json:"ok"`
		Applied           bool   `json:"applied"`
		TargetStore       string `json:"target_store"`
		EnrolledPasswords int    `json:"enrolled_passwords"`
		ReusedPasswords   int    `json:"reused_passwords"`
		OldSecretsDeleted int    `json:"old_secrets_deleted"`
	}
	if err := jsonv2.Unmarshal(outFile.Bytes(), &doc); err != nil {
		t.Fatalf("unmarshal apply json: %v raw=%q", err, outFile.String())
	}
	if !doc.OK || !doc.Applied || doc.TargetStore != "primary" || doc.EnrolledPasswords != 1 || doc.ReusedPasswords != 1 || doc.OldSecretsDeleted != 1 {
		t.Fatalf("unexpected apply json: %+v", doc)
	}
	if errFile.Len() == 0 {
		t.Fatal("live file apply with enrolled_passwords > 0 must print cleanup hint to stderr")
	}

	spyStdin := &spyConfigImportEnrollClient{res: applyRes}
	rtStdin, _, errStdin, _ := newEnrollTestRuntime(t, domi18n.LocaleEn, "name,host,user,password\nweb-1,192.0.2.1,ops,pw\n", spyStdin)
	if code := RunConfig(ctx, rtStdin, []string{"import", "--enroll-passwords", "--format", "csv", "--stdin"}); code != clikit.ExitOK {
		t.Fatalf("stdin apply failed: code=%d stderr=%q", code, errStdin.String())
	}
	if errStdin.Len() != 0 {
		t.Fatalf("stdin apply must not print local-file cleanup hint: %q", errStdin.String())
	}

	compRes, err := engine.NewImportEnrollResult(engine.ImportEnrollResultSpec{
		TargetStore: "primary",
		Compensated: true,
		Report:      rep,
	})
	if err != nil {
		t.Fatal(err)
	}
	spyComp := &spyConfigImportEnrollClient{res: compRes, err: errors.New("cas conflict")}
	rtComp, outComp, _, _ := newEnrollTestRuntime(t, domi18n.LocaleEn, "", spyComp)
	if code := RunConfig(ctx, rtComp, []string{"import", "/tmp/hosts.csv", "--enroll-passwords"}); code != clikit.ExitGeneral {
		t.Fatalf("compensated failure exit=%d want=%d", code, clikit.ExitGeneral)
	}
	if !strings.Contains(strings.ToLower(outComp.String()), "rollback complete") {
		t.Fatalf("compensated output missing localized rollback text: %q", outComp.String())
	}

	uncRes, err := engine.NewImportEnrollResult(engine.ImportEnrollResultSpec{
		TargetStore:         "primary",
		UncertainDurability: true,
		DoNotRetry:          true,
		Report:              rep,
	})
	if err != nil {
		t.Fatal(err)
	}
	spyUnc := &spyConfigImportEnrollClient{res: uncRes, err: engine.ErrUncertainDurability}
	rtUnc, outUnc, _, _ := newEnrollTestRuntime(t, domi18n.LocaleEn, "", spyUnc)
	if code := RunConfig(ctx, rtUnc, []string{"import", "/tmp/hosts.csv", "--enroll-passwords", "--json"}); code != clikit.ExitGeneral {
		t.Fatalf("uncertain durability exit=%d want=%d", code, clikit.ExitGeneral)
	}
	var uncDoc struct {
		OK                  bool `json:"ok"`
		UncertainDurability bool `json:"uncertain_durability"`
		DoNotRetry          bool `json:"do_not_retry"`
	}
	if err := jsonv2.Unmarshal(outUnc.Bytes(), &uncDoc); err != nil {
		t.Fatalf("unmarshal uncertain json: %v raw=%q", err, outUnc.String())
	}
	if uncDoc.OK || !uncDoc.UncertainDurability || !uncDoc.DoNotRetry {
		t.Fatalf("unexpected uncertain json: %+v", uncDoc)
	}
}

func TestRunConfigImportEnroll_RenderSyncNoOpDryRunAndFailedSummaries(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	rev, err := engine.ParseRevision("rev-9")
	if err != nil {
		t.Fatal(err)
	}

	syncNoOpRes, err := engine.NewImportEnrollResult(engine.ImportEnrollResultSpec{
		TargetStore:     "primary",
		Applied:         false,
		BaseRevision:    algebraic.Some(rev),
		Revision:        algebraic.Some(rev),
		ReusedPasswords: 2,
		Report:          inventory.ImportReport{SourceFormat: "xlsx", UnchangedCount: 2},
	})
	if err != nil {
		t.Fatal(err)
	}
	rtNoOp, outNoOp, _, _ := newEnrollTestRuntime(t, domi18n.LocaleZh, "", &spyConfigImportEnrollClient{res: syncNoOpRes})
	if code := RunConfig(ctx, rtNoOp, []string{"import", "/tmp/hosts.xlsx", "--enroll-passwords", "--sync"}); code != clikit.ExitOK {
		t.Fatalf("sync noop failed: code=%d out=%q", code, outNoOp.String())
	}
	if !strings.Contains(outNoOp.String(), "同步完成（xlsx，无变更）") || strings.Contains(outNoOp.String(), "试运行") {
		t.Fatalf("sync noop must render sync no-changes summary instead of dry-run: %q", outNoOp.String())
	}

	syncDryRes, err := engine.NewImportEnrollResult(engine.ImportEnrollResultSpec{
		TargetStore:       "primary",
		DryRun:            true,
		BaseRevision:      algebraic.Some(rev),
		PasswordsToEnroll: 1,
		Report:            inventory.ImportReport{SourceFormat: "xlsx", AddCount: 1},
	})
	if err != nil {
		t.Fatal(err)
	}
	rtDry, outDry, _, _ := newEnrollTestRuntime(t, domi18n.LocaleZh, "", &spyConfigImportEnrollClient{res: syncDryRes})
	if code := RunConfig(ctx, rtDry, []string{"import", "/tmp/hosts.xlsx", "--enroll-passwords", "--sync", "--dry-run"}); code != clikit.ExitOK {
		t.Fatalf("sync dry-run failed: code=%d out=%q", code, outDry.String())
	}
	if !strings.Contains(outDry.String(), "同步试运行（xlsx）") {
		t.Fatalf("sync dry-run must render sync dry-run summary: %q", outDry.String())
	}

	compRes, err := engine.NewImportEnrollResult(engine.ImportEnrollResultSpec{
		TargetStore: "primary",
		Compensated: true,
		Report:      inventory.ImportReport{SourceFormat: "csv", AddCount: 1},
	})
	if err != nil {
		t.Fatal(err)
	}
	rtFail, outFail, _, _ := newEnrollTestRuntime(t, domi18n.LocaleEn, "", &spyConfigImportEnrollClient{res: compRes, err: errors.New("cas conflict")})
	if code := RunConfig(ctx, rtFail, []string{"import", "/tmp/hosts.csv", "--enroll-passwords"}); code != clikit.ExitGeneral {
		t.Fatalf("compensated failure exit=%d want=%d", code, clikit.ExitGeneral)
	}
	if !strings.Contains(outFail.String(), "import failed (csv)") || strings.Contains(outFail.String(), "dry-run") {
		t.Fatalf("compensated failure must render failed summary instead of dry-run: %q", outFail.String())
	}
}
