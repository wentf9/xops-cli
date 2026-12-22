package cmdasset

import (
	"bytes"
	"context"
	jsonv2 "encoding/json/v2"
	"io"
	"strings"
	"testing"
	"unicode"

	"go.uber.org/goleak"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/entry/cli/cmdasset/internal/assetconfig"
	"github.com/wentf9/xops-cli/internal/entry/cli/cmdasset/internal/assetfmt"
	"github.com/wentf9/xops-cli/internal/i18n"
	"github.com/wentf9/xops-cli/internal/termstyle"
)

func TestRenderImportReportText_BilingualLabelsAndWarnings(t *testing.T) {
	defer goleak.VerifyNone(t)

	cat, err := i18n.LoadCatalog()
	if err != nil {
		t.Fatalf("LoadCatalog 失败: %v", err)
	}
	rev, err := engine.ParseRevision("rev-1")
	if err != nil {
		t.Fatalf("ParseRevision 失败: %v", err)
	}
	warn, err := inventory.NewImportWarning("duplicate_host", "web-1", "skipped duplicate")
	if err != nil {
		t.Fatalf("NewImportWarning 失败: %v", err)
	}
	rep := inventory.ImportReport{
		SourceFormat: "csv",
		AddCount:     1,
		Warnings:     []inventory.ImportWarning{warn},
	}

	var zhPlanBuf, zhImportBuf, enPlanBuf bytes.Buffer
	zhLoc := cat.For(domi18n.LocaleZh)
	enLoc := cat.For(domi18n.LocaleEn)

	assetfmt.RenderImportReportText(zhLoc, &zhPlanBuf, i18n.KeyCLIConfigImportLabelPlan, rev, false, rep)
	assetfmt.RenderImportReportText(zhLoc, &zhImportBuf, i18n.KeyCLIConfigImportLabelImport, rev, true, rep)
	assetfmt.RenderImportReportText(enLoc, &enPlanBuf, i18n.KeyCLIConfigImportLabelPlan, rev, false, rep)

	zhPlan := zhPlanBuf.String()
	if !strings.Contains(zhPlan, "预检计划") || !strings.Contains(zhPlan, "[警告]") {
		t.Fatalf("中文 plan 摘要缺少本地化标签: %q", zhPlan)
	}
	if strings.Contains(zhPlan, "[warn]") || strings.Contains(zhPlan, "plan (") {
		t.Fatalf("中文 plan 摘要不得泄露英文标签: %q", zhPlan)
	}
	if !strings.Contains(zhImportBuf.String(), "导入完成（csv）") {
		t.Fatalf("中文 import 摘要缺少本地化标签: %q", zhImportBuf.String())
	}
	if !strings.Contains(enPlanBuf.String(), "Plan (csv)") || !strings.Contains(enPlanBuf.String(), "[warn]") {
		t.Fatalf("英文 plan 摘要契约失配: %q", enPlanBuf.String())
	}

	var zhSyncNoOp, zhSyncDryRun, zhFail, enSyncNoOp, enFail bytes.Buffer
	xlsxRep := inventory.ImportReport{SourceFormat: "xlsx", UnchangedCount: 3}
	assetfmt.RenderImportReportTextWithMode(zhLoc, &zhSyncNoOp, i18n.KeyCLIConfigImportLabelSync, assetfmt.ImportRenderNoChanges, rev, xlsxRep)
	assetfmt.RenderImportReportTextWithMode(zhLoc, &zhSyncDryRun, i18n.KeyCLIConfigImportLabelSync, assetfmt.ImportRenderDryRun, rev, xlsxRep)
	assetfmt.RenderImportReportTextWithMode(zhLoc, &zhFail, i18n.KeyCLIConfigImportLabelImport, assetfmt.ImportRenderFailed, rev, xlsxRep)
	assetfmt.RenderImportReportTextWithMode(enLoc, &enSyncNoOp, i18n.KeyCLIConfigImportLabelSync, assetfmt.ImportRenderNoChanges, rev, xlsxRep)
	assetfmt.RenderImportReportTextWithMode(enLoc, &enFail, i18n.KeyCLIConfigImportLabelImport, assetfmt.ImportRenderFailed, rev, xlsxRep)

	if !strings.Contains(zhSyncNoOp.String(), "同步完成（xlsx，无变更）") || strings.Contains(zhSyncNoOp.String(), "试运行") {
		t.Fatalf("中文同步无变更摘要失配: %q", zhSyncNoOp.String())
	}
	if !strings.Contains(zhSyncDryRun.String(), "同步试运行（xlsx）") {
		t.Fatalf("中文同步试运行摘要失配: %q", zhSyncDryRun.String())
	}
	if !strings.Contains(zhFail.String(), "导入失败（xlsx）") || strings.Contains(zhFail.String(), "试运行") {
		t.Fatalf("中文导入失败摘要失配: %q", zhFail.String())
	}
	if !strings.Contains(enSyncNoOp.String(), "sync complete (xlsx, no changes)") || strings.Contains(enSyncNoOp.String(), "dry-run") {
		t.Fatalf("英文同步无变更摘要失配: %q", enSyncNoOp.String())
	}
	if !strings.Contains(enFail.String(), "import failed (xlsx)") || strings.Contains(enFail.String(), "dry-run") {
		t.Fatalf("英文导入失败摘要失配: %q", enFail.String())
	}
}

func TestConfigImport_LocalizedWarningsTextAndCanonicalJSON(t *testing.T) {
	defer goleak.VerifyNone(t)

	cat, err := i18n.LoadCatalog()
	if err != nil {
		t.Fatalf("LoadCatalog 失败: %v", err)
	}
	rev, err := engine.ParseRevision("rev-2")
	if err != nil {
		t.Fatalf("ParseRevision 失败: %v", err)
	}
	rep := buildLocalizedImportTestReport(t)
	assertImportTextBilingual(t, cat, rev, rep)
	assertImportJSONCanonical(t, cat, rev, rep)
}

func buildLocalizedImportTestReport(t *testing.T) inventory.ImportReport {
	t.Helper()
	incMsg := i18n.NewMessage(
		i18n.KeyHostOpenSSHDiagIncludeSkip,
		i18n.Int("line", 1),
		i18n.BoundStr("patterns", "conf.d/*.conf"),
	)
	incWarn, err := inventory.NewLocalizedImportWarning("include_skipped", "conf.d/*.conf", incMsg)
	if err != nil {
		t.Fatalf("NewLocalizedImportWarning(include_skipped) 失败: %v", err)
	}
	userWarn, err := inventory.NewLocalizedImportWarning("user_missing", "web-2", i18n.NewMessage(i18n.KeyHostStoreImportWarnUser))
	if err != nil {
		t.Fatalf("NewLocalizedImportWarning(user_missing) 失败: %v", err)
	}
	plainWarn, err := inventory.NewImportWarning("plain_fallback", "web-3", "fallback plain warning")
	if err != nil {
		t.Fatalf("NewImportWarning 失败: %v", err)
	}
	return inventory.ImportReport{
		SourceFormat: "openssh",
		AddCount:     1,
		Warnings:     []inventory.ImportWarning{incWarn, userWarn, plainWarn},
	}
}

func assertImportTextBilingual(t *testing.T, cat *i18n.Catalog, rev engine.Revision, rep inventory.ImportReport) {
	t.Helper()
	var zhBuf, enBuf, nilBuf bytes.Buffer
	assetfmt.RenderImportReportText(cat.For(domi18n.LocaleZh), &zhBuf, i18n.KeyCLIConfigImportLabelPlan, rev, false, rep)
	assetfmt.RenderImportReportText(cat.For(domi18n.LocaleEn), &enBuf, i18n.KeyCLIConfigImportLabelPlan, rev, false, rep)
	assetfmt.RenderImportReportText(nil, &nilBuf, i18n.KeyCLIConfigImportLabelPlan, rev, false, rep)

	zhOut := zhBuf.String()
	assertContainsAll(t, "zh", zhOut, []string{
		`第 1 行：纯流式导入已跳过 Include "conf.d/*.conf"（不展开本地文件）`,
		"缺少 User 且未配置默认用户名，已跳过",
		"fallback plain warning",
	})
	if strings.Contains(zhOut, "skipped in stream-only import") || strings.Contains(zhOut, "no default username configured") {
		t.Fatalf("中文文本输出不得残留英文告警句: %q", zhOut)
	}

	wantEn := []string{
		`line 1: Include "conf.d/*.conf" skipped in stream-only import (local files are not expanded)`,
		"missing User and no default username configured; skipped",
		"fallback plain warning",
	}
	assertContainsAll(t, "en", enBuf.String(), wantEn)
	assertContainsAll(t, "nil", nilBuf.String(), wantEn)
}

func assertContainsAll(t *testing.T, label, out string, wants []string) {
	t.Helper()
	for _, want := range wants {
		if !strings.Contains(out, want) {
			t.Fatalf("%s 文本输出缺少预期内容 %q: %q", label, want, out)
		}
	}
}

func assertImportJSONCanonical(t *testing.T, cat *i18n.Catalog, rev engine.Revision, rep inventory.ImportReport) {
	t.Helper()
	var jsonBuf bytes.Buffer
	rt := &clikit.Runtime{
		Stdout:    &jsonBuf,
		Catalog:   cat,
		Localizer: cat.For(domi18n.LocaleZh),
	}
	type planView struct {
		OK           bool                   `json:"ok"`
		BaseRevision engine.Revision        `json:"base_revision"`
		Report       inventory.ImportReport `json:"report"`
	}
	code := rt.WriteResult(true, planView{OK: true, BaseRevision: rev, Report: rep}, func(w io.Writer) {
		assetfmt.RenderImportReportText(rt.Loc(), w, i18n.KeyCLIConfigImportLabelPlan, rev, false, rep)
	})
	if code != clikit.ExitOK {
		t.Fatalf("WriteResult(json=true) 返回非零退出码: %d", code)
	}
	rawJSON := jsonBuf.String()
	if strings.Contains(rawJSON, "localized") || strings.ContainsFunc(rawJSON, func(r rune) bool { return unicode.Is(unicode.Han, r) }) {
		t.Fatalf("中文语种下 --json 告警输出不得含 localized 或汉字: %q", rawJSON)
	}
	var decoded planView
	if err := jsonv2.Unmarshal(jsonBuf.Bytes(), &decoded); err != nil {
		t.Fatalf("反序列化 JSON 报告失败: %v raw=%q", err, rawJSON)
	}
	wantJSONMsgs := []string{
		`line 1: Include "conf.d/*.conf" skipped in stream-only import (local files are not expanded)`,
		"missing User and no default username configured; skipped",
		"fallback plain warning",
	}
	if len(decoded.Report.Warnings) != len(wantJSONMsgs) {
		t.Fatalf("JSON 告警数 = %d, 期望 %d", len(decoded.Report.Warnings), len(wantJSONMsgs))
	}
	for i, want := range wantJSONMsgs {
		w := decoded.Report.Warnings[i]
		if w.Message() != want || w.LocalizedMessage().IsSome() {
			t.Fatalf("JSON 告警[%d] 失配: msg=%q want=%q hasLoc=%v", i, w.Message(), want, w.LocalizedMessage().IsSome())
		}
	}
}

func TestRunConfigSchema_OfflineBilingualAndJSON(t *testing.T) {
	cat, err := i18n.LoadCatalog()
	if err != nil {
		t.Fatalf("LoadCatalog: %v", err)
	}
	newRT := func(loc domi18n.Locale) (*clikit.Runtime, *bytes.Buffer, *bytes.Buffer, *int) {
		var outBuf, errBuf bytes.Buffer
		factoryCalls := 0
		rt := &clikit.Runtime{
			Stdin:     strings.NewReader(""),
			Stdout:    &outBuf,
			Stderr:    &errBuf,
			Catalog:   cat,
			Localizer: cat.For(loc),
			EngineFactory: func(context.Context, clikit.EngineInitOptions) (clikit.EngineHandle, error) {
				factoryCalls++
				return clikit.EngineHandle{}, nil
			},
		}
		return rt, &outBuf, &errBuf, &factoryCalls
	}

	for _, loc := range []domi18n.Locale{domi18n.LocaleEn, domi18n.LocaleZh} {
		rt, out, errBuf, calls := newRT(loc)
		if code := RunConfig(context.Background(), rt, []string{"schema"}); code != clikit.ExitOK {
			t.Fatalf("config schema (%s) exit=%d stderr=%q", loc, code, errBuf.String())
		}
		if *calls != 0 {
			t.Fatalf("config schema must be offline, got %d EngineFactory calls", *calls)
		}
		assertContainsAll(t, "csv-"+loc.String(), out.String(), []string{
			"name", "host", "user", "port", "auth_kind", "identity", "profiles", "password_ref",
			"key_path", "cert_path", "proxy_jump", "aliases", "tags", "description",
			";", "web-01,192.0.2.10,22,deploy",
		})
		rtX, outX, errBufX, callsX := newRT(loc)
		if code := RunConfig(context.Background(), rtX, []string{"schema", "--format", "xlsx"}); code != clikit.ExitOK {
			t.Fatalf("config schema --format xlsx (%s) exit=%d stderr=%q", loc, code, errBufX.String())
		}
		if *callsX != 0 {
			t.Fatalf("config schema --format xlsx must be offline, got %d EngineFactory calls", *callsX)
		}
		assertContainsAll(t, "xlsx-"+loc.String(), outX.String(), []string{
			"name", "host", "user", "port", "auth_kind", "identity", "profiles", "password_ref", "--sheet",
		})
	}

	assertConfigSchemaCSVJSON(t, newRT)

	assertConfigSchemaOpenSSH(t, newRT)

	rt, _, _, _ := newRT(domi18n.LocaleEn)
	if code := RunConfig(context.Background(), rt, []string{"schema", "--format", "xml"}); code != clikit.ExitUsage {
		t.Fatalf("invalid --format exit=%d, want ExitUsage", code)
	}

	assertConfigSchemaHelpBlocks(t, newRT)
}

type configTestRTFactory func(domi18n.Locale) (*clikit.Runtime, *bytes.Buffer, *bytes.Buffer, *int)

func assertConfigSchemaCSVJSON(t *testing.T, newRT configTestRTFactory) {
	t.Helper()
	rt, out, errBuf, calls := newRT(domi18n.LocaleEn)
	if code := RunConfig(context.Background(), rt, []string{"schema", "--format", "csv", "--json"}); code != clikit.ExitOK {
		t.Fatalf("config schema --json exit=%d stderr=%q", code, errBuf.String())
	}
	if *calls != 0 {
		t.Fatalf("config schema --json must be offline, got %d calls", *calls)
	}
	var csvDoc struct {
		OK                  bool                              `json:"ok"`
		Format              string                            `json:"format"`
		MultiValueDelimiter string                            `json:"multi_value_delimiter"`
		Columns             []assetconfig.ConfigCSVColumnSpec `json:"columns"`
		ForbiddenColumns    []string                          `json:"forbidden_columns"`
		Example             string                            `json:"example"`
	}
	if err := jsonv2.Unmarshal(out.Bytes(), &csvDoc); err != nil {
		t.Fatalf("unmarshal csv schema json: %v raw=%q", err, out.String())
	}
	if !csvDoc.OK || csvDoc.Format != "csv" || csvDoc.MultiValueDelimiter != ";" || len(csvDoc.Columns) != 14 || len(csvDoc.ForbiddenColumns) != 15 {
		t.Fatalf("unexpected csv schema descriptor: %+v", csvDoc)
	}
	rtX, outX, errBufX, callsX := newRT(domi18n.LocaleEn)
	if code := RunConfig(context.Background(), rtX, []string{"schema", "--format", "xlsx", "--json"}); code != clikit.ExitOK {
		t.Fatalf("config schema --format xlsx --json exit=%d stderr=%q", code, errBufX.String())
	}
	if *callsX != 0 {
		t.Fatalf("config schema --format xlsx --json must be offline, got %d calls", *callsX)
	}
	var xlsxDoc struct {
		OK               bool                              `json:"ok"`
		Format           string                            `json:"format"`
		Columns          []assetconfig.ConfigCSVColumnSpec `json:"columns"`
		ForbiddenColumns []string                          `json:"forbidden_columns"`
		SheetSelector    string                            `json:"sheet_selector"`
	}
	if err := jsonv2.Unmarshal(outX.Bytes(), &xlsxDoc); err != nil {
		t.Fatalf("unmarshal xlsx schema json: %v raw=%q", err, outX.String())
	}
	if !xlsxDoc.OK || xlsxDoc.Format != "xlsx" || len(xlsxDoc.Columns) != 14 || len(xlsxDoc.ForbiddenColumns) != 15 || !strings.Contains(xlsxDoc.SheetSelector, "--sheet") {
		t.Fatalf("unexpected xlsx schema descriptor: %+v", xlsxDoc)
	}
}

func assertConfigSchemaOpenSSH(t *testing.T, newRT configTestRTFactory) {
	t.Helper()
	rt, out, errBuf, _ := newRT(domi18n.LocaleZh)
	if code := RunConfig(context.Background(), rt, []string{"schema", "--format", "openssh"}); code != clikit.ExitOK {
		t.Fatalf("config schema --format openssh exit=%d stderr=%q", code, errBuf.String())
	}
	assertContainsAll(t, "openssh-zh", out.String(), []string{"HostName", "IdentityFile", "ProxyJump", "--follow-includes"})

	rt, out, errBuf, _ = newRT(domi18n.LocaleEn)
	if code := RunConfig(context.Background(), rt, []string{"schema", "--format", "openssh", "--json"}); code != clikit.ExitOK {
		t.Fatalf("config schema --format openssh --json exit=%d stderr=%q", code, errBuf.String())
	}
	var sshDoc struct {
		OK            bool             `json:"ok"`
		Format        string           `json:"format"`
		KeyDirectives []map[string]any `json:"key_directives"`
		Notes         []string         `json:"notes"`
	}
	if err := jsonv2.Unmarshal(out.Bytes(), &sshDoc); err != nil || sshDoc.Format != "openssh" || !sshDoc.OK {
		t.Fatalf("unexpected openssh schema json: err=%v doc=%+v", err, sshDoc)
	}
	dirMap := make(map[string]string, len(sshDoc.KeyDirectives))
	for _, item := range sshDoc.KeyDirectives {
		d, _ := item["directive"].(string)
		desc, _ := item["description"].(string)
		dirMap[d] = desc
	}
	for _, wantDir := range []string{"IdentityFile", "PubkeyAuthentication", "IdentityAgent", "PasswordAuthentication"} {
		if _, ok := dirMap[wantDir]; !ok {
			t.Fatalf("openssh schema 缺失指令 %q: got=%v", wantDir, dirMap)
		}
	}
	assertContainsAll(t, "openssh-ident-fallback", dirMap["IdentityFile"], []string{"PubkeyAuthentication no", "IdentityAgent none", "PasswordAuthentication"})
	assertContainsAll(t, "openssh-notes-fallback", strings.Join(sshDoc.Notes, "\n"), []string{"PubkeyAuthentication no", "IdentityAgent none", "PasswordAuthentication no"})
}

func assertConfigSchemaHelpBlocks(t *testing.T, newRT configTestRTFactory) {
	t.Helper()
	for _, loc := range []domi18n.Locale{domi18n.LocaleEn, domi18n.LocaleZh} {
		rt, out, _, _ := newRT(loc)
		if code := RunConfig(context.Background(), rt, []string{"--help"}); code != clikit.ExitOK {
			t.Fatalf("config --help (%s) exit=%d", loc, code)
		}
		assertContainsAll(t, "config-help-"+loc.String(), out.String(), []string{"config schema", "csv|xlsx|openssh"})

		rt, out, _, _ = newRT(loc)
		if code := RunConfig(context.Background(), rt, []string{"import", "--help"}); code != clikit.ExitOK {
			t.Fatalf("config import --help (%s) exit=%d", loc, code)
		}
		assertContainsAll(t, "config-import-help-"+loc.String(), out.String(), []string{
			"key_path", "proxy_jump", "aliases", "tags", "xops config schema",
			"--profile", "--identity", "--auth-kind", "--default-user", "--sheet",
		})
	}
}

func TestRunConfigInit_ModesBilingualAndJSON(t *testing.T) {
	defer goleak.VerifyNone(t)
	cat, err := i18n.LoadCatalog()
	if err != nil {
		t.Fatalf("LoadCatalog: %v", err)
	}

	var lastReq clikit.ConfigInitRequest
	newInitRT := func(loc domi18n.Locale, res clikit.ConfigInitResult, hookErr error) (*clikit.Runtime, *bytes.Buffer, *bytes.Buffer) {
		var outBuf, errBuf bytes.Buffer
		rt := &clikit.Runtime{
			Stdin:     strings.NewReader(""),
			Stdout:    &outBuf,
			Stderr:    &errBuf,
			Catalog:   cat,
			Localizer: cat.For(loc),
			Hooks: clikit.SubEntryHooks{
				InitConfig: func(_ context.Context, req clikit.ConfigInitRequest) (clikit.ConfigInitResult, error) {
					lastReq = req
					return res, hookErr
				},
			},
		}
		return rt, &outBuf, &errBuf
	}

	kcRes := clikit.ConfigInitResult{
		Path: "/tmp/xops/config.yaml", Revision: 1,
		DefaultStore: "os_keychain", StoreKind: "os_keychain", KeychainAvailable: true,
	}
	rt, out, errBuf := newInitRT(domi18n.LocaleZh, kcRes, nil)
	if code := RunConfig(context.Background(), rt, []string{"init"}); code != clikit.ExitOK {
		t.Fatalf("config init (zh) exit=%d stderr=%q", code, errBuf.String())
	}
	if lastReq.Store != "auto" || lastReq.Force {
		t.Fatalf("默认请求参数异常: %+v", lastReq)
	}
	assertContainsAll(t, "init-kc-zh", out.String(), []string{"已初始化配置文件", "os_keychain"})

	rt, out, errBuf = newInitRT(domi18n.LocaleEn, kcRes, nil)
	if code := RunConfig(context.Background(), rt, []string{"init", "--json"}); code != clikit.ExitOK {
		t.Fatalf("config init --json exit=%d stderr=%q", code, errBuf.String())
	}
	var decoded clikit.ConfigInitResult
	if err := jsonv2.Unmarshal(out.Bytes(), &decoded); err != nil || !decoded.OK || decoded.DefaultStore != "os_keychain" || !decoded.KeychainAvailable || decoded.FallbackUsed {
		t.Fatalf("config init --json 解码失配: err=%v res=%+v raw=%q", err, decoded, out.String())
	}

	fbRes := clikit.ConfigInitResult{
		Path: "/tmp/xops/config.yaml", Revision: 2,
		DefaultStore: "offline", StoreKind: "offline_aead", FallbackUsed: true, Overwritten: true,
	}
	rt, out, errBuf = newInitRT(domi18n.LocaleEn, fbRes, nil)
	if code := RunConfig(context.Background(), rt, []string{"init", "--force"}); code != clikit.ExitOK {
		t.Fatalf("config init --force exit=%d stderr=%q", code, errBuf.String())
	}
	if !lastReq.Force {
		t.Fatal("--force 未透传至 InitConfigRequest")
	}
	assertContainsAll(t, "init-fb-en", out.String(), []string{"Overwrote config", "offline", "OS keychain is unavailable", "xops creds init"})

	rt, out, _ = newInitRT(domi18n.LocaleEn, clikit.ConfigInitResult{
		Path: "/tmp/xops/config.yaml", Revision: 1, DefaultStore: "offline", StoreKind: "offline_aead",
	}, nil)
	if code := RunConfig(context.Background(), rt, []string{"init", "--store", "offline"}); code != clikit.ExitOK {
		t.Fatalf("config init --store offline exit=%d", code)
	}
	assertContainsAll(t, "init-offline-en", out.String(), []string{"Initialized config", "xops creds init"})

	rt, out, _ = newInitRT(domi18n.LocaleEn, clikit.ConfigInitResult{
		Path: "/tmp/xops/config.yaml", Revision: 1, DefaultStore: "os_keychain", StoreKind: "os_keychain", KeychainAvailable: false,
	}, nil)
	if code := RunConfig(context.Background(), rt, []string{"init", "--store", "os_keychain"}); code != clikit.ExitOK {
		t.Fatalf("config init --store os_keychain exit=%d", code)
	}
	assertContainsAll(t, "init-kc-warn-en", out.String(), []string{"Warning: OS keychain does not appear accessible"})

	rt, _, _ = newInitRT(domi18n.LocaleEn, kcRes, nil)
	if code := RunConfig(context.Background(), rt, []string{"init", "--store", "bogus"}); code != clikit.ExitUsage {
		t.Fatalf("非法 --store 期望 ExitUsage, 实际=%d", code)
	}
	if code := RunConfig(context.Background(), rt, []string{"init", "--help"}); code != clikit.ExitOK {
		t.Fatalf("config init --help exit=%d", code)
	}
}

func TestRunInit_FlagsConflictsAndOneStepRender(t *testing.T) {
	defer goleak.VerifyNone(t)
	cat, err := i18n.LoadCatalog()
	if err != nil {
		t.Fatalf("LoadCatalog: %v", err)
	}
	assertInitFlagValidationAndConflicts(t, cat)
	assertInitRequestPropagationAndParity(t, cat)
	assertInitOneStepRenderVariants(t, cat)
}

func assertInitFlagValidationAndConflicts(t *testing.T, cat *i18n.Catalog) {
	t.Helper()
	badCases := []struct {
		name    string
		args    []string
		wantSub string
	}{
		{"invalid_store", []string{"--store", "bogus"}, "--store"},
		{"empty_store", []string{"--store", ""}, "--store"},
		{"invalid_unlock", []string{"--unlock", "bogus"}, "--unlock"},
		{"empty_unlock", []string{"--unlock", ""}, "--unlock"},
		{"empty_key_file", []string{"--key-file", ""}, "--key-file"},
		{"whitespace_key_file", []string{"--key-file", "   "}, "--key-file"},
		{"conflict_keychain_unlock_pass", []string{"--store", "os_keychain", "--unlock", "passphrase"}, "--unlock cannot be combined with --store os_keychain"},
		{"conflict_keychain_unlock_kf", []string{"--store", "os_keychain", "--unlock", "key_file"}, "--unlock cannot be combined with --store os_keychain"},
		{"conflict_keychain_keyfile", []string{"--store", "os_keychain", "--key-file", "/tmp/v.key"}, "--key-file cannot be combined with --store os_keychain"},
		{"conflict_passphrase_keyfile", []string{"--unlock", "passphrase", "--key-file", "/tmp/v.key"}, "--key-file cannot be combined with --unlock passphrase"},
		{"conflict_offline_passphrase_keyfile", []string{"--store", "offline", "--unlock", "passphrase", "--key-file", "/tmp/v.key"}, "--key-file cannot be combined with --unlock passphrase"},
	}
	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			var outBuf, errBuf bytes.Buffer
			rt := &clikit.Runtime{
				Stdin: strings.NewReader(""), Stdout: &outBuf, Stderr: &errBuf,
				Catalog: cat, Localizer: cat.For(domi18n.LocaleEn),
				Hooks: clikit.SubEntryHooks{
					InitConfig: func(context.Context, clikit.ConfigInitRequest) (clikit.ConfigInitResult, error) {
						calls++
						return clikit.ConfigInitResult{}, nil
					},
				},
			}
			code := RunInit(context.Background(), rt, tc.args)
			if code != clikit.ExitUsage || calls != 0 || !strings.Contains(errBuf.String(), tc.wantSub) {
				t.Fatalf("RunInit(%v): code=%d calls=%d stderr=%q wantSub=%q", tc.args, code, calls, errBuf.String(), tc.wantSub)
			}
		})
	}
}

func assertInitRequestPropagationAndParity(t *testing.T, cat *i18n.Catalog) {
	t.Helper()
	var gotReq clikit.ConfigInitRequest
	in := strings.NewReader("1\n")
	var outBuf, errBuf bytes.Buffer
	rt := &clikit.Runtime{
		Stdin: in, Stdout: &outBuf, Stderr: &errBuf,
		Catalog: cat, Localizer: cat.For(domi18n.LocaleEn),
		Hooks: clikit.SubEntryHooks{
			InitConfig: func(_ context.Context, req clikit.ConfigInitRequest) (clikit.ConfigInitResult, error) {
				gotReq = req
				return clikit.ConfigInitResult{
					Path: "/tmp/xops/config.yaml", Revision: 1, DefaultStore: "offline",
					StoreKind: "offline_aead", UnlockMode: req.UnlockMode, KeyFilePath: req.KeyFile,
					VaultInitialized: true, KeyFileCreated: true,
				}, nil
			},
		},
	}
	args := []string{"--key-file", "/tmp/xops/custom.key", "--force", "--lang", "zh", "--color=always", "--json"}
	if code := RunInit(context.Background(), rt, args); code != clikit.ExitOK {
		t.Fatalf("RunInit(%v) failed: code=%d stderr=%q", args, code, errBuf.String())
	}
	if gotReq.Store != "auto" || gotReq.UnlockMode != "key_file" || gotReq.KeyFile != "/tmp/xops/custom.key" ||
		!gotReq.Force || !gotReq.JSONOut || gotReq.Locale != domi18n.LocaleZh ||
		gotReq.ColorMode != termstyle.ModeAlways || gotReq.Stdin != in || gotReq.Stdout != &outBuf || gotReq.Stderr != &errBuf {
		t.Fatalf("ConfigInitRequest propagation mismatch: %+v", gotReq)
	}
	var decoded clikit.ConfigInitResult
	if err := jsonv2.Unmarshal(outBuf.Bytes(), &decoded); err != nil {
		t.Fatalf("unmarshal RunInit json: %v raw=%q", err, outBuf.String())
	}
	if !decoded.OK || decoded.UnlockMode != "key_file" || decoded.KeyFilePath != "/tmp/xops/custom.key" ||
		!decoded.VaultInitialized || !decoded.KeyFileCreated || decoded.VaultAlreadyInitialized || decoded.SessionUnlocked {
		t.Fatalf("ConfigInitResult JSON mismatch: %+v raw=%q", decoded, outBuf.String())
	}
	if strings.Contains(outBuf.String(), "vault_already_initialized") || strings.Contains(outBuf.String(), "session_unlocked") {
		t.Fatalf("omitzero fields leaked into JSON: %q", outBuf.String())
	}

	outBuf.Reset()
	errBuf.Reset()
	if code := RunConfig(context.Background(), rt, append([]string{"init"}, args...)); code != clikit.ExitOK {
		t.Fatalf("RunConfig(init) parity failed: code=%d stderr=%q", code, errBuf.String())
	}
	if gotReq.UnlockMode != "key_file" || gotReq.KeyFile != "/tmp/xops/custom.key" || !gotReq.Force {
		t.Fatalf("RunConfig(init) request mismatch: %+v", gotReq)
	}
}

func assertInitOneStepRenderVariants(t *testing.T, cat *i18n.Catalog) {
	t.Helper()
	cases := []struct {
		name     string
		locale   domi18n.Locale
		res      clikit.ConfigInitResult
		wantAll  []string
		forbidIn []string
	}{
		{
			name:   "passphrase_initialized_en",
			locale: domi18n.LocaleEn,
			res: clikit.ConfigInitResult{
				Path: "/home/u/.xops/config.yaml", Revision: 1, DefaultStore: "offline", StoreKind: "offline_aead",
				UnlockMode: "passphrase", FallbackUsed: true, VaultInitialized: true, SessionUnlocked: true,
			},
			wantAll:  []string{"Initialized config", "unlock mode: passphrase", "Vault session unlocked", "xops ssh user@host"},
			forbidIn: []string{"xops creds init"},
		},
		{
			name:   "keyfile_created_zh",
			locale: domi18n.LocaleZh,
			res: clikit.ConfigInitResult{
				Path: "/home/u/.xops/config.yaml", Revision: 1, DefaultStore: "offline", StoreKind: "offline_aead",
				UnlockMode: "key_file", KeyFilePath: "/home/u/.xops/vault.key", VaultInitialized: true, KeyFileCreated: true,
			},
			wantAll:  []string{"已初始化配置文件", "解锁模式：key_file", "已生成密钥文件：/home/u/.xops/vault.key", "xops ssh user@host"},
			forbidIn: []string{"xops creds init"},
		},
		{
			name:   "existing_vault_preserved_keyfile_reused_en",
			locale: domi18n.LocaleEn,
			res: clikit.ConfigInitResult{
				Path: "/home/u/.xops/config.yaml", Revision: 2, DefaultStore: "offline", StoreKind: "offline_aead",
				UnlockMode: "key_file", KeyFilePath: "/home/u/.xops/vault.key", Overwritten: true,
				VaultAlreadyInitialized: true, KeyFileCreated: false,
			},
			wantAll:  []string{"Overwrote config", "Preserved existing offline vault", "Key file reused: /home/u/.xops/vault.key", "xops ssh user@host"},
			forbidIn: []string{"xops creds init", "Key file created"},
		},
		{
			name:   "os_keychain_ready_en",
			locale: domi18n.LocaleEn,
			res: clikit.ConfigInitResult{
				Path: "/home/u/.xops/config.yaml", Revision: 1, DefaultStore: "os_keychain", StoreKind: "os_keychain",
				KeychainAvailable: true,
			},
			wantAll:  []string{"Initialized config", "os_keychain", "xops ssh user@host"},
			forbidIn: []string{"xops creds init", "Warning:"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var outBuf, errBuf bytes.Buffer
			rt := &clikit.Runtime{
				Stdin: strings.NewReader(""), Stdout: &outBuf, Stderr: &errBuf,
				Catalog: cat, Localizer: cat.For(tc.locale),
				Hooks: clikit.SubEntryHooks{
					InitConfig: func(context.Context, clikit.ConfigInitRequest) (clikit.ConfigInitResult, error) {
						return tc.res, nil
					},
				},
			}
			if code := RunInit(context.Background(), rt, nil); code != clikit.ExitOK {
				t.Fatalf("RunInit failed: code=%d stderr=%q", code, errBuf.String())
			}
			got := outBuf.String()
			assertContainsAll(t, tc.name, got, tc.wantAll)
			for _, bad := range tc.forbidIn {
				if strings.Contains(got, bad) {
					t.Fatalf("%s must not contain %q, got:\n%s", tc.name, bad, got)
				}
			}
		})
	}
}

func TestRunConfigFormats_OfflineStaticTextAndJSON(t *testing.T) {
	defer goleak.VerifyNone(t)
	cat, err := i18n.LoadCatalog()
	if err != nil {
		t.Fatalf("LoadCatalog: %v", err)
	}
	newRT := func() (*clikit.Runtime, *bytes.Buffer, *bytes.Buffer, *int) {
		var outBuf, errBuf bytes.Buffer
		calls := 0
		rt := &clikit.Runtime{
			Stdin: strings.NewReader(""), Stdout: &outBuf, Stderr: &errBuf,
			Catalog: cat, Localizer: cat.For(domi18n.LocaleEn),
			EngineFactory: func(context.Context, clikit.EngineInitOptions) (clikit.EngineHandle, error) {
				calls++
				return clikit.EngineHandle{}, nil
			},
		}
		return rt, &outBuf, &errBuf, &calls
	}

	rt, out, errBuf, calls := newRT()
	if code := RunConfig(context.Background(), rt, []string{"formats"}); code != clikit.ExitOK {
		t.Fatalf("config formats exit=%d stderr=%q", code, errBuf.String())
	}
	if *calls != 0 || out.String() != "csv\nopenssh\nxlsx\n" {
		t.Fatalf("config formats offline mismatch: calls=%d out=%q", *calls, out.String())
	}

	rt, out, errBuf, calls = newRT()
	if code := RunConfig(context.Background(), rt, []string{"formats", "--json"}); code != clikit.ExitOK {
		t.Fatalf("config formats --json exit=%d stderr=%q", code, errBuf.String())
	}
	if *calls != 0 || strings.TrimSpace(out.String()) != `{"ok":true,"formats":["csv","openssh","xlsx"]}` {
		t.Fatalf("config formats --json offline mismatch: calls=%d out=%q", *calls, out.String())
	}
}
