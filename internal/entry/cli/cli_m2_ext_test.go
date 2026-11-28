package cli_test

import (
	"bytes"
	"context"
	"strings"
	"testing"
	"time"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/cli"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/i18n"
)

func TestApp_M2LegacyConfigHintAndScanPreFlags(t *testing.T) {
	defer goleak.VerifyNone(t)

	cat, err := i18n.LoadCatalog()
	if err != nil {
		t.Fatalf("LoadCatalog: %v", err)
	}
	assertLegacyHintOnAppConfig(t, cat)
	assertLegacyHintOnEngineHandle(t, cat)
	assertM2PreFlagScan(t)
}

func assertLegacyHintOnAppConfig(t *testing.T, cat *i18n.Catalog) {
	t.Helper()
	legacyPath := "/home/ops/.xops/xops_config.yaml"
	var gotDoctorReq engine.InventoryDoctorRequest
	h := newFullAppHarness(t, func(cfg *cli.AppConfig) {
		cfg.LegacyConfigHintPath = legacyPath
		cfg.Catalog = cat
	}, nil)
	h.eng.invDoctorFn = func(_ context.Context, req engine.InventoryDoctorRequest) (engine.InventoryDoctorRep, error) {
		gotDoctorReq = req
		return engine.InventoryDoctorRep{Healthy: true}, nil
	}

	// EN/ZH 文本命令输出提示。
	if code := h.app.Run(context.Background(), []string{"--lang", "en", "hosts", "list"}); code != 0 {
		t.Fatalf("hosts list (en) 失败: code=%d stderr=%q", code, h.stderr.String())
	}
	if !strings.Contains(h.stderr.String(), "legacy configuration detected at") || !strings.Contains(h.stderr.String(), legacyPath) {
		t.Fatalf("EN 旧配置提示缺失: %q", h.stderr.String())
	}
	h.stdout.Reset()
	h.stderr.Reset()
	if code := h.app.Run(context.Background(), []string{"--lang", "zh", "hosts", "list"}); code != 0 {
		t.Fatalf("hosts list (zh) 失败: code=%d stderr=%q", code, h.stderr.String())
	}
	if !strings.Contains(h.stderr.String(), "xops-migrate") || !strings.Contains(h.stderr.String(), "检测到旧版配置文件") {
		t.Fatalf("ZH 旧配置提示缺失: %q", h.stderr.String())
	}

	assertLegacyHintSuppressedPaths(t, h, legacyPath, &gotDoctorReq)
}

func assertLegacyHintSuppressedPaths(t *testing.T, h *appHarness, legacyPath string, gotDoctorReq *engine.InventoryDoctorRequest) {
	t.Helper()
	// --json 静默抑制 stderr 提示。
	h.stdout.Reset()
	h.stderr.Reset()
	if code := h.app.Run(context.Background(), []string{"hosts", "list", "--json"}); code != 0 || h.stderr.Len() != 0 {
		t.Fatalf("--json 模式下不得输出旧配置提示: code=%d stderr=%q", code, h.stderr.String())
	}
	// version 零引擎初始化且零提示。
	hNoInit := newFullAppHarness(t, func(cfg *cli.AppConfig) { cfg.LegacyConfigHintPath = legacyPath }, nil)
	if code := hNoInit.app.Run(context.Background(), []string{"version"}); code != 0 || hNoInit.factoryCalls != 0 || hNoInit.stderr.Len() != 0 {
		t.Fatalf("version 不得触发引擎或旧配置提示: code=%d calls=%d err=%q", code, hNoInit.factoryCalls, hNoInit.stderr.String())
	}
	// doctor 抑制 stderr 重复提示并将路径透传至 InventoryDoctorRequest。
	h.stdout.Reset()
	h.stderr.Reset()
	if code := h.app.Run(context.Background(), []string{"doctor", "--scope", "inventory"}); code != 0 {
		t.Fatalf("doctor 失败: code=%d stderr=%q", code, h.stderr.String())
	}
	if h.stderr.Len() != 0 || gotDoctorReq.LegacyConfigDetectedPath != legacyPath {
		t.Fatalf("doctor 提示抑制或路径透传异常: stderr=%q req=%+v", h.stderr.String(), *gotDoctorReq)
	}
}

func assertLegacyHintOnEngineHandle(t *testing.T, cat *i18n.Catalog) {
	t.Helper()
	var outBuf, errBuf bytes.Buffer
	eng := &fakeFullEngine{}
	appDyn, err := cli.NewApp(cli.AppConfig{
		Stdin:           strings.NewReader(""),
		Stdout:          &outBuf,
		Stderr:          &errBuf,
		Catalog:         cat,
		ShutdownTimeout: algebraic.Some(algebraic.FromStdDuration(time.Second)),
		EngineFactory: func(context.Context, cli.EngineInitOptions) (clikit.EngineHandle, error) {
			return clikit.EngineHandle{Runner: eng, LegacyConfigHintPath: "/srv/legacy/xops_config.yaml"}, nil
		},
	})
	if err != nil {
		t.Fatalf("NewApp: %v", err)
	}
	if code := appDyn.Run(context.Background(), []string{"hosts", "list"}); code != 0 || !strings.Contains(errBuf.String(), "/srv/legacy/xops_config.yaml") {
		t.Fatalf("EngineHandle.LegacyConfigHintPath 未生效: code=%d stderr=%q", code, errBuf.String())
	}
}

func assertM2PreFlagScan(t *testing.T) {
	t.Helper()
	cases := []struct {
		name     string
		args     []string
		wantLoc  domi18n.Locale
		hasLoc   bool
		wantJSON bool
	}{
		{
			name:     "mcp_value_flags_do_not_swallow_lang_json",
			args:     []string{"mcp", "serve", "--public-url", "https://a.test", "--token-file", "/tmp/tok", "--max-sessions", "16", "--lang", "zh", "--json"},
			wantLoc:  domi18n.LocaleZh,
			hasLoc:   true,
			wantJSON: true,
		},
		{
			name:     "playbook_privilege_value_flags",
			args:     []string{"playbook", "run", "--privilege", "su", "--privilege-prompt-pattern", "--lang", "--json", "--lang", "zh", "p.yaml"},
			wantLoc:  domi18n.LocaleZh,
			hasLoc:   true,
			wantJSON: true,
		},
		{
			name:     "exec_stops_at_remote_target_after_privilege",
			args:     []string{"exec", "--privilege", "sudo", "web-1", "mycmd", "--lang", "zh", "--json"},
			hasLoc:   false,
			wantJSON: false,
		},
	}
	for _, tc := range cases {
		res, err := clikit.ScanPreFlags(tc.args)
		if err != nil {
			t.Fatalf("%s ScanPreFlags 失败: %v", tc.name, err)
		}
		gotLoc, gotHas := res.Locale.Get()
		if gotHas != tc.hasLoc || (tc.hasLoc && gotLoc != tc.wantLoc) || res.JSON != tc.wantJSON {
			t.Fatalf("%s ScanPreFlags 失配: got=(%v,%v,json=%v) want=(%v,%v,json=%v)", tc.name, gotHas, gotLoc, res.JSON, tc.hasLoc, tc.wantLoc, tc.wantJSON)
		}
	}
}
