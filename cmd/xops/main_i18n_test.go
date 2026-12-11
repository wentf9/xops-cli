package main

import (
	"bytes"
	"context"
	jsonv2 "encoding/json/v2"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"
	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/core/osfs"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/entry/cli"
	"github.com/wentf9/xops-cli/internal/entry/tui"
	"github.com/wentf9/xops-cli/internal/host/store"
	"github.com/wentf9/xops-cli/internal/host/sys"
	"github.com/wentf9/xops-cli/internal/host/sys/interact"
	"github.com/wentf9/xops-cli/internal/i18n"
)

func setProcessLocaleEnv(t *testing.T, xopsLang, lcAll, lcMessages, lang string) {
	t.Helper()
	t.Setenv("XOPS_LANG", xopsLang)
	t.Setenv("LC_ALL", lcAll)
	t.Setenv("LC_MESSAGES", lcMessages)
	t.Setenv("LANG", lang)
}

func setupUnwritableNoTouchHome(t *testing.T) (homePath, xopsPath string) {
	t.Helper()
	blocker := filepath.Join(t.TempDir(), "not-a-dir")
	if err := os.WriteFile(blocker, []byte("block"), 0o600); err != nil {
		t.Fatalf("WriteFile(blocker): %v", err)
	}
	homePath = filepath.Join(blocker, "home")
	xopsPath = filepath.Join(blocker, "xops")
	t.Setenv("HOME", homePath)
	t.Setenv("USERPROFILE", homePath)
	t.Setenv("XOPS_HOME", xopsPath)
	return homePath, xopsPath
}

func runCLIInProc(args ...string) (int, string, string) {
	var stdout, stderr bytes.Buffer
	code := runProcessWithContext(context.Background(), args, strings.NewReader(""), &stdout, &stderr)
	return code, stdout.String(), stderr.String()
}

func assertSubstrings(t *testing.T, label, got string, wants ...string) {
	t.Helper()
	for _, want := range wants {
		if !strings.Contains(got, want) {
			t.Fatalf("%s 缺少期望片段 %q\n实际输出:\n%s", label, want, got)
		}
	}
}

func TestRunProcess_LocalePrecedenceAndHelpVersionZeroDiskTouch(t *testing.T) {
	defer goleak.VerifyNone(t)
	_, xopsPath := setupUnwritableNoTouchHome(t)

	setProcessLocaleEnv(t, "zh", "", "", "en_US.UTF-8")
	code, out, errOut := runCLIInProc("version")
	if code != 0 || errOut != "" {
		t.Fatalf("XOPS_LANG=zh version 失败: code=%d stderr=%q", code, errOut)
	}
	assertSubstrings(t, "XOPS_LANG=zh version", out, "xops 版本", "提交：", "构建：", "Go：")

	setProcessLocaleEnv(t, "", "C", "", "zh_CN.UTF-8")
	code, out, errOut = runCLIInProc("version")
	if code != 0 || errOut != "" {
		t.Fatalf("LC_ALL=C version 失败: code=%d stderr=%q", code, errOut)
	}
	assertSubstrings(t, "LC_ALL=C version", out, "xops version", "commit:", "built:", "go:")

	setProcessLocaleEnv(t, "en", "", "", "en_US.UTF-8")
	cases := []struct {
		name  string
		args  []string
		wants []string
	}{
		{name: "prefix --lang zh version", args: []string{"--lang", "zh", "version"}, wants: []string{"xops 版本", "提交："}},
		{name: "postfix version --lang zh", args: []string{"version", "--lang", "zh"}, wants: []string{"xops 版本", "构建："}},
		{name: "--help --lang zh", args: []string{"--help", "--lang", "zh"}, wants: []string{"用法：", "全局选项："}},
		{name: "help ssh --lang zh", args: []string{"help", "ssh", "--lang", "zh"}, wants: []string{"用法：", "ssh"}},
		{name: "ssh --help --lang zh", args: []string{"ssh", "--help", "--lang", "zh"}, wants: []string{"用法：", "ssh"}},
		{name: "version en baseline", args: []string{"version"}, wants: []string{"xops version", "commit:"}},
		{name: "--help en baseline", args: []string{"--help"}, wants: []string{"Usage:", "Global Flags:"}},
	}
	for _, tc := range cases {
		c, o, e := runCLIInProc(tc.args...)
		if c != 0 || e != "" {
			t.Fatalf("%s 期望退出码 0 且 stderr 为空: code=%d stderr=%q stdout=%q", tc.name, c, e, o)
		}
		assertSubstrings(t, tc.name, o, tc.wants...)
	}

	setProcessLocaleEnv(t, "zh", "", "", "zh_CN.UTF-8")
	code, out, errOut = runCLIInProc("version", "--lang", "en")
	if code != 0 || errOut != "" {
		t.Fatalf("version --lang en 失败: code=%d stderr=%q", code, errOut)
	}
	assertSubstrings(t, "version --lang en", out, "xops version", "commit:")

	if _, statErr := os.Stat(xopsPath); statErr == nil {
		t.Fatalf("help/version 路径绝不应创建 XOPS_HOME: %s", xopsPath)
	}
}

func TestRunProcess_InvalidLangFailClosedAndAppInitErrorLocalization(t *testing.T) {
	defer goleak.VerifyNone(t)
	setupUnwritableNoTouchHome(t)

	setProcessLocaleEnv(t, "en", "", "", "en_US.UTF-8")
	code, out, errOut := runCLIInProc("--lang", "fr", "version")
	if code != 2 || out != "" {
		t.Fatalf("EN 非法 --lang fr 期望 ExitUsage(2): code=%d stdout=%q stderr=%q", code, out, errOut)
	}
	assertSubstrings(t, "EN invalid --lang text", errOut, "invalid --lang value fr", "invalid locale")

	code, out, errOut = runCLIInProc("--lang", "fr", "--json", "version")
	if code != 2 || errOut != "" {
		t.Fatalf("EN 非法 --lang fr --json 期望 ExitUsage(2): code=%d stdout=%q stderr=%q", code, out, errOut)
	}
	assertInvalidLangJSONEnvelope(t, out, "usage_error", "invalid --lang value fr", "invalid locale")

	setProcessLocaleEnv(t, "zh", "", "", "zh_CN.UTF-8")
	code, out, errOut = runCLIInProc("--lang", "fr", "version")
	if code != 2 || out != "" {
		t.Fatalf("ZH 非法 --lang fr 期望 ExitUsage(2): code=%d stdout=%q stderr=%q", code, out, errOut)
	}
	assertSubstrings(t, "ZH invalid --lang text", errOut, "选项 --lang 的取值 fr 非法")

	code, out, errOut = runCLIInProc("--lang", "fr", "--json", "version")
	if code != 2 || errOut != "" {
		t.Fatalf("ZH 非法 --lang fr --json 期望 ExitUsage(2): code=%d stdout=%q stderr=%q", code, out, errOut)
	}
	assertInvalidLangJSONEnvelope(t, out, "usage_error", "选项 --lang 的取值 fr 非法")

	var stderrBuf bytes.Buffer
	initCode := runProcessWithContext(context.Background(), []string{"version"}, strings.NewReader(""), nil, &stderrBuf)
	if initCode != 1 {
		t.Fatalf("cli.NewApp 失败期望退出码 1，实际=%d", initCode)
	}
	assertSubstrings(t, "ZH cli.NewApp error", stderrBuf.String(), "xops:", "Stdout 与 Stderr 均不能为空")
}

func assertInvalidLangJSONEnvelope(t *testing.T, rawJSON, wantCode string, wantErrSubstrs ...string) {
	t.Helper()
	var env struct {
		OK        bool   `json:"ok"`
		ErrorCode string `json:"error_code"`
		Error     string `json:"error"`
		ExitCode  int    `json:"exit_code"`
	}
	if err := jsonv2.Unmarshal([]byte(rawJSON), &env); err != nil {
		t.Fatalf("解析错误信封 JSON 失败: err=%v raw=%q", err, rawJSON)
	}
	if env.OK || env.ExitCode != 2 || env.ErrorCode != wantCode {
		t.Fatalf("错误信封字段失配: %+v", env)
	}
	assertSubstrings(t, "JSON error_envelope.error", env.Error, wantErrSubstrs...)
}

func TestTUILocaleChangeSyncsInteractionLocalizer(t *testing.T) {
	defer goleak.VerifyNone(t)
	catalog, err := i18n.LoadCatalog()
	if err != nil {
		t.Fatalf("LoadCatalog: %v", err)
	}

	var promptOut bytes.Buffer
	inBuf := bytes.NewBufferString("y\ny\ny\n")
	ui, err := interact.NewStreamInteraction(interact.StreamSpec{
		In:          inBuf,
		Out:         &promptOut,
		Interactive: true,
		Localizer:   catalog.For(domi18n.LocaleEn),
	})
	if err != nil {
		t.Fatalf("NewStreamInteraction: %v", err)
	}

	titleMsg := domi18n.NewMessage(domi18n.KeyInteractHostKeyTitle)
	bodyMsg := domi18n.NewMessage(
		domi18n.KeyInteractHostKeyBody,
		domi18n.BoundStr("algorithm", "ssh-ed25519"),
		domi18n.BoundStr("fingerprint", "SHA256:testfp"),
		domi18n.BoundStr("endpoint", "10.0.0.8:22"),
	)
	confirmReq, err := ports.NewConfirmRequest(ports.ConfirmRequestSpec{
		Title:        titleMsg.Canonical(),
		Message:      bodyMsg.Canonical(),
		Subject:      "10.0.0.8:22",
		Risk:         security.RiskModerate,
		TitleMessage: algebraic.Some(titleMsg),
		BodyMessage:  algebraic.Some(bodyMsg),
	})
	if err != nil {
		t.Fatalf("NewConfirmRequest: %v", err)
	}

	m := tui.NewModel(tui.ModelOptions{
		InitialView:    tui.ViewHosts,
		Catalog:        catalog,
		Locale:         domi18n.LocaleEn,
		OnLocaleChange: buildTUILocaleSync(catalog, ui),
	})

	ctx := context.Background()
	if v, cErr := ui.Confirm(ctx, confirmReq); cErr != nil || v != security.VerdictAllow {
		t.Fatalf("Confirm(EN) 失败: v=%v err=%v", v, cErr)
	}
	assertSubstrings(t, "initial EN prompt", promptOut.String(), "[moderate] SSH Host Key Verification:", "[y/N]: ")

	promptOut.Reset()
	next, _ := m.Update(tea.KeyPressMsg{Code: 'L', Text: "L"})
	m = next.(tui.Model)
	if m.Locale() != domi18n.LocaleZh {
		t.Fatalf("按 L 后 TUI 语言期望 LocaleZh，实际=%v", m.Locale())
	}
	if v, cErr := ui.Confirm(ctx, confirmReq); cErr != nil || v != security.VerdictAllow {
		t.Fatalf("Confirm(ZH) 失败: v=%v err=%v", v, cErr)
	}
	assertSubstrings(t, "synced ZH prompt", promptOut.String(), "[中等风险] SSH 主机密钥验证:", "[y/N]: ")

	promptOut.Reset()
	next, _ = m.Update(tea.KeyPressMsg{Code: 'L', Text: "L"})
	m = next.(tui.Model)
	if m.Locale() != domi18n.LocaleEn {
		t.Fatalf("再次按 L 后 TUI 语言期望 LocaleEn，实际=%v", m.Locale())
	}
	if v, cErr := ui.Confirm(ctx, confirmReq); cErr != nil || v != security.VerdictAllow {
		t.Fatalf("Confirm(EN back) 失败: v=%v err=%v", v, cErr)
	}
	assertSubstrings(t, "synced back EN prompt", promptOut.String(), "[moderate] SSH Host Key Verification:", "[y/N]: ")
}

func TestWireRuntimeWithLocalizer_KeepsInteractionAndMCPIsolation(t *testing.T) {
	defer goleak.VerifyNone(t)
	setupInitializedRootEnv(t)
	catalog, err := i18n.LoadCatalog()
	if err != nil {
		t.Fatalf("LoadCatalog: %v", err)
	}
	ctx := context.Background()

	rt, err := wireRuntimeWith(ctx, cli.EngineInitOptions{
		Locale: domi18n.LocaleZh,
	}, runtimeModeCLI, strings.NewReader(""), io.Discard, runtimeWireExtra{loc: catalog.For(domi18n.LocaleZh)})
	if err != nil {
		t.Fatalf("wireRuntimeWith(CLI): %v", err)
	}
	defer func() {
		if cErr := rt.Close(ctx); cErr != nil {
			t.Errorf("rt.Close(CLI): %v", cErr)
		}
	}()
	if rt.interaction == nil || rt.engineCfg.Runtime.Interaction != rt.interaction {
		t.Fatalf("CLI 模式必须保留具体 *interact.Interaction 并注入 engine.Config")
	}
	syncFn := buildTUILocaleSync(catalog, rt.interaction)
	syncFn(domi18n.LocaleEn)
	syncFn(domi18n.LocaleZh)

	mcpRT, err := wireRuntimeWith(ctx, cli.EngineInitOptions{}, runtimeModeMCP, strings.NewReader(""), io.Discard, runtimeWireExtra{loc: catalog.For(domi18n.LocaleZh)})
	if err != nil {
		t.Fatalf("wireRuntimeWith(MCP): %v", err)
	}
	defer func() {
		if cErr := mcpRT.Close(ctx); cErr != nil {
			t.Errorf("mcpRT.Close: %v", cErr)
		}
	}()
	if mcpRT.interaction != nil || mcpRT.engineCfg.Runtime.Interaction != nil || mcpRT.engineCfg.Runtime.OperatorReadFS != nil || mcpRT.engineCfg.Runtime.Terminal != nil {
		t.Fatal("MCP 模式必须物理隔离 Interaction / OperatorReadFS / Terminal")
	}
}

func TestCmdXopsStructuredErrors_BilingualRenderAndSentinels(t *testing.T) {
	defer goleak.VerifyNone(t)
	homeDir, xopsHome := setupInitializedRootEnv(t)
	catalog, err := i18n.LoadCatalog()
	if err != nil {
		t.Fatalf("LoadCatalog: %v", err)
	}
	enLoc := catalog.For(domi18n.LocaleEn)
	zhLoc := catalog.For(domi18n.LocaleZh)
	ctx := context.Background()

	assertTakeoverStructuredErrors(t, enLoc, zhLoc)
	assertHostWiringStructuredErrors(t, ctx, homeDir, xopsHome, enLoc, zhLoc)
	assertSFTPShellAndShutdownErrors(t, ctx, xopsHome, catalog, enLoc, zhLoc)
}

func assertTakeoverStructuredErrors(t *testing.T, enLoc, zhLoc *i18n.Localizer) {
	t.Helper()
	notStarted, _ := execution.NewOutcomeNotStarted(execution.StartPhaseValidate, "denied", "policy blocked")
	unknown, _ := execution.NewOutcomeUnknown(execution.ExecPhaseTransportLost, "eof", "link dropped")
	cases := []struct {
		err    error
		wantID domi18n.MessageID
		wantEn string
		wantZh string
	}{
		{checkTakeoverOutcome(nil), i18n.KeyCmdTakeoverInvalidOutcome, "invalid outcome", "返回无效终态"},
		{checkTakeoverOutcome((*execution.OutcomeCompleted)(nil)), i18n.KeyCmdTakeoverInvalidOutcome, "invalid outcome", "返回无效终态"},
		{checkTakeoverOutcome(notStarted), i18n.KeyCmdTakeoverNotStarted, "not started", "启动前失败"},
		{checkTakeoverOutcome(unknown), i18n.KeyCmdTakeoverOutcomeUnknown, "outcome unknown", "终态未知"},
	}
	for _, tc := range cases {
		if id, ok := domi18n.ErrorID(tc.err); !ok || id != tc.wantID {
			t.Fatalf("ErrorID(%v) = (%q, %v), want %q", tc.err, id, ok, tc.wantID)
		}
		assertSubstrings(t, "takeover EN", enLoc.RenderError(tc.err), tc.wantEn)
		assertSubstrings(t, "takeover ZH", zhLoc.RenderError(tc.err), tc.wantZh)
	}
}

func assertHostWiringStructuredErrors(
	t *testing.T,
	ctx context.Context,
	homeDir, xopsHome pathalg.LocalDir,
	enLoc, zhLoc *i18n.Localizer,
) {
	t.Helper()
	uninitEnv := sys.NewHomeAwareEnv(nil)
	_, envErr := uninitEnv.LookupLocalIdentity()
	if !errors.Is(envErr, ports.ErrInvalidArgument) {
		t.Fatalf("未初始化 homeAwareEnv 必须保留 ports.ErrInvalidArgument，实际=%v", envErr)
	}
	assertSubstrings(t, "env EN", enLoc.RenderError(envErr), "homeAwareEnv is not initialized")
	assertSubstrings(t, "env ZH", zhLoc.RenderError(envErr), "尚未初始化")

	sample := filepath.Join(filepath.FromSlash(homeDir.String()), "oversize.txt")
	if err := os.WriteFile(sample, []byte("0123456789"), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	srcPath, _ := pathalg.ParseLocalSourcePath(sample)
	_, limErr := readOperatorFileHook(ctx, srcPath, pathalg.SymlinkFollowOperatorSource, 4)
	if !errors.Is(limErr, engine.ErrLimitExceeded) {
		t.Fatalf("readOperatorFileHook 超限必须保留 engine.ErrLimitExceeded，实际=%v", limErr)
	}
	assertSubstrings(t, "limit EN", enLoc.RenderError(limErr), "exceeds limit")
	assertSubstrings(t, "limit ZH", zhLoc.RenderError(limErr), "超过上限")

	_, _, auditHomeErr := resolveAuditLocation(xopsHome, homeDir, &store.PolicyConfigDTO{
		Guardrail: &store.GuardrailConfigDTO{AuditLog: "~/audit.jsonl"},
	})
	assertSubstrings(t, "audit home EN", enLoc.RenderError(auditHomeErr), "home directory")
	assertSubstrings(t, "audit home ZH", zhLoc.RenderError(auditHomeErr), "用户家目录")

	deps := vaultWireDeps{
		ScopedFS: osfs.NewScopedRootFS(),
		StateDir: xopsHome,
		HomeDir:  homeDir,
		Env:      sys.NewHomeAwareEnv(sys.NewSystemEnv()),
		Entropy:  sys.NewCryptoEntropy(),
		Proc:     sys.NewSystemProcess(),
	}
	_, defErr := buildVaultAdapters(context.Background(), &store.VaultConfigDTO{DefaultStore: "mystery"}, nil, deps)
	assertSubstrings(t, "vault default EN", enLoc.RenderError(defErr), "mystery")
	assertSubstrings(t, "vault default ZH", zhLoc.RenderError(defErr), "不是已知的默认存储")

	_, kindErr := buildVaultAdapters(context.Background(), &store.VaultConfigDTO{
		Stores: map[string]store.VaultStoreDTO{"bad": {Kind: "unsupported_xyz"}},
	}, nil, deps)
	assertSubstrings(t, "vault kind EN", enLoc.RenderError(kindErr), "unsupported_xyz")
	assertSubstrings(t, "vault kind ZH", zhLoc.RenderError(kindErr), "不支持的凭据库存储")
}

func assertSFTPShellAndShutdownErrors(
	t *testing.T,
	ctx context.Context,
	xopsHome pathalg.LocalDir,
	catalog *i18n.Catalog,
	enLoc, zhLoc *i18n.Localizer,
) {
	t.Helper()
	sftpErr := runSFTPShellSubEntry(ctx, nil, cli.SFTPShellStartRequest{
		InitOptions: cli.EngineInitOptions{},
		Locale:      domi18n.LocaleZh,
		TargetSpec:  "127.0.0.1",
		InitialDir:  "bad\x00dir",
		Stdin:       strings.NewReader(""),
		Stdout:      io.Discard,
		Stderr:      io.Discard,
	}, catalog, domi18n.LocaleZh)
	if id, ok := domi18n.ErrorID(sftpErr); !ok || id != i18n.KeyCmdInvalidDirPath {
		t.Fatalf("runSFTPShellSubEntry 非法 InitialDir 期望 KeyCmdInvalidDirPath，实际=(%q, %v, err=%v)", id, ok, sftpErr)
	}
	assertSubstrings(t, "sftp init dir ZH", zhLoc.RenderError(sftpErr), "路径", "非法")
	assertZeroRemainingLocks(t, xopsHome)

	cause := errors.New("boom-stage")
	st := newShutdownStack(time.Second)
	st.Add("audit", func(context.Context) error { return cause })
	shutErr := st.Close(ctx)
	if !errors.Is(shutErr, cause) {
		t.Fatalf("shutdownStack 必须保留底层错误链: %v", shutErr)
	}
	assertSubstrings(t, "shutdown EN", enLoc.RenderError(shutErr), "shutdown audit failed")
	assertSubstrings(t, "shutdown ZH", zhLoc.RenderError(shutErr), "停机阶段 audit 关闭失败")
}

type failingEnv struct{ base ports.EnvPort }

func (f failingEnv) LookupEnv(key string) (string, bool) { return f.base.LookupEnv(key) }
func (f failingEnv) Environ() map[string]string          { return f.base.Environ() }
func (f failingEnv) LookupLocalIdentity() (ports.LocalIdentityInfo, error) {
	return algebraic.Zero[ports.LocalIdentityInfo](), errors.New("identity probe failed")
}

type failingLongErrWriter struct{ err error }

func (w failingLongErrWriter) Write([]byte) (int, error) { return 0, w.err }

func TestCmdXopsNestedTargetAndComponentLabels_PureChinese(t *testing.T) {
	defer goleak.VerifyNone(t)

	homeDir, xopsHome := setupInitializedRootEnv(t)
	catalog, err := i18n.LoadCatalog()
	if err != nil {
		t.Fatalf("LoadCatalog: %v", err)
	}
	enLoc := catalog.For(domi18n.LocaleEn)
	zhLoc := catalog.For(domi18n.LocaleZh)
	ctx := context.Background()

	assertCmdXopsTargetLabels(t, ctx, homeDir, xopsHome, catalog, enLoc, zhLoc)
	assertCmdXopsComponentLabels(t, homeDir, xopsHome, enLoc, zhLoc)
}

func assertCmdXopsTargetLabels(
	t *testing.T,
	ctx context.Context,
	homeDir, xopsHome pathalg.LocalDir,
	catalog *i18n.Catalog,
	enLoc, zhLoc *i18n.Localizer,
) {
	t.Helper()
	_, _, _, idErr := resolveHostDirs(failingEnv{base: sys.NewSystemEnv()})
	assertPureBilingual(t, "local_identity", idErr, enLoc, zhLoc, "local identity", "本机身份")

	_, _, audFileErr := resolveAuditLocation(xopsHome, homeDir, &store.PolicyConfigDTO{
		Guardrail: &store.GuardrailConfigDTO{AuditLog: "/tmp/bad\x00audit.jsonl"},
	})
	assertPureBilingual(t, "audit_log_file", audFileErr, enLoc, zhLoc, "policy.guardrail.audit_log file", "policy.guardrail.audit_log 文件")

	sftpErr := runSFTPShellSubEntry(ctx, nil, cli.SFTPShellStartRequest{
		InitOptions: cli.EngineInitOptions{},
		Locale:      domi18n.LocaleZh,
		TargetSpec:  "127.0.0.1",
		InitialDir:  "bad\x00dir",
		Stdin:       strings.NewReader(""),
		Stdout:      io.Discard,
		Stderr:      io.Discard,
	}, catalog, domi18n.LocaleZh)
	assertPureBilingual(t, "initial_remote_dir", sftpErr, enLoc, zhLoc, "initial remote dir", "初始远端目录")

	deps := vaultWireDeps{
		ScopedFS: osfs.NewScopedRootFS(),
		StateDir: xopsHome,
		HomeDir:  homeDir,
		Env:      sys.NewHomeAwareEnv(sys.NewSystemEnv()),
		Entropy:  sys.NewCryptoEntropy(),
		Proc:     sys.NewSystemProcess(),
	}
	_, _, _, vDirErr := instantiateVaultStore("corp", store.VaultStoreDTO{Kind: "offline_aead", Path: "bad\x00dir"}, deps)
	assertPureBilingual(t, "vault_store", vDirErr, enLoc, zhLoc, "vault store corp", "凭据库存储 corp")
}

func assertCmdXopsComponentLabels(
	t *testing.T,
	homeDir, xopsHome pathalg.LocalDir,
	enLoc, zhLoc *i18n.Localizer,
) {
	t.Helper()
	deps := vaultWireDeps{
		ScopedFS: osfs.NewScopedRootFS(),
		StateDir: xopsHome,
		HomeDir:  homeDir,
		Env:      sys.NewHomeAwareEnv(sys.NewSystemEnv()),
		Entropy:  sys.NewCryptoEntropy(),
		Proc:     sys.NewSystemProcess(),
		NewOSKeychain: func(ports.EnvPort, ports.Entropy) (ports.SecretVault, error) {
			return nil, errors.New("keychain unavailable")
		},
	}
	_, _, _, helperErr := instantiateVaultStore("ext", store.VaultStoreDTO{Kind: "external_helper"}, deps)
	assertPureBilingual(t, "external_helper_vault", helperErr, enLoc, zhLoc, "external_helper vault ext", "external_helper 凭据库 ext")

	_, kcDefErr := buildDefaultVaultAdapters(context.Background(), "", nil, deps)
	assertPureBilingual(t, "platform_keychain_vault", kcDefErr, enLoc, zhLoc, "platform os_keychain vault", "平台 os_keychain 凭据库")

	_, _, _, kcNamedErr := instantiateVaultStore("mac", store.VaultStoreDTO{Kind: "os_keychain"}, deps)
	assertPureBilingual(t, "os_keychain_vault", kcNamedErr, enLoc, zhLoc, "os_keychain vault mac", "os_keychain 凭据库 mac")

	_, _, auditErr := buildAuditAdapters(osfs.NewScopedRootFS(), xopsHome, algebraic.None[pathalg.LocalRootedDest](), nil)
	assertPureBilingual(t, "process_instance_id", auditErr, enLoc, zhLoc, "process instance id", "进程实例 ID")

	var emptyCfg engine.Config
	var emptyExtras hostExtras
	_, invErr := initStoreAndPolicy(
		context.Background(),
		cli.EngineInitOptions{},
		runtimeModeCLI,
		algebraic.Zero[ports.LocalIdentityInfo](),
		&emptyCfg,
		&emptyExtras,
		newShutdownStack(defaultShutdownGrace),
	)
	assertPureBilingual(t, "inventory_store", invErr, enLoc, zhLoc, "inventory store", "资产存储")

	termErr := i18n.Wrap(errors.New("tty probe failed"), i18n.KeyCmdInitComponentFailed, i18n.Msg("component", i18n.NewMessage(i18n.KeyCmdCompTerminalAdapter)))
	assertPureBilingual(t, "terminal_adapter", termErr, enLoc, zhLoc, "terminal adapter", "终端适配器")

	wdErr := i18n.Wrap(errors.New("getwd failed"), i18n.KeyCmdResolveDirFailed, i18n.Msg("target", i18n.NewMessage(i18n.KeyCmdTargetWorkingDir)))
	assertPureBilingual(t, "working_directory", wdErr, enLoc, zhLoc, "working directory", "工作目录")
}

func assertPureBilingual(t *testing.T, label string, err error, enLoc, zhLoc *i18n.Localizer, wantEn, wantZh string) {
	t.Helper()
	if err == nil {
		t.Fatalf("%s 期望错误，实际 nil", label)
	}
	enText := enLoc.RenderError(err)
	zhText := zhLoc.RenderError(err)
	if !strings.Contains(enText, wantEn) {
		t.Fatalf("%s EN 缺少 %q: got=%q", label, wantEn, enText)
	}
	if !strings.Contains(zhText, wantZh) {
		t.Fatalf("%s ZH 缺少 %q: got=%q", label, wantZh, zhText)
	}
	if wantEn != wantZh && strings.Contains(zhText, wantEn) {
		t.Fatalf("%s ZH 不得泄露英文短语 %q: got=%q", label, wantEn, zhText)
	}
}

func TestRunProcess_PlaybookLongMarshalErrorBoundStrAndBatchStatusZh(t *testing.T) {
	defer goleak.VerifyNone(t)
	setupInitializedRootEnv(t)
	setProcessLocaleEnv(t, "zh", "", "", "zh_CN.UTF-8")

	code, _, errOut := runCLIInProc("hosts", "host", "add", "--id", "h1", "--address", "127.0.0.1:1")
	if code != 0 {
		t.Fatalf("hosts host add 失败: code=%d stderr=%q", code, errOut)
	}
	code, _, errOut = runCLIInProc("hosts", "identity", "add", "--id", "i1", "--user", "ops", "--auth-kind", "agent")
	if code != 0 {
		t.Fatalf("hosts identity add 失败: code=%d stderr=%q", code, errOut)
	}
	code, _, errOut = runCLIInProc("hosts", "node", "add", "--id", "n1", "--host", "h1", "--identity", "i1")
	if code != 0 {
		t.Fatalf("hosts node add 失败: code=%d stderr=%q", code, errOut)
	}

	pbYAML := "version: 2\nid: pb-long\nname: pb-long\non_error: fail_fast\ntarget:\n  nodes:\n    - n1\nsteps:\n  - id: s1\n    name: s1\n    action:\n      kind: shell\n      command: echo hi\n"
	longWriteErr := errors.New("write-boom-" + strings.Repeat("Z", 5000))
	var stderrBuf bytes.Buffer
	pbCode := runProcessWithContext(
		context.Background(),
		[]string{"--lang", "zh", "playbook", "run", "--stdin", "--json"},
		strings.NewReader(pbYAML),
		failingLongErrWriter{err: longWriteErr},
		&stderrBuf,
	)
	if pbCode != 1 {
		t.Fatalf("playbook JSON 写失败期望退出码 1，实际=%d stderr=%q", pbCode, stderrBuf.String())
	}
	gotErr := stderrBuf.String()
	if !strings.Contains(gotErr, "JSON 序列化失败") || !strings.Contains(gotErr, "write-boom-") {
		t.Fatalf("playbook 超长错误应保留诊断信息: %q", gotErr)
	}
	if strings.Contains(gotErr, "{err}") {
		t.Fatalf("playbook 超长错误绝不得退化为字面 {err}: %q", gotErr)
	}

	execCode, execOut, _ := runCLIInProc("--lang", "zh", "exec", "--all", "--", "echo", "hi")
	if execCode == 0 {
		t.Fatalf("不可达节点批量 exec 不应成功")
	}
	if !strings.Contains(execOut, "[未启动]") || strings.Contains(execOut, "[not_started]") {
		t.Fatalf("批量 exec 中文节点状态标签失配: stdout=%q", execOut)
	}
}
