package main

import (
	"bytes"
	"context"
	"io"
	"strings"
	"sync/atomic"
	"testing"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/cli"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/i18n"
)

func TestRememberNoticeHandlerAndRuntimeWiring(t *testing.T) {
	defer goleak.VerifyNone(t)

	cat, err := i18n.LoadCatalog()
	if err != nil {
		t.Fatalf("i18n.LoadCatalog: %v", err)
	}
	assertRememberNoticeHandler(t, cat)
	assertRememberRuntimeWiring(t, cat)
}

func assertRememberNoticeHandler(t *testing.T, cat *i18n.Catalog) {
	t.Helper()
	msg := domi18n.NewMessage(
		domi18n.KeyUCEngineRememberSavedNotice,
		domi18n.BoundStr("node", "web-01"),
		domi18n.BoundStr("summary", "password"),
	)
	for _, locCode := range []domi18n.Locale{domi18n.LocaleEn, domi18n.LocaleZh} {
		var stderr bytes.Buffer
		fn := buildRememberNoticeHandler(&stderr, cat.For(locCode), false)
		if fn == nil {
			t.Fatalf("locale=%s 期望非 nil 回调", locCode)
		}
		fn(msg)
		got := stderr.String()
		if !strings.HasPrefix(got, "xops: ") || !strings.HasSuffix(got, "\n") || !strings.Contains(got, "web-01") {
			t.Fatalf("locale=%s stderr 渲染格式异常: %q", locCode, got)
		}
	}
	var suppressed bytes.Buffer
	if buildRememberNoticeHandler(&suppressed, cat.For(domi18n.LocaleEn), true) != nil {
		t.Fatal("suppress=true 时必须返回 nil")
	}
	if buildRememberNoticeHandler(nil, cat.For(domi18n.LocaleEn), false) != nil {
		t.Fatal("stderr=nil 时必须返回 nil")
	}
}

func assertRememberRuntimeWiring(t *testing.T, cat *i18n.Catalog) {
	t.Helper()
	setupInitializedRootEnv(t)
	ctx := context.Background()

	var cliStderr bytes.Buffer
	cliRT, err := wireRuntimeWith(ctx, cli.EngineInitOptions{}, runtimeModeCLI, strings.NewReader(""), io.Discard, runtimeWireExtra{stderr: &cliStderr, loc: cat.For(domi18n.LocaleEn)})
	if err != nil {
		t.Fatalf("wireRuntimeWith(CLI): %v", err)
	}
	defer func() { _ = cliRT.Close(ctx) }()
	if cliRT.engineCfg.Storage.RememberPrompted != engine.RememberAsk || cliRT.engineCfg.Storage.OnRememberNotice == nil {
		t.Fatalf("CLI 模式期望 RememberAsk + 非 nil OnRememberNotice: mode=%v hasNotice=%v",
			cliRT.engineCfg.Storage.RememberPrompted, cliRT.engineCfg.Storage.OnRememberNotice != nil)
	}

	cliJSONRT, err := wireRuntimeWith(ctx, cli.EngineInitOptions{JSONOut: true}, runtimeModeCLI, strings.NewReader(""), io.Discard, runtimeWireExtra{
		stderr: &cliStderr,
		loc:    cat.For(domi18n.LocaleEn),
	})
	if err != nil {
		t.Fatalf("wireRuntimeWith(CLI JSON): %v", err)
	}
	defer func() { _ = cliJSONRT.Close(ctx) }()
	if cliJSONRT.engineCfg.Storage.OnRememberNotice != nil {
		t.Fatal("CLI --json 模式下 OnRememberNotice 必须为 nil")
	}

	mcpRT, err := wireRuntimeWith(ctx, cli.EngineInitOptions{}, runtimeModeMCP, strings.NewReader(""), io.Discard, runtimeWireExtra{stderr: &cliStderr, loc: cat.For(domi18n.LocaleEn)})
	if err != nil {
		t.Fatalf("wireRuntimeWith(MCP): %v", err)
	}
	defer func() { _ = mcpRT.Close(ctx) }()
	if mcpRT.engineCfg.Storage.RememberPrompted != engine.RememberNever || mcpRT.engineCfg.Storage.OnRememberNotice != nil {
		t.Fatalf("MCP 模式必须强制 RememberNever 且 OnRememberNotice==nil: mode=%v hasNotice=%v",
			mcpRT.engineCfg.Storage.RememberPrompted, mcpRT.engineCfg.Storage.OnRememberNotice != nil)
	}

	var liveStderr bytes.Buffer
	liveRT, err := wireRuntimeWith(ctx, cli.EngineInitOptions{}, runtimeModeCLI, strings.NewReader(""), io.Discard, runtimeWireExtra{stderr: &liveStderr, loc: cat.For(domi18n.LocaleEn)})
	if err != nil {
		t.Fatalf("wireRuntimeWith(live): %v", err)
	}
	defer func() { _ = liveRT.Close(ctx) }()
	noticeMsg := domi18n.NewMessage(
		domi18n.KeyUCEngineRememberSavedNotice,
		domi18n.BoundStr("node", "live-web"),
		domi18n.BoundStr("summary", "password"),
	)
	liveRT.engineCfg.Storage.OnRememberNotice(noticeMsg)
	enOut := liveStderr.String()
	liveStderr.Reset()

	syncFn := buildTUILocaleSync(cat, liveRT.interaction, liveRT.noticeLoc)
	syncFn(domi18n.LocaleZh)
	liveRT.engineCfg.Storage.OnRememberNotice(noticeMsg)
	zhOut := liveStderr.String()
	if enOut == "" || zhOut == "" || enOut == zhOut || !strings.Contains(zhOut, "live-web") {
		t.Fatalf("TUI 热切语种后 OnRememberNotice 应立即切换为中文: en=%q zh=%q", enOut, zhOut)
	}

	assertQuietRememberRuntimeWiring(t, ctx, cat)
}

func assertQuietRememberRuntimeWiring(t *testing.T, ctx context.Context, cat *i18n.Catalog) {
	t.Helper()
	var quietStderr bytes.Buffer
	quietRT, err := wireRuntimeWith(ctx, cli.EngineInitOptions{Quiet: true}, runtimeModeCLI, strings.NewReader(""), io.Discard, runtimeWireExtra{
		stderr: &quietStderr,
		loc:    cat.For(domi18n.LocaleEn),
	})
	if err != nil {
		t.Fatalf("wireRuntimeWith(CLI Quiet): %v", err)
	}
	defer func() { _ = quietRT.Close(ctx) }()
	if quietRT.engineCfg.Storage.OnRememberNotice != nil || quietRT.engineCfg.Storage.RememberPrompted != engine.RememberNever {
		t.Fatalf("CLI -q 模式必须抑制 OnRememberNotice 且默认 RememberNever: mode=%v hasNotice=%v",
			quietRT.engineCfg.Storage.RememberPrompted, quietRT.engineCfg.Storage.OnRememberNotice != nil)
	}
	nQuiet, _ := inventory.ParseNodeID("rem-quiet-1")
	remSpec := clikit.RememberCallOptionsForRuntime(&clikit.Runtime{}, clikit.RememberFlags{Enabled: true, NodeID: algebraic.Some(nQuiet)})
	if m, ok := remSpec.Mode.Get(); !ok || m != engine.RememberAlways || !remSpec.AllowNonInteractive || remSpec.Alias != "rem-quiet-1" {
		t.Fatalf("显式 --remember 必须透传 RememberAlways+AllowNonInteractive: %+v", remSpec)
	}
}

func TestBuildLiveRememberNoticeHandler_M14_ConcurrentStderrWriteSafe(t *testing.T) {
	defer goleak.VerifyNone(t)

	cat, err := i18n.LoadCatalog()
	if err != nil {
		t.Fatalf("LoadCatalog: %v", err)
	}
	var locPtr atomic.Pointer[i18n.Localizer]
	locPtr.Store(cat.For(domi18n.LocaleEn))
	var stderr bytes.Buffer
	handler := buildLiveRememberNoticeHandler(&stderr, &locPtr, false)
	if handler == nil {
		t.Fatal("buildLiveRememberNoticeHandler 返回 nil")
	}

	msg := domi18n.NewMessage(
		domi18n.KeyUCEngineRememberSavedNotice,
		domi18n.BoundStr("node", "race-web"),
		domi18n.BoundStr("summary", "password"),
	)
	const workers, perWorker = 8, 16
	if err := runConcurrentNoticeWorkers(cat, &locPtr, handler, msg, workers, perWorker); err != nil {
		t.Fatalf("conc.RunWait: %v", err)
	}
	assertNoticeLinesWellFormed(t, stderr.String(), workers*perWorker, "race-web")
}

func runConcurrentNoticeWorkers(
	cat *i18n.Catalog,
	locPtr *atomic.Pointer[i18n.Localizer],
	handler func(domi18n.Message),
	msg domi18n.Message,
	workers, perWorker int,
) error {
	return conc.RunWait(context.Background(), func(_ context.Context, n *conc.Nursery) error {
		for w := range workers {
			workerID := w
			if err := n.Go(func(context.Context) error {
				emitRememberNoticeBatch(cat, locPtr, handler, msg, workerID, perWorker)
				return nil
			}); err != nil {
				return err
			}
		}
		return nil
	})
}

func emitRememberNoticeBatch(
	cat *i18n.Catalog,
	locPtr *atomic.Pointer[i18n.Localizer],
	handler func(domi18n.Message),
	msg domi18n.Message,
	workerID, perWorker int,
) {
	for i := range perWorker {
		if (workerID+i)%2 == 0 {
			locPtr.Store(cat.For(domi18n.LocaleZh))
		} else {
			locPtr.Store(cat.For(domi18n.LocaleEn))
		}
		handler(msg)
	}
}

func assertNoticeLinesWellFormed(t *testing.T, raw string, wantCount int, wantSub string) {
	t.Helper()
	lines := strings.Split(strings.TrimSuffix(raw, "\n"), "\n")
	if len(lines) != wantCount {
		t.Fatalf("M14 回归：并发写入期望 %d 行完整输出，实际=%d", wantCount, len(lines))
	}
	for i, line := range lines {
		if !strings.HasPrefix(line, "xops: ") || !strings.Contains(line, wantSub) {
			t.Fatalf("M14 回归：第 %d 行发生交错或格式损坏: %q", i, line)
		}
	}
}
