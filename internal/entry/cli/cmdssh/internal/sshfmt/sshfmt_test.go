package sshfmt_test

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/entry/cli/cmdssh/internal/sshfmt"
	rooti18n "github.com/wentf9/xops-cli/internal/i18n"
)

func TestCleanupAndPostAnnounceErrorHelpers(t *testing.T) {
	defer goleak.VerifyNone(t)

	var stdout, stderr bytes.Buffer
	rt := &clikit.Runtime{Stdout: &stdout, Stderr: &stderr}

	code := clikit.ExitOK
	sshfmt.ReportCleanupError(rt, errors.New("stop-failed"), &code)
	if code != clikit.ExitGeneral || !strings.Contains(stderr.String(), "stop-failed") {
		t.Fatalf("清理失败必须提升退出码并写 stderr: code=%d stderr=%q", code, stderr.String())
	}
	code2 := clikit.ExitSSHError
	sshfmt.ReportCleanupError(rt, errors.New("stop-failed-2"), &code2)
	if code2 != clikit.ExitSSHError {
		t.Fatalf("既有非零业务退出码不得被覆盖: code=%d", code2)
	}

	stdout.Reset()
	stderr.Reset()
	if c := sshfmt.FailAfterAnnounce(rt, true, errors.New("forward dropped")); c != clikit.ExitSSHError {
		t.Fatalf("FailAfterAnnounce 应返回 ExitSSHError，实际=%d", c)
	}
	if stdout.Len() != 0 || !strings.Contains(stderr.String(), "forward dropped") {
		t.Fatalf("JSON 模式下 post-announce 错误不得污染 stdout: stdout=%q stderr=%q", stdout.String(), stderr.String())
	}
}

func TestLocalizeBatchNodeStatus_Bilingual(t *testing.T) {
	defer goleak.VerifyNone(t)

	cat, err := rooti18n.LoadCatalog()
	if err != nil {
		t.Fatalf("LoadCatalog 失败: %v", err)
	}
	enLoc := cat.For(i18n.LocaleEn)
	zhLoc := cat.For(i18n.LocaleZh)
	var zeroNR engine.BatchNodeResult
	if got := sshfmt.LocalizeBatchNodeStatus(enLoc, zeroNR); got != "failed" {
		t.Fatalf("EN 零值 BatchNodeResult 状态期望 failed，实际=%q", got)
	}
	if got := sshfmt.LocalizeBatchNodeStatus(zhLoc, zeroNR); got != "失败" {
		t.Fatalf("ZH 零值 BatchNodeResult 状态期望 失败，实际=%q", got)
	}
}

func TestSSHConfigDump_Exactly56KeysWithoutCanonicalize(t *testing.T) {
	defer goleak.VerifyNone(t)

	ep, err := netaddr.ParseEndpoint("10.0.0.10:2222")
	if err != nil {
		t.Fatalf("ParseEndpoint: %v", err)
	}
	unset := option.UnsetOptionLayer()
	pol, err := option.ResolveEffectivePolicy(option.OriginManaged, ep, unset, unset, unset, unset)
	if err != nil {
		t.Fatalf("ResolveEffectivePolicy: %v", err)
	}
	entries := sshfmt.BuildSSHConfigDumpEntries(pol)
	if len(entries) != 56 {
		t.Fatalf("ssh -G 展开配置条目数期望 56 项，实际=%d", len(entries))
	}
	forbidden := map[string]bool{
		"canonicaldomains":            true,
		"canonicalizefallbacklocal":   true,
		"canonicalizehostname":        true,
		"canonicalizemaxdots":         true,
		"canonicalizepermittedcnames": true,
	}
	seen := make(map[string][]string, len(entries))
	for _, entry := range entries {
		if forbidden[entry.Key] {
			t.Fatalf("ssh -G 不得再包含已废弃键 %q", entry.Key)
		}
		seen[entry.Key] = entry.Values
	}
	if got := seen["hostname"]; len(got) != 1 || got[0] != "10.0.0.10" {
		t.Fatalf("hostname 期望 [10.0.0.10]，实际=%v", got)
	}
	if got := seen["port"]; len(got) != 1 || got[0] != "2222" {
		t.Fatalf("port 期望 [2222]，实际=%v", got)
	}
	assertDumpScalar(t, seen, "connecttimeout", "15")
	assertDumpScalar(t, seen, "serveraliveinterval", "30")
	assertDumpScalar(t, seen, "serveralivecountmax", "3")
	assertDumpScalar(t, seen, "forwardx11", "no")
	assertDumpScalar(t, seen, "forwardx11trusted", "no")
	assertDumpScalar(t, seen, "forwardx11timeout", "1200")
	assertDumpScalar(t, seen, "xauthlocation", "none")
	assertDisabledTransportConfigDump(t, ep)
	assertForwardX11ConfigDumpCases(t, ep)
}

func assertDumpScalar(t *testing.T, gotMap map[string][]string, key, want string) {
	t.Helper()
	if got := gotMap[key]; len(got) != 1 || got[0] != want {
		t.Fatalf("%s 期望 [%s]，实际=%v", key, want, got)
	}
}

func assertDisabledTransportConfigDump(t *testing.T, ep netaddr.Endpoint) {
	t.Helper()
	unset := option.UnsetOptionLayer()
	cliDisable := unset.
		WithConnectTimeout(algebraic.ZeroDuration()).
		WithServerAliveInterval(algebraic.ZeroDuration())
	polDisabled, err := option.ResolveEffectivePolicy(option.OriginManaged, ep, cliDisable, unset, unset, unset)
	if err != nil {
		t.Fatalf("ResolveEffectivePolicy(disable): %v", err)
	}
	disabledMap := make(map[string][]string, 56)
	for _, entry := range sshfmt.BuildSSHConfigDumpEntries(polDisabled) {
		disabledMap[entry.Key] = entry.Values
	}
	assertDumpScalar(t, disabledMap, "connecttimeout", "none")
	assertDumpScalar(t, disabledMap, "serveraliveinterval", "0")
}

func assertForwardX11ConfigDumpCases(t *testing.T, ep netaddr.Endpoint) {
	t.Helper()
	unset := option.UnsetOptionLayer()

	polUntrusted, err := option.ResolveEffectivePolicy(option.OriginManaged, ep, unset.WithForwardX11(true), unset, unset, unset)
	if err != nil {
		t.Fatalf("ResolveEffectivePolicy(untrusted x11): %v", err)
	}
	untrustedMap := dumpEntriesMap(sshfmt.BuildSSHConfigDumpEntries(polUntrusted))
	assertDumpScalar(t, untrustedMap, "forwardx11", "yes")
	assertDumpScalar(t, untrustedMap, "forwardx11trusted", "no")
	assertDumpScalar(t, untrustedMap, "forwardx11timeout", "1200")
	assertDumpScalar(t, untrustedMap, "xauthlocation", "none")

	xauthLoc, err := option.ParseXAuthLocation("/opt/X11/bin/xauth")
	if err != nil {
		t.Fatalf("ParseXAuthLocation: %v", err)
	}
	cliTrusted := unset.
		WithForwardX11(true).
		WithForwardX11Trusted(true).
		WithForwardX11Timeout(algebraic.ZeroDuration()).
		WithXAuthLocation(xauthLoc)
	polTrusted, err := option.ResolveEffectivePolicy(option.OriginManaged, ep, cliTrusted, unset, unset, unset)
	if err != nil {
		t.Fatalf("ResolveEffectivePolicy(trusted x11): %v", err)
	}
	trustedMap := dumpEntriesMap(sshfmt.BuildSSHConfigDumpEntries(polTrusted))
	assertDumpScalar(t, trustedMap, "forwardx11", "yes")
	assertDumpScalar(t, trustedMap, "forwardx11trusted", "yes")
	assertDumpScalar(t, trustedMap, "forwardx11timeout", "0")
	assertDumpScalar(t, trustedMap, "xauthlocation", "/opt/X11/bin/xauth")
}

func dumpEntriesMap(entries []sshfmt.ConfigDumpEntry) map[string][]string {
	out := make(map[string][]string, len(entries))
	for _, entry := range entries {
		out[entry.Key] = entry.Values
	}
	return out
}

func TestRenderBatchExecResult_InvalidReportExitCodeMapping(t *testing.T) {
	defer goleak.VerifyNone(t)

	var stdout, stderr bytes.Buffer
	rt := &clikit.Runtime{Stdout: &stdout, Stderr: &stderr}
	var zeroRep engine.BatchExecReport

	noTargetsErr := i18n.WrapSentinel(engine.ErrInvalidRequest, engine.ErrNoTargets)
	code := sshfmt.RenderBatchExecResult(rt, zeroRep, noTargetsErr, true, false)
	if code != clikit.ExitUsage || !strings.Contains(stdout.String(), `"error_code":"no_targets"`) {
		t.Fatalf("ErrNoTargets 批量执行无效报告期望 ExitUsage(2) + no_targets，实际 code=%d stdout=%q", code, stdout.String())
	}

	stdout.Reset()
	stderr.Reset()
	if code := sshfmt.RenderBatchExecResult(rt, zeroRep, engine.ErrDialFailed, true, false); code != clikit.ExitGeneral {
		t.Fatalf("通用错误期望 ExitGeneral(1)，实际=%d", code)
	}
}
