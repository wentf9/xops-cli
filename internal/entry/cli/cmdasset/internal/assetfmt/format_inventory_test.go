package assetfmt

import (
	"bytes"
	jsonv2 "encoding/json/v2"
	"strings"
	"testing"
	"unicode/utf8"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domdns "github.com/wentf9/xops-cli/core/domain/dns"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/entry/internal/termkit"
	"github.com/wentf9/xops-cli/internal/i18n"
	"github.com/wentf9/xops-cli/internal/termstyle"
)

func newResolveColorRuntime(t *testing.T, mode termstyle.Mode, tty bool) (*clikit.Runtime, *bytes.Buffer) {
	t.Helper()
	cat, err := i18n.LoadCatalog()
	if err != nil {
		t.Fatalf("LoadCatalog: %v", err)
	}
	var out bytes.Buffer
	rt := &clikit.Runtime{
		Stdout:          &out,
		Stderr:          &bytes.Buffer{},
		Catalog:         cat,
		Localizer:       cat.For(domi18n.LocaleEn),
		PreScannedColor: algebraic.Some(mode),
		HostColor: termstyle.HostCaps{
			Stdout: termstyle.StreamCaps{IsTTY: tty, VTEnabled: tty},
			Stderr: termstyle.StreamCaps{IsTTY: tty, VTEnabled: tty},
		},
	}
	return rt, &out
}

func assertBalancedAccentSGR(t *testing.T, label, out string) {
	t.Helper()
	const openSeq = "\x1b[36m"
	const resetSeq = "\x1b[0m"

	if !utf8.ValidString(out) {
		t.Fatalf("%s 输出包含非法 UTF-8", label)
	}
	opens := strings.Count(out, openSeq)
	resets := strings.Count(out, resetSeq)
	if opens == 0 || opens != resets {
		t.Fatalf("%s ANSI SGR 未成对闭合: opens=%d resets=%d", label, opens, resets)
	}
	rest := out
	for {
		idx := strings.Index(rest, openSeq)
		if idx < 0 {
			break
		}
		afterOpen := rest[idx+len(openSeq):]
		closeIdx := strings.Index(afterOpen, resetSeq)
		if closeIdx < 0 {
			t.Fatalf("%s 检测到未闭合的 %q（存在颜色泄漏）", label, openSeq)
		}
		if nextOpen := strings.Index(afterOpen[:closeIdx], openSeq); nextOpen >= 0 {
			t.Fatalf("%s 检测到嵌套未闭合的 %q", label, openSeq)
		}
		rest = afterOpen[closeIdx+len(resetSeq):]
	}
	originIdx := strings.Index(out, " origin=")
	lastResetIdx := strings.LastIndex(out, resetSeq)
	if originIdx < 0 || lastResetIdx < 0 || lastResetIdx > originIdx {
		t.Fatalf("%s 节点重置序列未在后续字段前闭合: lastReset=%d origin=%d", label, lastResetIdx, originIdx)
	}
}

func assertStripLinesEqual(t *testing.T, label, colored, plain string) {
	t.Helper()
	cLines := strings.Split(colored, "\n")
	pLines := strings.Split(plain, "\n")
	if len(cLines) != len(pLines) {
		t.Fatalf("%s 行数不一致: colored=%d plain=%d", label, len(cLines), len(pLines))
	}
	for i := range cLines {
		if got := termkit.SanitizeDisplay(cLines[i]); got != pLines[i] {
			t.Fatalf("%s 第 %d 行去色后与禁色模式输出不等: len(got)=%d len(want)=%d", label, i, len(got), len(pLines[i]))
		}
	}
}

type resolvedBoundaryCase struct {
	name            string
	nodeID          string
	wantPaintedBody string
	forbidSubstrs   []string
}

func assertResolvedTargetBoundaryCase(t *testing.T, tc resolvedBoundaryCase) {
	t.Helper()
	v := resolvedTargetView{
		OK:         true,
		NodeID:     tc.nodeID,
		Origin:     "managed",
		Endpoint:   "192.0.2.10:22",
		HopCount:   1,
		PlanDigest: "sha256:deadbeef",
	}
	var zeroTrace domdns.ResolutionTrace

	rtAlways, outAlways := newResolveColorRuntime(t, termstyle.ModeAlways, false)
	if code := renderResolvedTargetView(rtAlways, v, zeroTrace, false); code != clikit.ExitOK {
		t.Fatalf("ModeAlways exit=%d, want %d", code, clikit.ExitOK)
	}
	colored := outAlways.String()
	assertBalancedAccentSGR(t, tc.name+" --color=always", colored)

	wantSpan := "\x1b[36m" + tc.wantPaintedBody + "\x1b[0m"
	if !strings.Contains(colored, wantSpan) {
		t.Fatalf("%s --color=always 缺少预期的完整着色节点区间 (wantLen=%d)", tc.name, len(wantSpan))
	}
	for _, bad := range tc.forbidSubstrs {
		if strings.Contains(colored, bad) {
			t.Fatalf("%s --color=always 泄露非法序列 %q", tc.name, bad)
		}
	}

	rtNever, outNever := newResolveColorRuntime(t, termstyle.ModeNever, true)
	if code := renderResolvedTargetView(rtNever, v, zeroTrace, false); code != clikit.ExitOK {
		t.Fatalf("ModeNever exit=%d, want %d", code, clikit.ExitOK)
	}
	plain := outNever.String()
	if strings.Contains(plain, "\x1b") {
		t.Fatalf("%s --color=never 不应输出任何转义字符", tc.name)
	}
	assertStripLinesEqual(t, tc.name, colored, plain)

	rtJSON, outJSON := newResolveColorRuntime(t, termstyle.ModeAlways, true)
	if code := renderResolvedTargetView(rtJSON, v, zeroTrace, true); code != clikit.ExitOK {
		t.Fatalf("JSON ModeAlways exit=%d, want %d", code, clikit.ExitOK)
	}
	if strings.Contains(outJSON.String(), "\x1b[") {
		t.Fatalf("%s --json --color=always 不应输出裸 ANSI 序列", tc.name)
	}
	var decoded map[string]any
	if err := jsonv2.Unmarshal(outJSON.Bytes(), &decoded); err != nil {
		t.Fatalf("%s --json --color=always 非法 JSON: %v", tc.name, err)
	}
}

func TestRenderResolvedTarget_BoundedAccentColorBoundary(t *testing.T) {
	defer goleak.VerifyNone(t)

	cases := []resolvedBoundaryCase{
		{
			name:            "overlong_ascii_4200",
			nodeID:          strings.Repeat("a", 4200),
			wantPaintedBody: strings.Repeat("a", termstyle.MaxBoundedParamBytes),
		},
		{
			name:            "overlong_utf8_cjk_4200",
			nodeID:          strings.Repeat("节", 1400),
			wantPaintedBody: strings.Repeat("节", termstyle.MaxBoundedParamBytes/3),
		},
		{
			name:            "adversarial_osc_bel_over_4096_with_suffix",
			nodeID:          "\x1b]52;c;" + strings.Repeat("A", 4500) + "\x07" + "prod-web-01",
			wantPaintedBody: "prod-web-01",
			forbidSubstrs:   []string{"\x1b]", "AAAA"},
		},
		{
			name:            "adversarial_osc_st_over_4096_with_suffix",
			nodeID:          "\x1b]0;" + strings.Repeat("B", 4500) + "\x1b\\" + "edge-node-02",
			wantPaintedBody: "edge-node-02",
			forbidSubstrs:   []string{"\x1b]", "BBBB"},
		},
		{
			name:            "adversarial_csi_multiline_over_4200",
			nodeID:          "\x1b[31m" + strings.Repeat("x", 2100) + "\n\u202e" + strings.Repeat("y", 2100) + "\x1b[0m",
			wantPaintedBody: strings.Repeat("x", 2100) + strings.Repeat("y", termstyle.MaxBoundedParamBytes-2100),
			forbidSubstrs:   []string{"\x1b[31m", "\u202e"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assertResolvedTargetBoundaryCase(t, tc)
		})
	}
}

func TestPaintBoundedParam_Invariants(t *testing.T) {
	defer goleak.VerifyNone(t)

	enabled := termstyle.NewStyler(termstyle.ProfileANSI16)
	disabled := termstyle.Disabled()

	if got := paintBoundedParam(enabled, termstyle.RoleAccent, ""); got != "" {
		t.Fatalf("空串着色期望空串，实际=%q", got)
	}
	if got := paintBoundedParam(enabled, termstyle.RoleAccent, "\x1b]52;c;evil\x07"); got != "" {
		t.Fatalf("纯转义输入期望空串，实际=%q", got)
	}

	longRaw := strings.Repeat("z", domi18n.MaxParamStringBytes+256)
	for _, role := range []termstyle.Role{termstyle.RoleAccent, termstyle.RoleMatchSel} {
		painted := paintBoundedParam(enabled, role, longRaw)
		if len(painted) > domi18n.MaxParamStringBytes {
			t.Fatalf("role=%v 包装后超长: len=%d > %d", role, len(painted), domi18n.MaxParamStringBytes)
		}
		if !strings.HasSuffix(painted, "\x1b[0m") {
			t.Fatalf("role=%v 缺少结尾重置序列", role)
		}
		boundVal, ok := i18n.BoundStr("node", painted).StringVal()
		if !ok || boundVal != painted {
			t.Fatalf("i18n.BoundStr 改写或截断了 paintBoundedParam 输出: ok=%v len(got)=%d len(want)=%d", ok, len(boundVal), len(painted))
		}
		if plain := paintBoundedParam(disabled, role, longRaw); termkit.SanitizeDisplay(painted) != plain {
			t.Fatalf("role=%v 去色后与禁色模式不等: len(got)=%d len(want)=%d", role, len(termkit.SanitizeDisplay(painted)), len(plain))
		}
	}
}
