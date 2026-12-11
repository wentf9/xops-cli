package tuitheme_test

import (
	"math"
	"strings"
	"testing"

	"charm.land/lipgloss/v2"
	"github.com/wentf9/xops-cli/internal/entry/tui/internal/tuitheme"
	"github.com/wentf9/xops-cli/internal/termstyle"
)

func TestNewTheme_LightDarkAdaptiveAndProgressBar(t *testing.T) {
	dark := tuitheme.NewTheme(true)
	light := tuitheme.NewTheme(false)
	if !dark.IsDark || light.IsDark {
		t.Fatalf("明暗主题标志异常: dark=%v light=%v", dark.IsDark, light.IsDark)
	}
	if dark.Profile != termstyle.ProfileTrueColor || light.Profile != termstyle.ProfileTrueColor {
		t.Fatalf("NewTheme 默认应保持 ProfileTrueColor: dark=%v light=%v", dark.Profile, light.Profile)
	}
	def := tuitheme.NewDefaultTheme()
	if !def.IsDark || def.Profile != termstyle.ProfileTrueColor {
		t.Fatalf("默认主题应为深色 TrueColor 模式: isDark=%v profile=%v", def.IsDark, def.Profile)
	}

	cases := []struct {
		name       string
		pct        float64
		width      int
		wantFilled int
		wantEmpty  int
	}{
		{"zero", 0, 10, 0, 10},
		{"low", 40, 10, 4, 6},
		{"warn", 70, 10, 7, 3},
		{"crit", 90, 10, 9, 1},
		{"over100", 150, 10, 10, 0},
		{"negative", -5, 10, 0, 10},
		{"nan", math.NaN(), 10, 0, 10},
		{"pos_inf", math.Inf(1), 10, 0, 10},
		{"neg_inf", math.Inf(-1), 10, 0, 10},
		{"default_width", 50, 0, tuitheme.DefaultProgressBarWidth / 2, tuitheme.DefaultProgressBarWidth / 2},
	}
	for _, tc := range cases {
		assertProgressBar(t, tc.name, dark, tc.pct, tc.width, tc.wantFilled, tc.wantEmpty)
		assertProgressBar(t, tc.name, light, tc.pct, tc.width, tc.wantFilled, tc.wantEmpty)
	}
}

func TestNewThemeWithProfile_MonochromeZeroColorCodes(t *testing.T) {
	themes := []struct {
		name  string
		theme tuitheme.Theme
	}{
		{"dark_none", tuitheme.NewThemeWithProfile(true, termstyle.ProfileNone)},
		{"light_none", tuitheme.NewThemeWithProfile(false, termstyle.ProfileNone)},
		{"invalid_profile_failclosed", tuitheme.NewThemeWithProfile(true, termstyle.Profile(99))},
	}

	for _, tc := range themes {
		t.Run(tc.name, func(t *testing.T) {
			assertMonochromeTheme(t, tc.theme)
		})
	}

	darkMono := namedThemeStyles(tuitheme.NewThemeWithProfile(true, termstyle.ProfileNone))
	lightMono := namedThemeStyles(tuitheme.NewThemeWithProfile(false, termstyle.ProfileNone))
	for i := range darkMono {
		if darkMono[i].style.Render("XOps") != lightMono[i].style.Render("XOps") {
			t.Fatalf("单色主题样式 %s 在深浅背景下输出不一致", darkMono[i].name)
		}
	}
}

func assertMonochromeTheme(t *testing.T, th tuitheme.Theme) {
	t.Helper()
	if th.Profile != termstyle.ProfileNone {
		t.Fatalf("单色主题 Profile 期望 ProfileNone，实际=%v", th.Profile)
	}
	for _, st := range namedThemeStyles(th) {
		rendered := st.style.Render("sample")
		if code, hasColor := firstANSIColorParam(rendered); hasColor {
			t.Fatalf("单色样式 %s 不得输出前后景色码（命中 SGR %d）: %q", st.name, code, rendered)
		}
		if !strings.Contains(stripANSI(rendered), "sample") {
			t.Fatalf("单色样式 %s 丢失原始文本: %q", st.name, rendered)
		}
	}
	assertMonochromeStructuralFormatting(t, th)
}

func TestNewThemeWithProfile_ColoredProfilesAndProgressBarContrast(t *testing.T) {
	for _, prof := range []termstyle.Profile{termstyle.ProfileANSI16, termstyle.ProfileANSI256, termstyle.ProfileTrueColor} {
		for _, isDark := range []bool{true, false} {
			th := tuitheme.NewThemeWithProfile(isDark, prof)
			if th.Profile != prof || th.IsDark != isDark {
				t.Fatalf("主题元数据失配: got=(isDark=%v, profile=%v) want=(%v, %v)", th.IsDark, th.Profile, isDark, prof)
			}
			if _, hasColor := firstANSIColorParam(th.Title.Render("XOps")); !hasColor {
				t.Fatalf("彩色主题 (%v, isDark=%v) Title 应包含 ANSI 色彩序列", prof, isDark)
			}
		}
	}

	mono := tuitheme.NewThemeWithProfile(true, termstyle.ProfileNone)
	colored := tuitheme.NewThemeWithProfile(true, termstyle.ProfileTrueColor)
	for _, pct := range []float64{0, 40, 70, 90, math.NaN()} {
		gotMono := tuitheme.RenderProgressBar(mono, pct, 10)
		if code, hasColor := firstANSIColorParam(gotMono); hasColor {
			t.Fatalf("单色进度条(pct=%v) 不得包含颜色码(SGR %d): %q", pct, code, gotMono)
		}
		gotColored := tuitheme.RenderProgressBar(colored, pct, 10)
		if _, hasColor := firstANSIColorParam(gotColored); !hasColor {
			t.Fatalf("彩色进度条(pct=%v) 应包含颜色码: %q", pct, gotColored)
		}
	}
	assertProgressBar(t, "mono_low", mono, 40, 10, 4, 6)
	assertProgressBar(t, "mono_warn", mono, 70, 10, 7, 3)
	assertProgressBar(t, "mono_crit", mono, 90, 10, 9, 1)
	assertProgressBar(t, "mono_nan", mono, math.NaN(), 10, 0, 10)
}

type namedStyle struct {
	name  string
	style lipgloss.Style
}

func namedThemeStyles(th tuitheme.Theme) []namedStyle {
	return []namedStyle{
		{"Title", th.Title},
		{"TabActive", th.TabActive},
		{"TabIdle", th.TabIdle},
		{"BannerErr", th.BannerErr},
		{"BannerWrn", th.BannerWrn},
		{"Selected", th.Selected},
		{"MultiSelected", th.MultiSelected},
		{"Muted", th.Muted},
		{"Section", th.Section},
		{"Footer", th.Footer},
		{"BarLow", th.BarLow},
		{"BarWarn", th.BarWarn},
		{"BarCrit", th.BarCrit},
		{"BarTrack", th.BarTrack},
		{"ModalBorder", th.ModalBorder},
		{"ModalTitle", th.ModalTitle},
		{"FieldActive", th.FieldActive},
		{"FieldIdle", th.FieldIdle},
		{"FieldErr", th.FieldErr},
		{"Success", th.Success},
		{"LogHighlight", th.LogHighlight},
		{"PausedBadge", th.PausedBadge},
	}
}

func assertMonochromeStructuralFormatting(t *testing.T, th tuitheme.Theme) {
	t.Helper()
	assertHasSGRParams(t, "Title", th.Title.Render("x"), 1)
	assertHasSGRParams(t, "TabActive", th.TabActive.Render("x"), 1, 7)
	if got := th.TabIdle.Render("x"); got != " x " {
		t.Fatalf("TabIdle 期望仅保留左右 1 格内边距 \" x \"，实际=%q", got)
	}
	assertHasSGRParams(t, "BannerErr", th.BannerErr.Render("x"), 1, 7)
	assertHasSGRParams(t, "BannerWrn", th.BannerWrn.Render("x"), 1, 4)
	assertHasSGRParams(t, "Selected", th.Selected.Render("x"), 1, 7)
	assertHasSGRParams(t, "MultiSelected", th.MultiSelected.Render("x"), 1, 4)
	assertHasSGRParams(t, "Muted", th.Muted.Render("x"), 2)
	assertHasSGRParams(t, "Section", th.Section.Render("x"), 1, 4)
	if got := th.Footer.Render("x"); got != "x" {
		t.Fatalf("Footer 单色模式期望纯文本 \"x\"，实际=%q", got)
	}
	if got := th.FieldIdle.Render("x"); got != "x" {
		t.Fatalf("FieldIdle 单色模式期望纯文本 \"x\"，实际=%q", got)
	}
	assertHasSGRParams(t, "BarLow", th.BarLow.Render("█"), 1)
	assertHasSGRParams(t, "BarWarn", th.BarWarn.Render("█"), 1)
	assertHasSGRParams(t, "BarCrit", th.BarCrit.Render("█"), 1)
	assertHasSGRParams(t, "BarTrack", th.BarTrack.Render("░"), 2)
	borderOut := th.ModalBorder.Render("box")
	for _, r := range []string{"╭", "╮", "╰", "╯"} {
		if !strings.Contains(borderOut, r) {
			t.Fatalf("ModalBorder 单色模式缺少圆角边框符 %q: %q", r, borderOut)
		}
	}
	assertHasSGRParams(t, "ModalTitle", th.ModalTitle.Render("x"), 1)
	assertHasSGRParams(t, "FieldActive", th.FieldActive.Render("x"), 1)
	assertHasSGRParams(t, "FieldErr", th.FieldErr.Render("x"), 1)
	assertHasSGRParams(t, "Success", th.Success.Render("x"), 1)
	assertHasSGRParams(t, "LogHighlight", th.LogHighlight.Render("x"), 1, 7)
	assertHasSGRParams(t, "PausedBadge", th.PausedBadge.Render("x"), 1, 7)
}

func assertHasSGRParams(t *testing.T, name, rendered string, wantParams ...int) {
	t.Helper()
	got := collectSGRParams(rendered)
	for _, w := range wantParams {
		if !got[w] {
			t.Fatalf("%s 缺少结构化 SGR 属性 %d: rendered=%q", name, w, rendered)
		}
	}
}

func collectSGRParams(s string) map[int]bool {
	params := make(map[int]bool)
	for _, body := range extractSGRBodies(s) {
		addSGRBodyParams(params, body)
	}
	return params
}

func addSGRBodyParams(params map[int]bool, body string) {
	for tok := range strings.SplitSeq(body, ";") {
		if tok == "" {
			params[0] = true
			continue
		}
		if v, ok := parseSGRNumber(tok); ok {
			params[v] = true
		}
	}
}

func extractSGRBodies(s string) []string {
	var bodies []string
	for i := 0; i < len(s); i++ {
		if s[i] != '\x1b' || i+1 >= len(s) || s[i+1] != '[' {
			continue
		}
		j := scanCSITerminator(s, i+2)
		if j < len(s) && s[j] == 'm' {
			bodies = append(bodies, s[i+2:j])
		}
		i = j
	}
	return bodies
}

func scanCSITerminator(s string, start int) int {
	j := start
	for j < len(s) && (s[j] < 0x40 || s[j] > 0x7e) {
		j++
	}
	return j
}

func stripANSI(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == '\x1b' && i+1 < len(s) && s[i+1] == '[' {
			i = scanCSITerminator(s, i+2)
			continue
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

func firstANSIColorParam(s string) (int, bool) {
	for _, body := range extractSGRBodies(s) {
		if code, ok := firstColorInSGRBody(body); ok {
			return code, true
		}
	}
	return 0, false
}

func firstColorInSGRBody(body string) (int, bool) {
	for tok := range strings.SplitSeq(body, ";") {
		v, ok := parseSGRNumber(tok)
		if !ok {
			continue
		}
		if (v >= 30 && v <= 38) || (v >= 40 && v <= 48) || (v >= 90 && v <= 97) || (v >= 100 && v <= 107) {
			return v, true
		}
	}
	return 0, false
}

func parseSGRNumber(tok string) (int, bool) {
	if tok == "" {
		return 0, false
	}
	v := 0
	for i := range len(tok) {
		c := tok[i]
		if c < '0' || c > '9' {
			return 0, false
		}
		v = v*10 + int(c-'0')
	}
	return v, true
}

func assertProgressBar(t *testing.T, name string, th tuitheme.Theme, pct float64, width, wantFilled, wantEmpty int) {
	t.Helper()
	got := tuitheme.RenderProgressBar(th, pct, width)
	if !strings.HasPrefix(got, "[") || !strings.HasSuffix(got, "]") {
		t.Fatalf("%s: 进度条缺少边界方括号: %q", name, got)
	}
	if n := strings.Count(got, "█"); n != wantFilled {
		t.Fatalf("%s: 填充块数=%d，期望=%d (got=%q)", name, n, wantFilled, got)
	}
	if n := strings.Count(got, "░"); n != wantEmpty {
		t.Fatalf("%s: 空轨道块数=%d，期望=%d (got=%q)", name, n, wantEmpty, got)
	}
}
