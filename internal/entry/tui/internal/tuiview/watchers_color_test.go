package tuiview

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"
	"github.com/charmbracelet/colorprofile"
	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/internal/i18n"
	"github.com/wentf9/xops-cli/internal/termstyle"
	"go.uber.org/goleak"
)

func TestMapColorProfile_ExhaustiveAndFailClosed(t *testing.T) {
	if colorprofile.ASCII != colorprofile.Ascii {
		t.Fatalf("colorprofile.ASCII 应与 colorprofile.Ascii 等价")
	}
	cases := []struct {
		name string
		in   termstyle.Profile
		want colorprofile.Profile
	}{
		{"none", termstyle.ProfileNone, colorprofile.ASCII},
		{"ansi16", termstyle.ProfileANSI16, colorprofile.ANSI},
		{"ansi256", termstyle.ProfileANSI256, colorprofile.ANSI256},
		{"truecolor", termstyle.ProfileTrueColor, colorprofile.TrueColor},
		{"out_of_range_4", termstyle.Profile(4), colorprofile.ASCII},
		{"out_of_range_255", termstyle.Profile(255), colorprofile.ASCII},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := mapColorProfile(tc.in); got != tc.want {
				t.Fatalf("mapColorProfile(%v) = %v, want %v", tc.in, got, tc.want)
			}
		})
	}
}

func TestResolveColorProfile_DefaultsAndFailClosed(t *testing.T) {
	cases := []struct {
		name string
		opt  algebraic.Option[termstyle.Profile]
		want termstyle.Profile
	}{
		{"none_defaults_truecolor", algebraic.None[termstyle.Profile](), termstyle.ProfileTrueColor},
		{"some_none", algebraic.Some(termstyle.ProfileNone), termstyle.ProfileNone},
		{"some_ansi16", algebraic.Some(termstyle.ProfileANSI16), termstyle.ProfileANSI16},
		{"some_ansi256", algebraic.Some(termstyle.ProfileANSI256), termstyle.ProfileANSI256},
		{"some_truecolor", algebraic.Some(termstyle.ProfileTrueColor), termstyle.ProfileTrueColor},
		{"some_invalid_failclosed", algebraic.Some(termstyle.Profile(99)), termstyle.ProfileNone},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := ResolveColorProfile(tc.opt); got != tc.want {
				t.Fatalf("ResolveColorProfile(%v) = %v, want %v", tc.opt, got, tc.want)
			}
		})
	}
}

func TestValidateConfig_ColorProfileBoundary(t *testing.T) {
	sentinel := i18n.Sentinel(i18n.KeyTUIInvalidConfig)
	validProfiles := []algebraic.Option[termstyle.Profile]{
		algebraic.None[termstyle.Profile](),
		algebraic.Some(termstyle.ProfileNone),
		algebraic.Some(termstyle.ProfileANSI16),
		algebraic.Some(termstyle.ProfileANSI256),
		algebraic.Some(termstyle.ProfileTrueColor),
	}
	for _, opt := range validProfiles {
		err := ValidateConfig(ConfigValidationInput{
			HasSource:        true,
			ColorProfile:     opt,
			ErrInvalidConfig: sentinel,
		})
		if err != nil {
			t.Fatalf("合法 ColorProfile(%v) 不应报错: %v", opt, err)
		}
	}
	for _, bad := range []termstyle.Profile{termstyle.Profile(4), termstyle.Profile(99)} {
		err := ValidateConfig(ConfigValidationInput{
			HasSource:        true,
			ColorProfile:     algebraic.Some(bad),
			ErrInvalidConfig: sentinel,
		})
		if !errors.Is(err, sentinel) {
			t.Fatalf("非法 ColorProfile(%d) 期望包装 ErrInvalidConfig，实际=%v", bad, err)
		}
		if id, ok := domi18n.ErrorID(err); !ok || id != domi18n.KeyCommonFieldInvalid {
			t.Fatalf("非法 ColorProfile(%d) ErrorID 期望 KeyCommonFieldInvalid，实际 ok=%v id=%q", bad, ok, id)
		}
	}
}

type colorProbeModel struct {
	content string
}

func (m colorProbeModel) Init() tea.Cmd { return tea.Quit }

func (m colorProbeModel) Update(_ tea.Msg) (tea.Model, tea.Cmd) { return m, nil }

func (m colorProbeModel) View() tea.View { return tea.NewView(m.content) }

func TestBuildTeaProgram_ColorProfileOptions(t *testing.T) {
	defer goleak.VerifyNone(t)

	colored := lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("#7AA2F7")).Render("XOPS-COLOR-PROBE")
	cases := []struct {
		name           string
		opt            algebraic.Option[termstyle.Profile]
		wantNoColor    bool
		wantNo24Bit    bool
		wantNo256Color bool
		wantHas24Bit   bool
	}{
		{name: "some_none", opt: algebraic.Some(termstyle.ProfileNone), wantNoColor: true},
		{name: "some_ansi16", opt: algebraic.Some(termstyle.ProfileANSI16), wantNo24Bit: true, wantNo256Color: true},
		{name: "some_ansi256", opt: algebraic.Some(termstyle.ProfileANSI256), wantNo24Bit: true},
		{name: "some_truecolor", opt: algebraic.Some(termstyle.ProfileTrueColor), wantHas24Bit: true},
		{name: "unset_none", opt: algebraic.None[termstyle.Profile]()},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var out bytes.Buffer
			prog := BuildTeaProgram(context.Background(), ProgramOptions{
				Output:               &out,
				ColorProfile:         tc.opt,
				DisableInput:         true,
				DisableSignalHandler: true,
				InitialWidth:         40,
				InitialHeight:        5,
			}, colorProbeModel{content: colored})
			if _, err := prog.Run(); err != nil {
				t.Fatalf("prog.Run(%s) 失败: %v", tc.name, err)
			}
			rendered := out.String()
			if !strings.Contains(rendered, "XOPS-COLOR-PROBE") {
				t.Fatalf("%s 渲染输出缺少载荷文本: %q", tc.name, rendered)
			}
			assertColorProfileOutput(t, tc.name, rendered, tc.wantNoColor, tc.wantNo24Bit, tc.wantNo256Color, tc.wantHas24Bit)
		})
	}
}

func assertColorProfileOutput(t *testing.T, name, rendered string, wantNoColor, wantNo24Bit, wantNo256Color, wantHas24Bit bool) {
	t.Helper()
	if wantNoColor {
		if code, ok := firstColorSGR(rendered); ok {
			t.Fatalf("%s 期望零颜色码，却输出 SGR %d: %q", name, code, rendered)
		}
	}
	if wantNo24Bit && (strings.Contains(rendered, "38;2;") || strings.Contains(rendered, "48;2;")) {
		t.Fatalf("%s 期望降采样去除 24-bit TrueColor 序列: %q", name, rendered)
	}
	if wantNo256Color && (strings.Contains(rendered, "38;5;") || strings.Contains(rendered, "48;5;")) {
		t.Fatalf("%s 期望降采样去除 256 色序列: %q", name, rendered)
	}
	if wantHas24Bit && !strings.Contains(rendered, "38;2;") {
		t.Fatalf("%s 期望保留 24-bit TrueColor 序列: %q", name, rendered)
	}
}

func firstColorSGR(s string) (int, bool) {
	for i := 0; i < len(s); i++ {
		if s[i] != '\x1b' || i+1 >= len(s) || s[i+1] != '[' {
			continue
		}
		end := scanCSIEnd(s, i+2)
		if end < len(s) && s[end] == 'm' {
			if code, ok := findColorParam(s[i+2 : end]); ok {
				return code, true
			}
		}
		i = end
	}
	return 0, false
}

func scanCSIEnd(s string, start int) int {
	j := start
	for j < len(s) && (s[j] < 0x40 || s[j] > 0x7e) {
		j++
	}
	return j
}

func findColorParam(body string) (int, bool) {
	for tok := range strings.SplitSeq(body, ";") {
		v, ok := parseSGRDigits(tok)
		if !ok {
			continue
		}
		if (v >= 30 && v <= 38) || (v >= 40 && v <= 48) || (v >= 90 && v <= 97) || (v >= 100 && v <= 107) {
			return v, true
		}
	}
	return 0, false
}

func parseSGRDigits(tok string) (int, bool) {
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
