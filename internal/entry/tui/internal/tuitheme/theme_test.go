package tuitheme_test

import (
	"math"
	"strings"
	"testing"

	"github.com/wentf9/xops-cli/internal/entry/tui/internal/tuitheme"
)

func TestNewTheme_LightDarkAdaptiveAndProgressBar(t *testing.T) {
	dark := tuitheme.NewTheme(true)
	light := tuitheme.NewTheme(false)
	if !dark.IsDark || light.IsDark {
		t.Fatalf("明暗主题标志异常: dark=%v light=%v", dark.IsDark, light.IsDark)
	}
	if !tuitheme.NewDefaultTheme().IsDark {
		t.Fatalf("默认主题应为深色模式")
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
