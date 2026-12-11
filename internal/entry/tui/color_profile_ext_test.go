package tui_test

import (
	"bytes"
	"context"
	"errors"
	"image/color"
	"strings"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"
	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/core/events"
	"github.com/wentf9/xops-cli/internal/entry/tui"
	"github.com/wentf9/xops-cli/internal/termstyle"
	"go.uber.org/goleak"
)

func TestModel_InitColorProbeRespectsColorProfile(t *testing.T) {
	wantProbeMsg := tea.RequestBackgroundColor()
	cases := []struct {
		name        string
		opts        tui.ModelOptions
		wantProfile termstyle.Profile
		wantProbe   bool
	}{
		{
			name:        "profile_none_skips_probe",
			opts:        tui.ModelOptions{RequestColorProbe: true, ColorProfile: algebraic.Some(termstyle.ProfileNone)},
			wantProfile: termstyle.ProfileNone,
			wantProbe:   false,
		},
		{
			name:        "invalid_profile_failclosed_skips_probe",
			opts:        tui.ModelOptions{RequestColorProbe: true, ColorProfile: algebraic.Some(termstyle.Profile(99))},
			wantProfile: termstyle.ProfileNone,
			wantProbe:   false,
		},
		{
			name:        "profile_ansi16_requests_probe",
			opts:        tui.ModelOptions{RequestColorProbe: true, ColorProfile: algebraic.Some(termstyle.ProfileANSI16)},
			wantProfile: termstyle.ProfileANSI16,
			wantProbe:   true,
		},
		{
			name:        "profile_ansi256_requests_probe",
			opts:        tui.ModelOptions{RequestColorProbe: true, ColorProfile: algebraic.Some(termstyle.ProfileANSI256)},
			wantProfile: termstyle.ProfileANSI256,
			wantProbe:   true,
		},
		{
			name:        "profile_truecolor_requests_probe",
			opts:        tui.ModelOptions{RequestColorProbe: true, ColorProfile: algebraic.Some(termstyle.ProfileTrueColor)},
			wantProfile: termstyle.ProfileTrueColor,
			wantProbe:   true,
		},
		{
			name:        "unset_defaults_truecolor_requests_probe",
			opts:        tui.ModelOptions{RequestColorProbe: true},
			wantProfile: termstyle.ProfileTrueColor,
			wantProbe:   true,
		},
		{
			name:        "probe_disabled_returns_nil",
			opts:        tui.ModelOptions{RequestColorProbe: false, ColorProfile: algebraic.Some(termstyle.ProfileTrueColor)},
			wantProfile: termstyle.ProfileTrueColor,
			wantProbe:   false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assertInitColorProbeCase(t, tc.opts, tc.wantProfile, tc.wantProbe, wantProbeMsg)
		})
	}

	var zeroModel tui.Model
	if zeroModel.Init() != nil {
		t.Fatalf("零值 Model.Init() 必须返回 nil（fail-closed）")
	}
}

func assertInitColorProbeCase(t *testing.T, opts tui.ModelOptions, wantProfile termstyle.Profile, wantProbe bool, wantProbeMsg tea.Msg) {
	t.Helper()
	m := tui.NewModel(opts)
	if m.ColorProfile() != wantProfile {
		t.Fatalf("ColorProfile() = %v, want %v", m.ColorProfile(), wantProfile)
	}
	cmd := m.Init()
	if !wantProbe {
		if cmd != nil {
			t.Fatalf("期望 Init() 返回 nil，实际非 nil")
		}
		return
	}
	if cmd == nil {
		t.Fatalf("期望 Init() 返回 tea.RequestBackgroundColor，实际为 nil")
	}
	if gotMsg := cmd(); gotMsg != wantProbeMsg {
		t.Fatalf("Init() 命令消息=%T，期望=%T", gotMsg, wantProbeMsg)
	}
}

func TestModel_MonochromePreservedAcrossBackgroundColorMsgAndAllViews(t *testing.T) {
	m := tui.NewModel(tui.ModelOptions{
		InitialWidth:  100,
		InitialHeight: 30,
		ColorProfile:  algebraic.Some(termstyle.ProfileNone),
	})
	m = sendMsgToModel(m, tui.InventoryLoadedMsg{Revision: "rev-1", Hosts: buildSampleInventoryItems(t)})
	m = sendMsgToModel(m, tui.HaltedStateMsg{Reason: "audit disk full"})
	m = sendMsgToModel(m, tui.MetricsFrameMsg{
		Target: "db-01",
		Frame: engine.HostMetricsFrame{
			NodeID:     "db-01",
			Hostname:   "db-prod",
			CPUPercent: 45.0,
			MemPercent: 72.0,
			MemUsed:    4096,
			MemTotal:   8192,
			Uptime:     algebraic.FromStdDuration(2 * time.Hour),
			Disks:      []engine.DiskMetric{{Mount: "/", UsedPercent: 92.0}},
		},
	})
	m = sendMsgToModel(m, tui.LogChunkMsg{Target: "db-01", Stream: events.OutputStreamStdout, Text: "error connecting"})

	assertAllViewsNoColor(t, m, "initial")

	m = sendMsgToModel(m, tea.BackgroundColorMsg{Color: color.RGBA{R: 255, G: 255, B: 255, A: 255}})
	if m.ColorProfile() != termstyle.ProfileNone {
		t.Fatalf("收到浅色背景消息后 ColorProfile 被篡改: %v", m.ColorProfile())
	}
	assertAllViewsNoColor(t, m, "after_light_bg")

	m = sendMsgToModel(m, tea.BackgroundColorMsg{Color: color.RGBA{R: 0, G: 0, B: 0, A: 255}})
	if m.ColorProfile() != termstyle.ProfileNone {
		t.Fatalf("收到深色背景消息后 ColorProfile 被篡改: %v", m.ColorProfile())
	}
	assertAllViewsNoColor(t, m, "after_dark_bg")
}

func assertAllViewsNoColor(t *testing.T, m tui.Model, stage string) {
	t.Helper()
	keys := []tea.KeyPressMsg{
		{Code: '1', Text: "1"},
		{Code: '2', Text: "2"},
		{Code: '3', Text: "3"},
		{Code: '4', Text: "4"},
		{Code: '?', Text: "?"},
	}
	for _, k := range keys {
		m = pressKey(m, k)
		content := m.View().Content
		if !strings.Contains(content, "XOps") {
			t.Fatalf("%s (view=%s): 视图缺少品牌标题", stage, m.ActiveView())
		}
		if code, hasColor := firstTUIANSIColorCode(content); hasColor {
			t.Fatalf("%s (view=%s): ProfileNone 单色视图不得输出颜色码(SGR %d):\n%q", stage, m.ActiveView(), code, content)
		}
	}
}

func TestRun_InvalidColorProfileFailClosed(t *testing.T) {
	eng := newSampleFakeEngine(t)
	defer eng.bus.Close()

	err := tui.Run(context.Background(), tui.Config{
		Engine:       eng,
		ColorProfile: algebraic.Some(termstyle.Profile(99)),
	})
	if !errors.Is(err, tui.ErrInvalidConfig) {
		t.Fatalf("越界 ColorProfile 期望 ErrInvalidConfig，实际=%v", err)
	}
}

func TestRun_HeadlessColorProfiles_ZeroLeaks(t *testing.T) {
	defer goleak.VerifyNone(t)

	cases := []struct {
		name        string
		profile     algebraic.Option[termstyle.Profile]
		wantNoColor bool
	}{
		{name: "profile_none", profile: algebraic.Some(termstyle.ProfileNone), wantNoColor: true},
		{name: "profile_ansi16", profile: algebraic.Some(termstyle.ProfileANSI16)},
		{name: "profile_ansi256", profile: algebraic.Some(termstyle.ProfileANSI256)},
		{name: "profile_truecolor", profile: algebraic.Some(termstyle.ProfileTrueColor)},
		{name: "profile_unset", profile: algebraic.None[termstyle.Profile]()},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			runHeadlessColorProfileCase(t, tc.name, tc.profile, tc.wantNoColor)
		})
	}
}

func runHeadlessColorProfileCase(t *testing.T, name string, profile algebraic.Option[termstyle.Profile], wantNoColor bool) {
	t.Helper()
	eng := newSampleFakeEngine(t)
	defer eng.bus.Close()

	extMsgs := make(chan tea.Msg, 8)
	var out bytes.Buffer
	runErrCh := make(chan error, 1)

	err := conc.RunWait(context.Background(), func(_ context.Context, n *conc.Nursery) error {
		if gErr := n.Go(func(_ context.Context) error {
			runErrCh <- tui.Run(context.Background(), bindFakeBase(tui.Config{
				Output:               &out,
				ColorProfile:         profile,
				DisableInput:         true,
				DisableAltScreen:     true,
				DisableSignalHandler: true,
				InitialWidth:         80,
				InitialHeight:        24,
				ExternalMsgs:         extMsgs,
			}, eng))
			return nil
		}); gErr != nil {
			return gErr
		}

		<-eng.listCalledCh
		extMsgs <- tea.BackgroundColorMsg{Color: color.RGBA{R: 255, G: 255, B: 255, A: 255}}
		extMsgs <- tea.KeyPressMsg{Code: 'q', Text: "q"}
		close(extMsgs)
		return nil
	})
	if err != nil {
		t.Fatalf("conc.RunWait(%s): %v", name, err)
	}
	if runErr := <-runErrCh; runErr != nil {
		t.Fatalf("tui.Run(%s) 期望正常退出，实际=%v", name, runErr)
	}
	if wantNoColor {
		if code, hasColor := firstTUIANSIColorCode(out.String()); hasColor {
			t.Fatalf("tui.Run(ProfileNone) 输出不得包含颜色码(SGR %d): %q", code, out.String())
		}
	}
}

func firstTUIANSIColorCode(s string) (int, bool) {
	for i := 0; i < len(s); i++ {
		if s[i] != '\x1b' || i+1 >= len(s) || s[i+1] != '[' {
			continue
		}
		j := i + 2
		for j < len(s) && (s[j] < 0x40 || s[j] > 0x7e) {
			j++
		}
		if j < len(s) && s[j] == 'm' {
			if code, ok := findTUISGRColorToken(s[i+2 : j]); ok {
				return code, true
			}
		}
		i = j
	}
	return 0, false
}

func findTUISGRColorToken(body string) (int, bool) {
	for tok := range strings.SplitSeq(body, ";") {
		v, ok := parseTUISGRDigits(tok)
		if !ok {
			continue
		}
		if (v >= 30 && v <= 38) || (v >= 40 && v <= 48) || (v >= 90 && v <= 97) || (v >= 100 && v <= 107) {
			return v, true
		}
	}
	return 0, false
}

func parseTUISGRDigits(tok string) (int, bool) {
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
