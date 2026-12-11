package progressui_test

import (
	"bytes"
	"strings"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/internal/entry/cli/progressui"
	"github.com/wentf9/xops-cli/internal/entry/internal/termkit"
	"github.com/wentf9/xops-cli/internal/termstyle"
)

func TestRenderer_TermDumbDisablesAnimation(t *testing.T) {
	defer goleak.VerifyNone(t)

	var stderr bytes.Buffer
	var bound atomic.Int32
	r := progressui.New(progressui.Config{
		Out:      &stderr,
		IsTTY:    true,
		TermDumb: true,
		Enabled:  true,
		Style:    termstyle.NewStyler(termstyle.ProfileANSI16),
		BindPromptPause: func(_, _ func()) func() {
			bound.Add(1)
			return func() {}
		},
	})
	if r.Active() {
		t.Fatal("TermDumb=true 时 Active() 必须返回 false")
	}
	r.HandleProgress(mustProgressEvent(t, "fedcba9876543210", 512, 1024, 256, "transfer"))
	r.Flush()
	r.Finish()
	if stderr.Len() != 0 {
		t.Fatalf("TermDumb=true 时不得向 stderr 写入任何字节: %q", stderr.String())
	}
	if bound.Load() != 0 {
		t.Fatalf("TermDumb=true 时不得注册 BindPromptPause: got=%d", bound.Load())
	}
}

func TestRenderer_ColorSingleAndDualLineRoles(t *testing.T) {
	defer goleak.VerifyNone(t)

	st := termstyle.NewStyler(termstyle.ProfileANSI16)
	now := time.Unix(1700000000, 0)

	var midBuf, doneBuf, plainBuf, disabledBuf bytes.Buffer
	rMid := progressui.New(progressui.Config{
		Out: &midBuf, IsTTY: true, Enabled: true, Width: 90, BarWidth: 10,
		Label: "web:/srv/app.bin", Style: st, Clock: func() time.Time { return now },
	})
	rMid.HandleProgress(mustProgressEvent(t, "1111111111111111", 512*1024, 1024*1024, 256*1024, "transfer"))
	midLine := stripErasePrefix(midBuf.String())
	assertWellFormedSGR(t, "single_mid", midLine)
	assertContainsAll(t, "single_mid_roles", midLine,
		st.Accent("web:/srv/app.bin"),
		st.Muted("["),
		st.Accent("=====>"),
		st.Muted("]"),
		st.Heading(" 50%"),
		st.Muted("256.0KiB/s"),
		st.Muted("ETA 2s"),
	)

	rDone := progressui.New(progressui.Config{
		Out: &doneBuf, IsTTY: true, Enabled: true, Width: 90, BarWidth: 10,
		Label: "web:/srv/app.bin", Style: st, Clock: func() time.Time { return now },
	})
	rDone.HandleProgress(mustProgressEvent(t, "1111111111111111", 1024*1024, 1024*1024, 512*1024, "committed"))
	doneLine := stripErasePrefix(doneBuf.String())
	assertWellFormedSGR(t, "single_done", doneLine)
	assertContainsAll(t, "single_done_roles", doneLine,
		st.Accent("web:/srv/app.bin"),
		st.Muted("["),
		st.Success("=========="),
		st.Muted("]"),
		st.Success("100%"),
		st.Muted("512.0KiB/s"),
	)

	var indetColorBuf bytes.Buffer
	rIndet := progressui.New(progressui.Config{
		Out: &indetColorBuf, IsTTY: true, Enabled: true, Width: 80, BarWidth: 10,
		Label: "web:/pipe", Style: st, Clock: func() time.Time { return now },
	})
	rIndet.HandleProgress(mustProgressEvent(t, "2222222222222222", 2048, 0, 1024, "transfer"))
	indetLine := stripErasePrefix(indetColorBuf.String())
	assertWellFormedSGR(t, "single_indet", indetLine)
	assertContainsAll(t, "single_indet_roles", indetLine, st.Muted("["), st.Accent("<=>"), st.Muted("]"), st.Muted("1.0KiB/s"))

	rPlain := progressui.New(progressui.Config{
		Out: &plainBuf, IsTTY: true, Enabled: true, Width: 90, BarWidth: 10,
		Label: "web:/srv/app.bin", Clock: func() time.Time { return now },
	})
	rDisabled := progressui.New(progressui.Config{
		Out: &disabledBuf, IsTTY: true, Enabled: true, Width: 90, BarWidth: 10,
		Label: "web:/srv/app.bin", Style: termstyle.Disabled(), Clock: func() time.Time { return now },
	})
	evHalf := mustProgressEvent(t, "1111111111111111", 512*1024, 1024*1024, 256*1024, "transfer")
	rPlain.HandleProgress(evHalf)
	rDisabled.HandleProgress(evHalf)
	if plainBuf.String() != disabledBuf.String() {
		t.Fatalf("Disabled Styler 输出须与未设置 Style 逐字节一致:\nplain=%q\ndisabled=%q", plainBuf.String(), disabledBuf.String())
	}
	if termkit.SanitizeDisplay(midLine) != stripErasePrefix(plainBuf.String()) {
		t.Fatalf("单行着色剥离后应与纯文本逐字节一致:\nstripped=%q\nplain=%q", termkit.SanitizeDisplay(midLine), stripErasePrefix(plainBuf.String()))
	}

	assertDualLineColoredRoles(t, st, now)
}

func assertDualLineColoredRoles(t *testing.T, st termstyle.Styler, now time.Time) {
	t.Helper()
	const mib = 1024 * 1024
	evMid := mustDualProgressEvent(t, dualEventParams{
		opHex: "fedcba9876543210",
		done:  12*mib + 409600, total: 29*mib + 512*1024, rate: 8*mib + 204800,
		stage: "uploading", filePath: "release/assets/foo.bin",
		fileDone: (10*mib*68 + 99) / 100, fileTotal: 10 * mib,
		filesDone: 3, filesAll: 12,
	})
	var colorMid, plainMid bytes.Buffer
	rCM := progressui.New(progressui.Config{
		Out: &colorMid, IsTTY: true, Enabled: true, Width: 110, BarWidth: 12,
		Label: "prod", Style: st, Clock: func() time.Time { return now },
	})
	rPM := progressui.New(progressui.Config{
		Out: &plainMid, IsTTY: true, Enabled: true, Width: 110, BarWidth: 12,
		Label: "prod", Clock: func() time.Time { return now },
	})
	rCM.HandleProgress(evMid)
	rPM.HandleProgress(evMid)

	cLines := strings.Split(stripErasePrefix(colorMid.String()), "\r\n")
	pLines := strings.Split(stripErasePrefix(plainMid.String()), "\r\n")
	if len(cLines) != 2 || len(pLines) != 2 {
		t.Fatalf("双行期望 2 行: color=%d plain=%d", len(cLines), len(pLines))
	}
	assertWellFormedSGR(t, "dual_mid_l1", cLines[0])
	assertWellFormedSGR(t, "dual_mid_l2", cLines[1])
	assertContainsAll(t, "dual_mid_l1_roles", cLines[0],
		st.Accent("prod"), st.Heading("Total"), st.Muted("["), st.Accent("=====>"), st.Muted("]"),
		st.Heading("42%"), st.Muted("8.2MiB/s"), st.Muted("ETA 3s"), st.Muted("[3/12]"),
	)
	assertContainsAll(t, "dual_mid_l2_roles", cLines[1],
		st.Heading("File:"), st.Accent("release/assets/foo.bin"), st.Heading("68%"),
		st.Muted("["), st.Accent("========>"), st.Muted("]"),
	)
	for i := range 2 {
		if termkit.SanitizeDisplay(cLines[i]) != pLines[i] {
			t.Fatalf("双行第 %d 行着色剥离后与纯文本不一致:\nstripped=%q\nplain=%q", i+1, termkit.SanitizeDisplay(cLines[i]), pLines[i])
		}
	}

	var colorDone bytes.Buffer
	rCD := progressui.New(progressui.Config{
		Out: &colorDone, IsTTY: true, Enabled: true, Width: 110, BarWidth: 12,
		Label: "prod", Style: st, Clock: func() time.Time { return now },
	})
	rCD.HandleProgress(mustDualProgressEvent(t, dualEventParams{
		opHex: "fedcba9876543210",
		done:  10 * mib, total: 10 * mib, rate: 5 * mib,
		stage: "done", filePath: "release/final.bin",
		fileDone: 2 * mib, fileTotal: 2 * mib,
		filesDone: 12, filesAll: 12,
	}))
	doneLines := strings.Split(stripErasePrefix(colorDone.String()), "\r\n")
	if len(doneLines) != 2 {
		t.Fatalf("双行完成态期望 2 行: got=%d", len(doneLines))
	}
	assertWellFormedSGR(t, "dual_done_l1", doneLines[0])
	assertWellFormedSGR(t, "dual_done_l2", doneLines[1])
	assertContainsAll(t, "dual_done_l1_roles", doneLines[0], st.Success("============"), st.Success("100%"), st.Muted("[12/12]"))
	assertContainsAll(t, "dual_done_l2_roles", doneLines[1], st.Success("100%"), st.Success("============"))
}

func TestRenderer_ColorNarrowWidthsCJKAndNoBrokenANSI(t *testing.T) {
	defer goleak.VerifyNone(t)

	st := termstyle.NewStyler(termstyle.ProfileANSI16)
	now := time.Unix(1700000000, 0)
	evilLabel := "节点web:\x1b[31m/srv/🚀部署包/\x1b]0;pwn\x07生产归档_测试.tar.gz\u202e"
	evilFile := "very/deep/目录/\x1b[31m🎉发布报告_数据.bin\x1b[0m\u202e"

	widths := []int{1, 5, 12, 20, 40, 60, 80, 120}
	for _, w := range widths {
		maxCols := max(w-1, 1)

		var singleBuf bytes.Buffer
		rSingle := progressui.New(progressui.Config{
			Out: &singleBuf, IsTTY: true, Enabled: true, Width: w, BarWidth: 20,
			Label: evilLabel, Style: st, Clock: func() time.Time { return now },
		})
		rSingle.HandleProgress(mustProgressEvent(t, "aaaaaaaaaaaaaaaa", 512*1024, 1024*1024, 256*1024, "transfer"))
		now = now.Add(100 * time.Millisecond)
		singleBuf.Reset()
		rSingle.HandleProgress(mustProgressEvent(t, "bbbbbbbbbbbbbbbb", 1024*1024, 1024*1024, 256*1024, "committed"))
		sLine := stripErasePrefix(singleBuf.String())
		assertColoredLineInvariants(t, "single", w, maxCols, sLine)

		var dualBuf bytes.Buffer
		rDual := progressui.New(progressui.Config{
			Out: &dualBuf, IsTTY: true, Enabled: true, Width: w, BarWidth: 20,
			Label: evilLabel, Style: st, Clock: func() time.Time { return now },
		})
		rDual.HandleProgress(mustDualProgressEvent(t, dualEventParams{
			opHex: "cccccccccccccccc",
			done:  12 * 1024 * 1024, total: 29 * 1024 * 1024, rate: 8 * 1024 * 1024,
			stage: "uploading", filePath: evilFile,
			fileDone: 3 * 1024 * 1024, fileTotal: 10 * 1024 * 1024,
			filesDone: 3, filesAll: 12,
		}))
		dLines := strings.Split(stripErasePrefix(dualBuf.String()), "\r\n")
		if len(dLines) != 2 {
			t.Fatalf("width=%d 双行期望 2 行，实际=%d raw=%q", w, len(dLines), dualBuf.String())
		}
		assertColoredLineInvariants(t, "dual_l1", w, maxCols, dLines[0])
		assertColoredLineInvariants(t, "dual_l2", w, maxCols, dLines[1])
	}
}

func assertColoredLineInvariants(t *testing.T, kind string, width, maxCols int, line string) {
	t.Helper()
	if !utf8.ValidString(line) {
		t.Fatalf("%s width=%d 非法 UTF-8: %q", kind, width, line)
	}
	if vis := termkit.VisibleWidth(line); vis > maxCols {
		t.Fatalf("%s width=%d 可见列宽越界: visible=%d > maxCols=%d line=%q", kind, width, vis, maxCols, line)
	}
	assertWellFormedSGR(t, kind, line)
	for _, injected := range []string{"\x1b[31m", "\x1b]0;", "\x07", "\u202e"} {
		if strings.Contains(line, injected) {
			t.Fatalf("%s width=%d 残留恶意注入片段 %q: %q", kind, width, injected, line)
		}
	}
}

func assertWellFormedSGR(t *testing.T, label, s string) {
	t.Helper()
	openStyle := false
	for i := 0; i < len(s); {
		if s[i] != '\x1b' {
			i++
			continue
		}
		code, next, ok := parseSGRAt(s, i)
		if !ok {
			t.Fatalf("%s 存在残缺或被截断的 ESC/SGR 序列 (offset=%d): %q", label, i, s)
		}
		if code == "0" {
			openStyle = false
		} else {
			if openStyle {
				t.Fatalf("%s 存在嵌套未闭合 SGR 序列 (offset=%d): %q", label, i, s)
			}
			openStyle = true
		}
		i = next
	}
	if openStyle {
		t.Fatalf("%s 行尾存在未复位闭合的 SGR 序列: %q", label, s)
	}
}

func parseSGRAt(s string, start int) (code string, next int, ok bool) {
	if start+1 >= len(s) || s[start+1] != '[' {
		return "", 0, false
	}
	j := start + 2
	for j < len(s) && ((s[j] >= '0' && s[j] <= '9') || s[j] == ';') {
		j++
	}
	if j >= len(s) || s[j] != 'm' {
		return "", 0, false
	}
	return s[start+2 : j], j + 1, true
}
