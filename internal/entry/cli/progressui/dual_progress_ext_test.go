package progressui_test

import (
	"bytes"
	"context"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unicode"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/fsm"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/events"
	"github.com/wentf9/xops-cli/internal/entry/cli/progressui"
)

const (
	ansiClearLine     = "\r\x1b[K"
	ansiClearTwoLines = "\x1b[1A\r\x1b[J"
)

type dualEventParams struct {
	opHex     string
	done      uint64
	total     uint64
	rate      uint64
	stage     string
	filePath  string
	fileDone  uint64
	fileTotal uint64
	filesDone uint32
	filesAll  uint32
}

func mustDualProgressEvent(t *testing.T, p dualEventParams) *events.TransferProgressEvent {
	t.Helper()
	tr, err := security.ParseTraceID("0123456789abcdef0123456789abcdef")
	if err != nil {
		t.Fatalf("ParseTraceID: %v", err)
	}
	op, err := security.ParseOperationID(p.opHex)
	if err != nil {
		t.Fatalf("ParseOperationID: %v", err)
	}
	meta, err := events.NewEventMeta(events.EventMetaSpec{
		TraceID: tr, OperationID: algebraic.Some(op), OccurredAt: time.Unix(1700000000, 0).UTC(), Seq: 1,
	})
	if err != nil {
		t.Fatalf("NewEventMeta: %v", err)
	}
	ev, err := events.NewTransferProgressEvent(events.TransferProgressSpec{
		Meta:                 meta,
		TransferID:           op,
		Direction:            fsm.TransferDirectionUpload,
		BytesTransferred:     p.done,
		TotalBytes:           p.total,
		RateBytesPerSec:      p.rate,
		Elapsed:              algebraic.FromStdDuration(time.Second),
		Stage:                p.stage,
		FilePath:             p.filePath,
		FileBytesTransferred: p.fileDone,
		FileTotalBytes:       p.fileTotal,
		FilesCompleted:       p.filesDone,
		FilesTotal:           p.filesAll,
	})
	if err != nil {
		t.Fatalf("NewTransferProgressEvent: %v", err)
	}
	return ev
}

func TestRenderer_DualLineRenderingAndSingleFileCompat(t *testing.T) {
	defer goleak.VerifyNone(t)

	for _, tc := range []struct {
		name      string
		filesAll  uint32
		filesDone uint32
		filePath  string
	}{
		{"files_total_0", 0, 0, "a.bin"},
		{"files_total_1", 1, 0, "a.bin"},
		{"empty_file_path", 5, 2, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var stderr bytes.Buffer
			now := time.Unix(1700000000, 0)
			r := progressui.New(progressui.Config{
				Out: &stderr, IsTTY: true, Enabled: true, Clock: func() time.Time { return now },
			})
			r.HandleProgress(mustDualProgressEvent(t, dualEventParams{
				opHex: "fedcba9876543210", done: 512, total: 1024, rate: 256, stage: "uploading",
				filePath: tc.filePath, fileDone: 512, fileTotal: 1024, filesDone: tc.filesDone, filesAll: tc.filesAll,
			}))
			r.Finish()
			out := stderr.String()
			if strings.Contains(out, "\r\n") || strings.Contains(out, ansiClearTwoLines) || strings.Contains(out, "File: ") {
				t.Fatalf("单文件兼容模式不应输出双行或 File 行: %q", out)
			}
			if !strings.HasSuffix(out, ansiClearLine) {
				t.Fatalf("单行模式 Finish() 须以 \\r\\x1b[K 退场: %q", out)
			}
		})
	}

	t.Run("dual_line_directory_mode", func(t *testing.T) {
		var stderr bytes.Buffer
		now := time.Unix(1700000000, 0)
		r := progressui.New(progressui.Config{
			Out: &stderr, IsTTY: true, Enabled: true, Width: 90, Clock: func() time.Time { return now },
		})
		const mib = 1024 * 1024
		r.HandleProgress(mustDualProgressEvent(t, dualEventParams{
			opHex: "fedcba9876543210",
			done:  12*mib + 409600, total: 29*mib + 512*1024, rate: 8*mib + 204800,
			stage: "uploading", filePath: "release/assets/foo.bin",
			fileDone: (10*mib*68 + 99) / 100, fileTotal: 10 * mib,
			filesDone: 3, filesAll: 12,
		}))
		frame := strings.TrimPrefix(stderr.String(), ansiClearLine)
		lines := strings.Split(frame, "\r\n")
		if len(lines) != 2 {
			t.Fatalf("双行模式期望恰好 2 行，实际=%d raw=%q", len(lines), frame)
		}
		assertContainsAll(t, "line1", lines[0], "Total", "[", "]", "%", "MiB/29.5MiB", "/s", "ETA ", "[3/12]")
		assertContainsAll(t, "line2", lines[1], "File: ", "foo.bin", "68%", "[", "]", "6.8MiB/10.0MiB")
		assertLineWidthLE(t, "line1@90", lines[0], 89)
		assertLineWidthLE(t, "line2@90", lines[1], 89)
	})
}

func TestRenderer_DualToSingleToZeroEraseProtocol(t *testing.T) {
	defer goleak.VerifyNone(t)

	var stderr bytes.Buffer
	now := time.Unix(1700000000, 0)
	r := progressui.New(progressui.Config{
		Out: &stderr, IsTTY: true, Enabled: true, Width: 80, Clock: func() time.Time { return now },
	})

	r.HandleProgress(mustDualProgressEvent(t, dualEventParams{
		opHex: "1111111111111111", done: 200, total: 1000, rate: 100, stage: "uploading",
		filePath: "sub/a.bin", fileDone: 200, fileTotal: 500, filesDone: 0, filesAll: 4,
	}))
	s1 := stderr.String()
	if !strings.HasPrefix(s1, ansiClearLine) || strings.Contains(s1, ansiClearTwoLines) {
		t.Fatalf("0->2 首帧前缀错误: %q", s1)
	}
	stderr.Reset()

	now = now.Add(100 * time.Millisecond)
	r.HandleProgress(mustDualProgressEvent(t, dualEventParams{
		opHex: "1111111111111111", done: 600, total: 1000, rate: 200, stage: "uploading",
		filePath: "sub/b.bin", fileDone: 100, fileTotal: 500, filesDone: 1, filesAll: 4,
	}))
	s2 := stderr.String()
	if !strings.HasPrefix(s2, ansiClearTwoLines) || !strings.Contains(s2, "\r\n") {
		t.Fatalf("2->2 重绘前缀错误: %q", s2)
	}
	stderr.Reset()

	now = now.Add(100 * time.Millisecond)
	r.HandleProgress(mustDualProgressEvent(t, dualEventParams{
		opHex: "1111111111111111", done: 1000, total: 1000, rate: 200, stage: "done",
		filePath: "", filesDone: 4, filesAll: 4,
	}))
	s3 := stderr.String()
	if !strings.HasPrefix(s3, ansiClearTwoLines) || strings.Contains(s3, "\r\n") {
		t.Fatalf("2->1 转换必须以双行擦除开头并输出单行: %q", s3)
	}
	stderr.Reset()

	r.Finish()
	if got := stderr.String(); got != ansiClearLine {
		t.Fatalf("1->0 Finish() 期望精确 %q，实际=%q", ansiClearLine, got)
	}
	stderr.Reset()
	r.Clear()
	r.Finish()
	if stderr.Len() != 0 {
		t.Fatalf("0->0 重复 Clear/Finish 不得输出任何字节: %q", stderr.String())
	}

	now = now.Add(100 * time.Millisecond)
	r.HandleProgress(mustDualProgressEvent(t, dualEventParams{
		opHex: "2222222222222222", done: 100, total: 1000, rate: 50, stage: "uploading",
		filePath: "x/y.bin", fileDone: 100, fileTotal: 500, filesDone: 0, filesAll: 3,
	}))
	stderr.Reset()
	r.Clear()
	if got := stderr.String(); got != ansiClearTwoLines {
		t.Fatalf("2->0 Clear() 期望精确 %q，实际=%q", ansiClearTwoLines, got)
	}
	stderr.Reset()
	now = now.Add(10 * time.Millisecond)
	r.HandleProgress(mustDualProgressEvent(t, dualEventParams{
		opHex: "2222222222222222", done: 200, total: 1000, rate: 50, stage: "uploading",
		filePath: "x/y.bin", fileDone: 200, fileTotal: 500, filesDone: 0, filesAll: 3,
	}))
	if got := stderr.String(); !strings.HasPrefix(got, ansiClearLine) || strings.Contains(got, ansiClearTwoLines) {
		t.Fatalf("Clear 后重新起帧必须采用 \\r\\x1b[K 而非 \\x1b[1A: %q", got)
	}
}

func TestRenderer_DynamicWidthFuncAndNarrowScreens(t *testing.T) {
	defer goleak.VerifyNone(t)

	var curWidth atomic.Int32
	var stderr bytes.Buffer
	now := time.Unix(1700000000, 0)
	r := progressui.New(progressui.Config{
		Out:       &stderr,
		IsTTY:     true,
		Enabled:   true,
		Label:     "节点web:/srv/部署包",
		Width:     64,
		WidthFunc: func() int { return int(curWidth.Load()) },
		Clock:     func() time.Time { return now },
	})

	widths := []struct {
		probe   int
		wantMax int
	}{
		{120, 119},
		{80, 79},
		{40, 39},
		{20, 19},
		{12, 11},
		{5, 4},
		{1, 1},
		{0, 63},
		{-3, 63},
	}
	for i, tc := range widths {
		curWidth.Store(int32(tc.probe))
		stderr.Reset()
		now = now.Add(100 * time.Millisecond)
		r.HandleProgress(mustDualProgressEvent(t, dualEventParams{
			opHex: "3333333333333333",
			done:  uint64(i+1) * 1024 * 1024, total: 20 * 1024 * 1024, rate: 2 * 1024 * 1024,
			stage: "uploading", filePath: "very/deep/nested/目录/生产发布归档_foo.bin",
			fileDone: 512 * 1024, fileTotal: 2 * 1024 * 1024,
			filesDone: uint32(i + 1), filesAll: 12,
		}))
		body := stripErasePrefix(stderr.String())
		lines := strings.Split(body, "\r\n")
		if len(lines) != 2 {
			t.Fatalf("width=%d 期望双行输出，实际=%d body=%q", tc.probe, len(lines), body)
		}
		assertLineWidthLE(t, "total", lines[0], tc.wantMax)
		assertLineWidthLE(t, "file", lines[1], tc.wantMax)
		if tc.probe == 120 {
			assertContainsAll(t, "wide120_total", lines[0], "Total", "ETA ", "/s", "[1/12]")
			assertContainsAll(t, "wide120_file", lines[1], "File: ", "生产发布归档_foo.bin", "25%")
		}
		if tc.probe == 20 {
			assertContainsAll(t, "narrow20_total", lines[0], "Total", "[4/12]")
		}
	}

	var fbOut bytes.Buffer
	rfb := progressui.New(progressui.Config{
		Out: &fbOut, IsTTY: true, Enabled: true, Width: 0, WidthFunc: func() int { return 0 },
		Clock: func() time.Time { return now },
	})
	rfb.HandleProgress(mustDualProgressEvent(t, dualEventParams{
		opHex: "4444444444444444", done: 500, total: 1000, rate: 100, stage: "uploading",
		filePath: strings.Repeat("dir/", 20) + "target.bin",
		fileDone: 250, fileTotal: 500, filesDone: 1, filesAll: 5,
	}))
	fbLines := strings.Split(stripErasePrefix(fbOut.String()), "\r\n")
	if len(fbLines) != 2 {
		t.Fatalf("默认回退宽度期望双行，实际=%q", fbOut.String())
	}
	assertLineWidthLE(t, "fallback80_l1", fbLines[0], 79)
	assertLineWidthLE(t, "fallback80_l2", fbLines[1], 79)
	if !strings.Contains(fbLines[1], "\u2026/") || !strings.Contains(fbLines[1], "target.bin") {
		t.Fatalf("超长嵌套路径应保留尾部 basename 并以 …/ 省略前缀: %q", fbLines[1])
	}
}

func TestRenderer_MaliciousFilePathSanitized(t *testing.T) {
	defer goleak.VerifyNone(t)

	var stderr bytes.Buffer
	now := time.Unix(1700000000, 0)
	r := progressui.New(progressui.Config{
		Out: &stderr, IsTTY: true, Enabled: true, Width: 120, Clock: func() time.Time { return now },
	})
	evil := "dir/\x1b[31mred\x1b[0m-\x1b]0;pwn\x07-\u009b2J-\u202eexe.txt\u2066\u2069\r\n.bin"
	r.HandleProgress(mustDualProgressEvent(t, dualEventParams{
		opHex: "5555555555555555", done: 100, total: 1000, rate: 100, stage: "uploading",
		filePath: evil, fileDone: 50, fileTotal: 100, filesDone: 1, filesAll: 4,
	}))
	body := stripErasePrefix(stderr.String())
	for _, bad := range []string{"\x1b", "\x07", "\u009b", "\u202e", "\u2066", "\u2069"} {
		if strings.Contains(body, bad) {
			t.Fatalf("输出残留未净化控制序列 %q: %q", bad, body)
		}
	}
	lines := strings.Split(body, "\r\n")
	if len(lines) != 2 {
		t.Fatalf("换行符注入不得产生额外行，期望 2 行实际=%d body=%q", len(lines), body)
	}
	if !strings.Contains(lines[1], "exe.txt") || !strings.Contains(lines[1], ".bin") {
		t.Fatalf("净化后安全文件名文本应保留: %q", lines[1])
	}
}

func TestRenderer_MonotonicAndTerminalZeroDrop(t *testing.T) {
	defer goleak.VerifyNone(t)

	t.Run("monotonic_no_regression_and_terminal_frame_unthrottled", assertMonotonicAndTerminalFrame)
	t.Run("empty_file_directory_terminal_frame", assertEmptyFileDirectoryTerminalFrame)
	t.Run("concurrent_dual_stream_race", assertConcurrentDualStreamRace)
}

func assertMonotonicAndTerminalFrame(t *testing.T) {
	t.Helper()
	var stderr bytes.Buffer
	now := time.Unix(1700000000, 0)
	r := progressui.New(progressui.Config{
		Out: &stderr, IsTTY: true, Enabled: true, Width: 90, Clock: func() time.Time { return now },
	})
	r.HandleProgress(mustDualProgressEvent(t, dualEventParams{
		opHex: "6666666666666666", done: 500, total: 1000, rate: 250, stage: "uploading",
		filePath: "a.bin", fileDone: 250, fileTotal: 500, filesDone: 2, filesAll: 4,
	}))
	now = now.Add(100 * time.Millisecond)
	stderr.Reset()
	r.HandleProgress(mustDualProgressEvent(t, dualEventParams{
		opHex: "6666666666666666", done: 200, total: 1000, rate: 0, stage: "uploading",
		filePath: "a.bin", fileDone: 100, fileTotal: 500, filesDone: 1, filesAll: 4,
	}))
	regressed := stripErasePrefix(stderr.String())
	if !strings.Contains(regressed, "50%") || !strings.Contains(regressed, "[2/4]") {
		t.Fatalf("单调防护失效，总进度或文件数发生回退: %q", regressed)
	}

	now = now.Add(10 * time.Millisecond)
	stderr.Reset()
	r.HandleProgress(mustDualProgressEvent(t, dualEventParams{
		opHex: "6666666666666666", done: 1000, total: 1000, rate: 500, stage: "uploading",
		filePath: "d.bin", fileDone: 250, fileTotal: 250, filesDone: 4, filesAll: 4,
	}))
	termOut := stripErasePrefix(stderr.String())
	if !strings.Contains(termOut, "100%") || !strings.Contains(termOut, "[4/4]") {
		t.Fatalf("目录完成帧 [4/4] 100%% 不得被 80ms 节流吞掉: %q", termOut)
	}
	r.Finish()
	if !strings.HasSuffix(stderr.String(), ansiClearTwoLines) {
		t.Fatalf("双行态 Finish() 必须以双行擦除退场: %q", stderr.String())
	}
}

func assertEmptyFileDirectoryTerminalFrame(t *testing.T) {
	t.Helper()
	now := time.Unix(1700000000, 0)
	var emptyOut bytes.Buffer
	rEmpty := progressui.New(progressui.Config{
		Out: &emptyOut, IsTTY: true, Enabled: true, Width: 80, Clock: func() time.Time { return now },
	})
	rEmpty.HandleProgress(mustDualProgressEvent(t, dualEventParams{
		opHex: "7777777777777777", done: 0, total: 0, stage: "uploading",
		filePath: "empty1.txt", fileDone: 0, fileTotal: 0, filesDone: 1, filesAll: 3,
	}))
	now = now.Add(5 * time.Millisecond)
	emptyOut.Reset()
	rEmpty.HandleProgress(mustDualProgressEvent(t, dualEventParams{
		opHex: "7777777777777777", done: 0, total: 0, stage: "uploading",
		filePath: "empty3.txt", fileDone: 0, fileTotal: 0, filesDone: 3, filesAll: 3,
	}))
	if !strings.Contains(emptyOut.String(), "[3/3]") {
		t.Fatalf("空文件目录终态 [3/3] 必须立即输出: %q", emptyOut.String())
	}
	rEmpty.Finish()
}

func assertConcurrentDualStreamRace(t *testing.T) {
	t.Helper()
	tr, _ := security.ParseTraceID("0123456789abcdef0123456789abcdef")
	op, _ := security.ParseOperationID("8888888888888888")
	stream, err := events.NewOperationStream(events.OperationStreamConfig{TraceID: tr, OperationID: op, OperationBuffer: 32})
	if err != nil {
		t.Fatalf("NewOperationStream: %v", err)
	}
	var mu sync.Mutex
	var out bytes.Buffer
	var width atomic.Int32
	width.Store(80)
	r := progressui.New(progressui.Config{
		Out:         &lockedWriter{mu: &mu, w: &out},
		IsTTY:       true,
		Enabled:     true,
		WidthFunc:   func() int { return int(width.Load()) },
		MinInterval: time.Millisecond,
	})
	err = r.RunWithStream(context.Background(), stream, func(ctx context.Context) error {
		for i := uint32(1); i <= 6; i++ {
			if i%2 == 0 {
				width.Store(40)
			} else {
				width.Store(100)
			}
			_ = stream.Emit(ctx, mustDualProgressEvent(t, dualEventParams{
				opHex: "8888888888888888",
				done:  uint64(i) * 1024, total: 6 * 1024, rate: 2048, stage: "uploading",
				filePath: "nested/dir/file.bin", fileDone: 1024, fileTotal: 1024,
				filesDone: i, filesAll: 6,
			}))
		}
		return nil
	})
	if err != nil {
		t.Fatalf("RunWithStream: %v", err)
	}
	mu.Lock()
	raw := out.String()
	mu.Unlock()
	if !strings.Contains(raw, "[6/6]") || !strings.HasSuffix(raw, ansiClearTwoLines) {
		t.Fatalf("并发双行流应渲染 [6/6] 并以双行擦除退场: %q", raw)
	}
}

func stripErasePrefix(s string) string {
	if rest, ok := strings.CutPrefix(s, ansiClearTwoLines); ok {
		return rest
	}
	if rest, ok := strings.CutPrefix(s, ansiClearLine); ok {
		return rest
	}
	return s
}

func assertContainsAll(t *testing.T, label, s string, subs ...string) {
	t.Helper()
	for _, sub := range subs {
		if !strings.Contains(s, sub) {
			t.Fatalf("%s 缺少期望片段 %q: actual=%q", label, sub, s)
		}
	}
}

func assertLineWidthLE(t *testing.T, label, line string, maxCols int) {
	t.Helper()
	if got := testDisplayWidth(line); got > maxCols {
		t.Fatalf("%s 显示宽度越界: got=%d > max=%d line=%q", label, got, maxCols, line)
	}
}

func testDisplayWidth(s string) int {
	w := 0
	for _, r := range s {
		switch {
		case r == 0 || unicode.Is(unicode.Mn, r) || unicode.Is(unicode.Me, r) || unicode.Is(unicode.Cf, r):
		case isTestWide(r):
			w += 2
		default:
			w++
		}
	}
	return w
}

func isTestWide(r rune) bool {
	if r >= 0x2E80 && r <= 0xA4CF && r != 0x303F {
		return true
	}
	for _, span := range [...][2]rune{
		{0x1100, 0x115F},
		{0xAC00, 0xD7A3},
		{0xF900, 0xFAFF},
		{0xFE10, 0xFE19},
		{0xFE30, 0xFE6F},
		{0xFF00, 0xFF60},
		{0xFFE0, 0xFFE6},
		{0x1F300, 0x1FAFF},
		{0x20000, 0x3FFFD},
	} {
		if r >= span[0] && r <= span[1] {
			return true
		}
	}
	return false
}
