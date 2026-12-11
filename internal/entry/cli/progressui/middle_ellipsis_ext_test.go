package progressui_test

import (
	"bytes"
	"context"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/events"
	"github.com/wentf9/xops-cli/internal/entry/cli/progressui"
)

func TestRenderer_LongPathMiddleEllipsisPreservesNodeAndFilename(t *testing.T) {
	defer goleak.VerifyNone(t)

	now := time.Unix(1700000000, 0).UTC()
	var buf bytes.Buffer
	r := progressui.New(progressui.Config{
		Out:         &buf,
		IsTTY:       true,
		Enabled:     true,
		Label:       "win:C:/Users/wentf/AppData/Local/Temp/xops-ux-test/hello.txt",
		Width:       72,
		BarWidth:    10,
		MinInterval: 80 * time.Millisecond,
		Clock:       func() time.Time { return now },
	})

	ev := mustDualProgressEvent(t, dualEventParams{
		opHex:     "0000000000000011",
		done:      25 * 1024,
		total:     50 * 1024,
		rate:      10 * 1024,
		stage:     "upload",
		filesDone: 0,
		filesAll:  1,
	})
	r.HandleProgress(ev)

	frame := strings.TrimPrefix(buf.String(), ansiClearLine)
	if !utf8.ValidString(frame) {
		t.Fatalf("渲染帧包含非法 UTF-8: %q", frame)
	}
	if !strings.Contains(frame, "win:") {
		t.Fatalf("中间省略后丢失节点前缀 win:: %q", frame)
	}
	if !strings.Contains(frame, "hello.txt") {
		t.Fatalf("中间省略后丢失目标文件名 hello.txt: %q", frame)
	}
	if !strings.Contains(frame, "...") {
		t.Fatalf("长路径应触发中间省略 ...: %q", frame)
	}
	if strings.Contains(frame, "AppData/Local/Temp") {
		t.Fatalf("过长中间目录应已被折叠省略: %q", frame)
	}
}

func TestRenderer_RunWithNamedStreamsBatchNodeAliasPrefix(t *testing.T) {
	defer goleak.VerifyNone(t)

	now := time.Unix(1700000000, 0).UTC()
	var mu sync.Mutex
	var buf bytes.Buffer
	r := progressui.New(progressui.Config{
		Out:         &lockedWriter{mu: &mu, w: &buf},
		IsTTY:       true,
		Enabled:     true,
		Label:       "hello.txt",
		Width:       90,
		BarWidth:    12,
		MinInterval: time.Millisecond,
		Clock:       func() time.Time { return now },
	})

	tr, err := security.ParseTraceID("0123456789abcdef0123456789abcdef")
	if err != nil {
		t.Fatalf("ParseTraceID: %v", err)
	}
	opA, _ := security.ParseOperationID("1111111111111111")
	opB, _ := security.ParseOperationID("2222222222222222")
	streamA, err := events.NewOperationStream(events.OperationStreamConfig{TraceID: tr, OperationID: opA, OperationBuffer: 8})
	if err != nil {
		t.Fatalf("NewOperationStream A: %v", err)
	}
	streamB, err := events.NewOperationStream(events.OperationStreamConfig{TraceID: tr, OperationID: opB, OperationBuffer: 8})
	if err != nil {
		t.Fatalf("NewOperationStream B: %v", err)
	}

	evA := mustDualProgressEvent(t, dualEventParams{
		opHex: "1111111111111111", done: 1024, total: 2048, rate: 512, stage: "upload", filesAll: 1,
	})
	evB := mustDualProgressEvent(t, dualEventParams{
		opHex: "2222222222222222", done: 2048, total: 2048, rate: 1024, stage: "done", filesDone: 1, filesAll: 1,
	})

	streams := []progressui.NamedStream{
		{Label: "ubuntu\x1b[31m", Stream: streamA},
		{Label: "bsd", Stream: streamB},
	}
	if err := r.RunWithNamedStreams(context.Background(), streams, func(c context.Context) error {
		_ = streamA.Emit(c, evA)
		_ = streamB.Emit(c, evB)
		return nil
	}); err != nil {
		t.Fatalf("RunWithNamedStreams: %v", err)
	}

	mu.Lock()
	out := buf.String()
	mu.Unlock()
	if strings.Contains(out, "\x1b[31m") {
		t.Fatalf("节点标签中的 ANSI 颜色转义未被净化: %q", out)
	}
	if !strings.Contains(out, "[ubuntu] hello.txt") && !strings.Contains(out, "[bsd] hello.txt") {
		t.Fatalf("批量进度条未渲染 [alias] hello.txt 前缀: %q", out)
	}
}
