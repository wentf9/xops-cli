package sessrt

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/internal/usecase/session/internal/sessplan"
	"github.com/wentf9/xops-cli/core/ports"
)

type memWriteCloser struct {
	bytes.Buffer
	closed bool
}

func (m *memWriteCloser) Close() error {
	m.closed = true
	return nil
}

// TestEscapeFilter_LiteralMidLineUnknownAndCloseFlush 验证 ~~ 字面转义、行中 ~、未知 ~x 透传与 Close 刷出悬挂 ~。
func TestEscapeFilter_LiteralMidLineUnknownAndCloseFlush(t *testing.T) {
	defer goleak.VerifyNone(t)
	ds := &memWriteCloser{}
	notice := &bytes.Buffer{}
	f := NewEscapeFilter(EscapeFilterConfig{
		Downstream:  ds,
		LocalNotice: notice,
		EscapeSpec:  option.DefaultEscapeCharSpec(),
		HostLabel:   "app-1",
	})
	for _, chunk := range []string{"~~", "~.", "hi~?", "\r", "~x", "\n", "~"} {
		if _, err := f.Write([]byte(chunk)); err != nil {
			t.Fatalf("Write(%q) 意外失败: %v", chunk, err)
		}
	}
	if err := f.Close(); err != nil {
		t.Fatalf("Close 失败: %v", err)
	}
	want := "~~.hi~?\r~x\n~"
	if ds.String() != want || !ds.closed {
		t.Fatalf("下游输出=%q (closed=%v)，期望=%q", ds.String(), ds.closed, want)
	}
	if notice.Len() != 0 {
		t.Fatalf("未触发本地动作不应写通知，实际=%q", notice.String())
	}
}

// TestEscapeFilter_DisconnectSplitAcrossWrites 验证 ~. 跨 Write 缓冲切分识别、断连提示与断连后拒绝写入。
func TestEscapeFilter_DisconnectSplitAcrossWrites(t *testing.T) {
	defer goleak.VerifyNone(t)
	ds := &memWriteCloser{}
	notice := &bytes.Buffer{}
	disconnected := false
	f := NewEscapeFilter(EscapeFilterConfig{
		Downstream:   ds,
		LocalNotice:  notice,
		EscapeSpec:   option.DefaultEscapeCharSpec(),
		HostLabel:    "prod-db",
		OnDisconnect: func() { disconnected = true },
	})
	if _, err := f.Write([]byte("ls\r~")); err != nil {
		t.Fatalf("Write 1 失败: %v", err)
	}
	if _, err := f.Write([]byte("\r~")); err != nil {
		t.Fatalf("Write 2 失败: %v", err)
	}
	if _, err := f.Write([]byte(".ignored")); !errors.Is(err, sessplan.ErrEscapeDisconnected) {
		t.Fatalf("期望 ErrEscapeDisconnected，实际=%v", err)
	}
	if !disconnected || ds.String() != "ls\r~\r" {
		t.Fatalf("disconnected=%v 下游=%q", disconnected, ds.String())
	}
	if !strings.Contains(notice.String(), "Connection to prod-db closed.") {
		t.Fatalf("缺少本地断开提示: %q", notice.String())
	}
	if _, err := f.Write([]byte("more")); !errors.Is(err, sessplan.ErrEscapeDisconnected) {
		t.Fatalf("断连后再次写入应立即返回 ErrEscapeDisconnected，实际=%v", err)
	}
}

// TestEscapeFilter_SuspendChannelsHelpAndCustomChar 验证 ~^Z / ~# / ~? 与自定义 ^a 转义前缀及预渲染帮助。
func TestEscapeFilter_SuspendChannelsHelpAndCustomChar(t *testing.T) {
	defer goleak.VerifyNone(t)
	ds := &memWriteCloser{}
	notice := &bytes.Buffer{}
	escSpec, err := option.ParseEscapeChar("^a")
	if err != nil {
		t.Fatalf("ParseEscapeChar: %v", err)
	}
	suspendCalls := 0
	f := NewEscapeFilter(EscapeFilterConfig{
		Downstream:  ds,
		LocalNotice: notice,
		EscapeSpec:  escSpec,
		HelpText:    "自定义帮助第一行\n第二行",
		OnSuspend: func() error {
			suspendCalls++
			return ports.ErrUnsupported
		},
		OnListChannels: func() string {
			snap, _ := ports.NewActiveChannelSnapshot(ports.ActiveChannelSnapshotSpec{ActiveSessions: 2})
			return FormatActiveChannelSnapshot(escSpec.String(), snap, nil)
		},
	})
	if _, err := f.Write([]byte{0x01, 0x1a, 0x01, '#', 0x01, '?'}); err != nil {
		t.Fatalf("Write 失败: %v", err)
	}
	if suspendCalls != 1 || ds.Len() != 0 {
		t.Fatalf("suspendCalls=%d 下游=%q", suspendCalls, ds.String())
	}
	out := notice.String()
	for _, sub := range []string{"^A^Z suspend is not supported", "active sessions: 2", "自定义帮助第一行\r\n第二行\r\n"} {
		if !strings.Contains(out, sub) {
			t.Fatalf("本地通知缺少 %q，实际=%q", sub, out)
		}
	}
}

// TestEscapeFilter_CanonicalEnglishHelpFallback 验证未传本地化帮助时回退规范英文 ~? 帮助文本。
func TestEscapeFilter_CanonicalEnglishHelpFallback(t *testing.T) {
	defer goleak.VerifyNone(t)
	ds := &memWriteCloser{}
	notice := &bytes.Buffer{}
	f := NewEscapeFilter(EscapeFilterConfig{
		Downstream:  ds,
		LocalNotice: notice,
		EscapeSpec:  option.DefaultEscapeCharSpec(),
	})
	if _, err := f.Write([]byte("~?")); err != nil {
		t.Fatalf("Write(~?) 失败: %v", err)
	}
	for _, sub := range []string{"Supported escape sequences:", "~.   - terminate connection", "~^Z  - suspend ssh", "~#   - list forwarded connections"} {
		if !strings.Contains(notice.String(), sub) {
			t.Fatalf("规范英文帮助兜底缺少 %q，实际=%q", sub, notice.String())
		}
	}
}
