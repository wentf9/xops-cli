//go:build unix

package nativemux_test

import (
	"context"
	"errors"
	"testing"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/internal/sshnet/mux/muxstream"
	"github.com/wentf9/xops-cli/core/internal/sshnet/mux/nativemux"
	"github.com/wentf9/xops-cli/core/ports"
)

func TestNativeMux_WireCodecAndZeroValueGuards(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	// 1. NEW_SESSION 编码/解码往返与非法 env 拒绝。
	want := nativemux.NewSessionWire{
		ReqID: 7, WantTTY: true, WantAgent: true, Subsystem: false,
		EscapeChar: nativemux.EscapeCharNone, Term: "xterm-256color", Cmd: "uptime",
		Env: map[string]string{"LANG": "C.UTF-8", "TERM_PROGRAM": "xops"},
	}
	got, err := nativemux.DecodeNewSession(nativemux.EncodeNewSession(want))
	if err != nil || got.ReqID != 7 || !got.WantTTY || !got.WantAgent || got.Term != "xterm-256color" || got.Cmd != "uptime" || got.Env["LANG"] != "C.UTF-8" {
		t.Fatalf("DecodeNewSession roundtrip = (%+v, %v)", got, err)
	}
	badEnvBody := muxstream.AppendStr(nativemux.EncodeNewSession(nativemux.NewSessionWire{ReqID: 8, EscapeChar: nativemux.EscapeCharNone}), "INVALID_NO_EQUALS")
	if _, err := nativemux.DecodeNewSession(badEnvBody); !errors.Is(err, ports.ErrInvalidArgument) {
		t.Fatalf("非法 env DecodeNewSession = %v, 期望 ErrInvalidArgument", err)
	}

	// 2. NEW_STDIO_FWD 编码/解码往返与非法端口拒绝。
	hp, _ := netaddr.ParseHostPort("10.0.0.2:443")
	gotFwd, err := nativemux.DecodeStdioFwd(nativemux.EncodeStdioFwd(9, hp))
	if err != nil || gotFwd.ReqID != 9 || gotFwd.Host != "10.0.0.2" || gotFwd.Port != 443 {
		t.Fatalf("DecodeStdioFwd roundtrip = (%+v, %v)", gotFwd, err)
	}
	badFwd := muxstream.AppendU32(muxstream.AppendStr(muxstream.AppendStr(muxstream.AppendU32(nil, 10), ""), "10.0.0.2"), 70000)
	if _, err := nativemux.DecodeStdioFwd(badFwd); !errors.Is(err, ports.ErrInvalidArgument) {
		t.Fatalf("越界端口 DecodeStdioFwd = %v, 期望 ErrInvalidArgument", err)
	}

	// 3. 零值 RemoteSession 与无效 PID SignalMasterWINCH 失败关闭。
	var zero nativemux.RemoteSession
	if _, err := zero.StdinPipe(); !errors.Is(err, ports.ErrClosed) {
		t.Fatalf("零值 RemoteSession.StdinPipe = %v, 期望 ErrClosed", err)
	}
	if _, err := zero.Wait(ctx); !errors.Is(err, ports.ErrClosed) {
		t.Fatalf("零值 RemoteSession.Wait = %v, 期望 ErrClosed", err)
	}
	if err := zero.Close(); err != nil {
		t.Fatalf("零值 RemoteSession.Close: %v", err)
	}
	if err := nativemux.SignalMasterWINCH(0); !errors.Is(err, ports.ErrUnsupported) {
		t.Fatalf("SignalMasterWINCH(0) = %v, 期望 ErrUnsupported", err)
	}
}
