package sshfmt

import (
	"bytes"
	"context"
	jsonv2 "encoding/json/v2"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/core/events"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/i18n"
	"github.com/wentf9/xops-cli/internal/termstyle"
)

func newColorTestRuntime(t *testing.T, locale domi18n.Locale, mode termstyle.Mode) (*clikit.Runtime, *bytes.Buffer, *bytes.Buffer) {
	t.Helper()
	cat, err := i18n.LoadCatalog()
	if err != nil {
		t.Fatalf("LoadCatalog: %v", err)
	}
	var stdout, stderr bytes.Buffer
	rt := &clikit.Runtime{
		Catalog:         cat,
		Localizer:       cat.For(locale),
		Stdout:          &stdout,
		Stderr:          &stderr,
		PreScannedColor: algebraic.Some(mode),
	}
	return rt, &stdout, &stderr
}

func emitStreamChunks(
	t *testing.T,
	outStyle, errStyle termstyle.Styler,
	labels map[inventory.NodeID]string,
	chunks []struct {
		node   inventory.NodeID
		stream events.OutputStreamKind
		data   []byte
	},
) (outBytes, errBytes []byte) {
	t.Helper()
	var outBuf, errBuf bytes.Buffer
	var outMu sync.Mutex
	var streamed atomic.Bool
	labelMap := NewNodeLabelMap()
	labelMap.SetAll(labels)
	traceID, _ := security.ParseTraceID("trc_0123456789abcdef0123456789abcdef")
	opID, _ := security.ParseOperationID("op_0123456789abcdef0123456789abcdef")
	err := conc.RunWait(context.Background(), func(ctx context.Context, n *conc.Nursery) error {
		factory := NewNodeStreamFactoryStyled(n, &outMu, &outBuf, &errBuf, outStyle, errStyle, &streamed, labelMap)
		for i, ch := range chunks {
			st, fErr := factory(ch.node, traceID, opID)
			if fErr != nil {
				return fErr
			}
			meta, mErr := events.NewEventMeta(events.EventMetaSpec{
				TraceID: traceID, OperationID: algebraic.Some(opID), NodeID: algebraic.Some(ch.node),
				OccurredAt: time.Unix(1700000000, 0).UTC(), Seq: uint64(i + 1),
			})
			if mErr != nil {
				st.Close()
				return mErr
			}
			ev, cErr := events.NewOutputChunkEvent(events.OutputChunkSpec{
				Meta: meta, Stream: ch.stream, ChunkIndex: uint64(i), Data: ch.data,
			})
			if cErr != nil {
				st.Close()
				return cErr
			}
			eErr := st.Emit(ctx, ev)
			st.Close()
			if eErr != nil {
				return eErr
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("RunWait: %v", err)
	}
	return outBuf.Bytes(), errBuf.Bytes()
}

func TestNodeStreamFactoryStyled_HostPrefixPurityAndIsolation(t *testing.T) {
	defer goleak.VerifyNone(t)

	stOn := termstyle.NewStyler(termstyle.ProfileANSI16)
	stOff := termstyle.Disabled()
	nWeb, _ := inventory.ParseNodeID("node-web-1")
	nDB, _ := inventory.ParseNodeID("node-db-1")
	nEsc, _ := inventory.ParseNodeID("node-esc-only")

	remotePayload := []byte("\x1b[35mremote\x1b[0m-\xff\xfe\r\nsecond")
	outBytes, errBytes := emitStreamChunks(
		t, stOn, stOff,
		map[inventory.NodeID]string{
			nWeb: "\x1b[31mweb-1\x1b[0m",
			nDB:  "db-1",
			nEsc: "\x1b[31m\x1b[0m",
		},
		[]struct {
			node   inventory.NodeID
			stream events.OutputStreamKind
			data   []byte
		}{
			{nWeb, events.OutputStreamStdout, remotePayload},
			{nDB, events.OutputStreamStderr, []byte("err-line\n")},
			{nEsc, events.OutputStreamStdout, []byte("escape-only-label\n")},
		},
	)
	wantWebPrefix := stOn.HostPrefix("web-1") + " "
	if !strings.HasSuffix(stOn.HostPrefix("web-1"), "\x1b[0m") {
		t.Fatalf("HostPrefix 必须以 SGR Reset 闭合: %q", stOn.HostPrefix("web-1"))
	}
	wantLine1 := append([]byte(wantWebPrefix), []byte("\x1b[35mremote\x1b[0m-\xff\xfe\n")...)
	wantLine2 := append([]byte(wantWebPrefix), []byte("second\n")...)
	wantLine3 := []byte("escape-only-label\n")
	if !bytes.Contains(outBytes, wantLine1) || !bytes.Contains(outBytes, wantLine2) {
		t.Fatalf("stdout 确定性 HostPrefix 或远端原始字节被篡改:\ngot:  %q\nwant: %q + %q", outBytes, wantLine1, wantLine2)
	}
	if !bytes.Contains(outBytes, wantLine3) || bytes.Contains(outBytes, []byte("[]")) {
		t.Fatalf("纯转义标签应回落为无空 [] 前缀: got=%q", outBytes)
	}
	if string(errBytes) != "[db-1] err-line\n" {
		t.Fatalf("独立禁色 stderr 应严格纯文本: got=%q", string(errBytes))
	}

	plainOut, plainErr := emitStreamChunks(
		t, stOff, stOff,
		map[inventory.NodeID]string{nWeb: "web-1"},
		[]struct {
			node   inventory.NodeID
			stream events.OutputStreamKind
			data   []byte
		}{
			{nWeb, events.OutputStreamStdout, []byte("hello\n")},
			{nWeb, events.OutputStreamStderr, []byte("warn\n")},
		},
	)
	if string(plainOut) != "[web-1] hello\n" || string(plainErr) != "[web-1] warn\n" {
		t.Fatalf("禁用态流式输出必须逐字节一致: out=%q err=%q", plainOut, plainErr)
	}
}

func stripSGR(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); {
		if s[i] == '\x1b' && i+1 < len(s) && s[i+1] == '[' {
			j := i + 2
			for j < len(s) && ((s[j] >= '0' && s[j] <= '9') || s[j] == ';') {
				j++
			}
			if j < len(s) && s[j] == 'm' {
				i = j + 1
				continue
			}
		}
		b.WriteByte(s[i])
		i++
	}
	return b.String()
}

type adversarialStreamCase struct {
	name      string
	label     string
	payload   []byte
	wantPlain string
	hasPrefix bool
}

func assertDisabledAdversarialStream(t *testing.T, outOff, errOff []byte, tc adversarialStreamCase) {
	t.Helper()
	if string(outOff) != tc.wantPlain || string(errOff) != tc.wantPlain {
		t.Fatalf("禁用态未正确净化对抗标签: out=%q err=%q want=%q", outOff, errOff, tc.wantPlain)
	}
	if strings.Contains(string(outOff), "\x1b") || strings.Contains(string(errOff), "\x1b") {
		t.Fatalf("禁用态严禁泄露任何转义字符: out=%q err=%q", outOff, errOff)
	}
	if !tc.hasPrefix && (strings.Contains(string(outOff), "[]") || strings.Contains(string(errOff), "[]")) {
		t.Fatalf("纯转义标签禁用态严禁输出空 []: out=%q err=%q", outOff, errOff)
	}
}

func assertEnabledAdversarialParity(t *testing.T, stOn termstyle.Styler, outOn, errOn, outOff, errOff []byte, tc adversarialStreamCase) {
	t.Helper()
	if stripSGR(string(outOn)) != string(outOff) || stripSGR(string(errOn)) != string(errOff) {
		t.Fatalf("启用态剥离 SGR 后必须与禁用态逐字节一致:\noutOn=%q stripped=%q outOff=%q\nerrOn=%q stripped=%q errOff=%q",
			outOn, stripSGR(string(outOn)), outOff, errOn, stripSGR(string(errOn)), errOff)
	}
	if tc.hasPrefix {
		wantPrefix := stOn.HostPrefix(tc.label) + " "
		if !strings.HasPrefix(string(outOn), wantPrefix) || !strings.HasPrefix(string(errOn), wantPrefix) {
			t.Fatalf("启用态应携带确定性安全 HostPrefix: outOn=%q errOn=%q wantPrefix=%q", outOn, errOn, wantPrefix)
		}
		return
	}
	if string(outOn) != tc.wantPlain || string(errOn) != tc.wantPlain {
		t.Fatalf("纯转义标签启用态严禁输出空 [] 或残留 SGR: outOn=%q errOn=%q want=%q", outOn, errOn, tc.wantPlain)
	}
}

func assertAdversarialStreamCase(t *testing.T, nodeID inventory.NodeID, stOn, stOff termstyle.Styler, tc adversarialStreamCase) {
	t.Helper()
	chunks := []struct {
		node   inventory.NodeID
		stream events.OutputStreamKind
		data   []byte
	}{
		{nodeID, events.OutputStreamStdout, tc.payload},
		{nodeID, events.OutputStreamStderr, tc.payload},
	}
	labels := map[inventory.NodeID]string{nodeID: tc.label}

	outOff, errOff := emitStreamChunks(t, stOff, stOff, labels, chunks)
	assertDisabledAdversarialStream(t, outOff, errOff, tc)

	outOn, errOn := emitStreamChunks(t, stOn, stOn, labels, chunks)
	assertEnabledAdversarialParity(t, stOn, outOn, errOn, outOff, errOff, tc)
}

func TestNodeStreamFactoryStyled_DisabledAdversarialLabelSanitizationAndParity(t *testing.T) {
	defer goleak.VerifyNone(t)

	stOn := termstyle.NewStyler(termstyle.ProfileANSI16)
	stOff := termstyle.Disabled()
	nodeID, err := inventory.ParseNodeID("node-adv-1")
	if err != nil {
		t.Fatalf("ParseNodeID: %v", err)
	}

	cases := []adversarialStreamCase{
		{
			name:      "osc52_label",
			label:     "\x1b]52;c;abc\x07web-01",
			payload:   []byte("payload\n"),
			wantPlain: "[web-01] payload\n",
			hasPrefix: true,
		},
		{
			name:      "csi_osc52_bidi_combined",
			label:     "\x1b[31m\x1b]52;c;abc\x07\u202eweb-01\x1b[0m",
			payload:   []byte("payload\n"),
			wantPlain: "[web-01] payload\n",
			hasPrefix: true,
		},
		{
			name:      "csi_label_trailing_flush",
			label:     "\x1b[31mweb-01\x1b[0m",
			payload:   []byte("payload"),
			wantPlain: "[web-01] payload\n",
			hasPrefix: true,
		},
		{
			name:      "bidi_embedded_label",
			label:     "web-\u202e01",
			payload:   []byte("payload\n"),
			wantPlain: "[web-01] payload\n",
			hasPrefix: true,
		},
		{
			name:      "escape_only_csi",
			label:     "\x1b[31m\x1b[0m",
			payload:   []byte("payload\n"),
			wantPlain: "payload\n",
			hasPrefix: false,
		},
		{
			name:      "escape_only_osc52_bidi",
			label:     "\x1b]52;c;abc\x07\u202e",
			payload:   []byte("payload\n"),
			wantPlain: "payload\n",
			hasPrefix: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assertAdversarialStreamCase(t, nodeID, stOn, stOff, tc)
		})
	}

	var mu sync.Mutex
	var emptyOff, emptyOn bytes.Buffer
	(&streamLineFramer{w: &emptyOff, outMu: &mu, style: stOff}).WriteChunk("", []byte("payload\n"))
	(&streamLineFramer{w: &emptyOn, outMu: &mu, style: stOn}).WriteChunk("", []byte("payload\n"))
	if emptyOff.String() != "payload\n" || emptyOn.String() != "payload\n" {
		t.Fatalf("空标签应直接输出载荷: off=%q on=%q", emptyOff.String(), emptyOn.String())
	}
}

func TestBatchNodeAndSummary_SemanticColorsAndDisabledParity(t *testing.T) {
	defer goleak.VerifyNone(t)

	outOK, _ := execution.NewOutcomeCompleted(execution.NewExitCode(0), false)
	outFail, _ := execution.NewOutcomeCompleted(execution.NewExitCode(2), false)
	sigKill, _ := execution.NewExitSignal("KILL", false, "killed")
	outKill, _ := execution.NewOutcomeCompleted(sigKill, false)
	outUnk, _ := execution.NewOutcomeUnknown(execution.ExecPhaseTransportLost, "lost", "eof")
	outNS, _ := execution.NewOutcomeNotStarted(execution.StartPhaseDial, "dial", "refused")

	cases := []struct {
		name      string
		succeeded bool
		outcome   execution.ExecutionOutcome
		wantCode  string
		wantPlain string
	}{
		{"ok", true, outOK, "\x1b[32mok\x1b[0m", "ok"},
		{"fail", false, outFail, "\x1b[31mFAIL exit=2\x1b[0m", "FAIL exit=2"},
		{"killed", false, outKill, "\x1b[31mKILLED SIGKILL\x1b[0m", "KILLED SIGKILL"},
		{"unknown", false, outUnk, "\x1b[33mUNKNOWN - DO NOT RETRY\x1b[0m", "UNKNOWN - DO NOT RETRY"},
		{"not_started", false, outNS, "\x1b[2mnot_started\x1b[0m", "not_started"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rtOn, outOn, errOn := newColorTestRuntime(t, domi18n.LocaleEn, termstyle.ModeAlways)
			rawOut := []byte("raw-stdout-\x1b[35mpayload")
			rawErr := []byte("raw-stderr-bytes")
			writeBatchNodeView(rtOn, rtOn.Loc(), rtOn.StdoutStyle(false), batchNodeView{
				label: "\x1b[31mweb-1\x1b[0m", succeeded: tc.succeeded, outcome: tc.outcome,
				duration: "42ms", stdout: rawOut, stderr: rawErr,
			}, false)
			gotOn := outOn.String()
			wantHeader := "== \x1b[36mweb-1\x1b[0m [" + tc.wantCode + "] (\x1b[2m42ms\x1b[0m) ==\n"
			if !strings.HasPrefix(gotOn, wantHeader) {
				t.Fatalf("彩色节点头失配:\ngot:  %q\nwant: %q", gotOn, wantHeader)
			}
			if !strings.HasSuffix(gotOn, "raw-stdout-\x1b[35mpayload\n") || errOn.String() != "raw-stderr-bytes\n" {
				t.Fatalf("远端 stdout/stderr 字节必须原样透传: out=%q err=%q", gotOn, errOn.String())
			}

			rtOff, outOff, _ := newColorTestRuntime(t, domi18n.LocaleEn, termstyle.ModeNever)
			writeBatchNodeView(rtOff, rtOff.Loc(), rtOff.StdoutStyle(false), batchNodeView{
				label: "web-1", succeeded: tc.succeeded, outcome: tc.outcome, duration: "42ms",
			}, true)
			wantPlainHeader := "== web-1 [" + tc.wantPlain + "] (42ms) ==\n"
			if outOff.String() != wantPlainHeader {
				t.Fatalf("禁色节点头失配: got=%q want=%q", outOff.String(), wantPlainHeader)
			}
		})
	}

	assertBatchSummaryColors(t)
}

func assertBatchSummaryColors(t *testing.T) {
	t.Helper()
	rtOn, _, _ := newColorTestRuntime(t, domi18n.LocaleEn, termstyle.ModeAlways)
	loc, stOn, stOff := rtOn.Loc(), rtOn.StdoutStyle(false), termstyle.Disabled()

	allOK := renderBatchSummaryLine(loc, stOn, 2, 0, 0, 0, "120ms", nil)
	if !strings.HasPrefix(allOK, "\x1b[32m") || !strings.HasSuffix(allOK, "\x1b[0m") {
		t.Fatalf("全成功汇总期望绿色: %q", allOK)
	}
	warnOnly := renderBatchSummaryLine(loc, stOn, 1, 0, 1, 0, "120ms", nil)
	if !strings.HasPrefix(warnOnly, "\x1b[33m") || !strings.HasSuffix(warnOnly, "\x1b[0m") {
		t.Fatalf("零失败含 unknown 汇总期望黄色: %q", warnOnly)
	}
	failed := renderBatchSummaryLine(loc, stOn, 1, 1, 0, 0, "120ms", nil)
	if !strings.HasPrefix(failed, "\x1b[31m") || !strings.HasSuffix(failed, "\x1b[0m") {
		t.Fatalf("存在失败汇总期望红色: %q", failed)
	}
	plain := renderBatchSummaryLine(loc, stOff, 2, 0, 0, 0, "120ms", nil)
	if plain != "summary: succeeded=2 failed=0 unknown=0 not_started=0 duration=120ms" {
		t.Fatalf("禁用态汇总行失配: %q", plain)
	}

	rtJSON, outJSON, _ := newColorTestRuntime(t, domi18n.LocaleEn, termstyle.ModeAlways)
	var zeroRep engine.BatchExecReport
	_ = RenderBatchExecResult(rtJSON, zeroRep, engine.ErrDialFailed, true, false)
	if strings.Contains(outJSON.String(), "\x1b") {
		t.Fatalf("BatchExec JSON 输出严禁含 ANSI: %q", outJSON.String())
	}
}

func mustUnmarshalMuxResp(t *testing.T, raw string) engine.MuxControlResponse {
	t.Helper()
	var resp engine.MuxControlResponse
	if err := jsonv2.Unmarshal([]byte(raw), &resp); err != nil {
		t.Fatalf("Unmarshal MuxControlResponse: %v", err)
	}
	return resp
}

func TestMuxResponse_OpenSSHZeroANSIVsHumanColoredAndJSON(t *testing.T) {
	defer goleak.VerifyNone(t)

	alive := mustUnmarshalMuxResp(t, `{"alive":true,"master_pid":42,"detail":"ready"}`)
	dead := mustUnmarshalMuxResp(t, `{"alive":false,"detail":"not running"}`)

	for _, tc := range []struct {
		act  engine.MuxControlAction
		resp engine.MuxControlResponse
		want string
	}{
		{engine.MuxActionCheck, alive, "mux check: master running (pid=42) ready\n"},
		{engine.MuxActionCheck, dead, "mux check: master not running\n"},
		{engine.MuxActionExit, alive, "mux exit: master running (pid=42) ready\n"},
	} {
		rt, out, _ := newColorTestRuntime(t, domi18n.LocaleEn, termstyle.ModeAlways)
		_ = RenderMuxResponse(rt, false, tc.act, tc.resp)
		if out.String() != tc.want || strings.Contains(out.String(), "\x1b") {
			t.Fatalf("ssh -O (%s) 必须保持纯英文零 ANSI: got=%q want=%q", tc.act, out.String(), tc.want)
		}
	}

	rtAlive, outAlive, _ := newColorTestRuntime(t, domi18n.LocaleEn, termstyle.ModeAlways)
	_ = RenderMuxResponseHuman(rtAlive, false, engine.MuxActionCheck, alive)
	if outAlive.String() != "\x1b[32mmaster running (pid=42): ready\x1b[0m\n" {
		t.Fatalf("mux check alive 应绿色着色: got=%q", outAlive.String())
	}
	var injBuf bytes.Buffer
	writeMuxResponseHuman(&injBuf, rtAlive.Loc(), rtAlive.StdoutStyle(false), engine.MuxActionCheck, alive, "\x1b[31minj\x1b[0m")
	if injBuf.String() != "\x1b[32mmaster running (pid=42): inj\x1b[0m\n" {
		t.Fatalf("writeMuxResponseHuman 应先净化再绿色着色: got=%q", injBuf.String())
	}

	rtDead, outDead, _ := newColorTestRuntime(t, domi18n.LocaleZh, termstyle.ModeAlways)
	_ = RenderMuxResponseHuman(rtDead, false, engine.MuxActionCheck, dead)
	if outDead.String() != "\x1b[33m多路复用主控未运行\x1b[0m\n" {
		t.Fatalf("mux check not running 应黄色着色: got=%q", outDead.String())
	}

	rtExitOff, outExitOff, _ := newColorTestRuntime(t, domi18n.LocaleEn, termstyle.ModeNever)
	_ = RenderMuxResponseHuman(rtExitOff, false, engine.MuxActionExit, alive)
	if outExitOff.String() != "mux exit: ok (ready)\n" {
		t.Fatalf("mux exit 禁用态失配: got=%q", outExitOff.String())
	}

	rtJSON, outJSON, _ := newColorTestRuntime(t, domi18n.LocaleEn, termstyle.ModeAlways)
	_ = RenderMuxResponseHuman(rtJSON, true, engine.MuxActionCheck, alive)
	if strings.Contains(outJSON.String(), "\x1b") || !strings.Contains(outJSON.String(), `"alive":true`) {
		t.Fatalf("mux JSON 模式严禁含 ANSI: got=%q", outJSON.String())
	}
}

func TestActiveSessionAndDetachedMux_ColorAndJSONIsolation(t *testing.T) {
	defer goleak.VerifyNone(t)

	summary := activeTunnelSummary{
		OK:         true,
		Target:     "web",
		MasterSock: "\x1b[31m/tmp/xops.sock\x1b[0m",
		Forwards: []forwardRecordView{
			{Direction: engine.ForwardLocal, BindAddr: "127.0.0.1:8080", TargetAddr: "10.0.0.1:80"},
			{Direction: engine.ForwardDynamic, BindAddr: "127.0.0.1:1080"},
		},
	}

	rtOn, outOn, _ := newColorTestRuntime(t, domi18n.LocaleEn, termstyle.ModeAlways)
	writeActiveSessionSummary(rtOn, false, summary)
	wantOn := "\x1b[32mcontrol master active:\x1b[0m \x1b[36m/tmp/xops.sock\x1b[0m\n" +
		"forward [\x1b[32mlocal\x1b[0m] listening on \x1b[36m127.0.0.1:8080\x1b[0m -> \x1b[36m10.0.0.1:80\x1b[0m\n" +
		"forward [\x1b[32mdynamic\x1b[0m] listening on \x1b[36m127.0.0.1:1080\x1b[0m (SOCKS5)\n"
	if outOn.String() != wantOn {
		t.Fatalf("AnnounceActiveSession 彩色输出失配:\ngot:  %q\nwant: %q", outOn.String(), wantOn)
	}

	plainSummary := summary
	plainSummary.MasterSock = "/tmp/xops.sock"
	rtOff, outOff, _ := newColorTestRuntime(t, domi18n.LocaleEn, termstyle.ModeNever)
	writeActiveSessionSummary(rtOff, false, plainSummary)
	wantOff := "control master active: /tmp/xops.sock\n" +
		"forward [local] listening on 127.0.0.1:8080 -> 10.0.0.1:80\n" +
		"forward [dynamic] listening on 127.0.0.1:1080 (SOCKS5)\n"
	if outOff.String() != wantOff {
		t.Fatalf("AnnounceActiveSession 禁用态失配:\ngot:  %q\nwant: %q", outOff.String(), wantOff)
	}

	rtJSON, outJSON, _ := newColorTestRuntime(t, domi18n.LocaleEn, termstyle.ModeAlways)
	writeActiveSessionSummary(rtJSON, true, plainSummary)
	if strings.Contains(outJSON.String(), "\x1b") || !strings.Contains(outJSON.String(), `"/tmp/xops.sock"`) {
		t.Fatalf("AnnounceActiveSession JSON 模式严禁含 ANSI: %q", outJSON.String())
	}

	assertDetachedMuxAndLocalCommandColors(t)
}

func assertDetachedMuxAndLocalCommandColors(t *testing.T) {
	t.Helper()
	res := clikit.DetachedMuxSpawnResult{
		PID:        9001,
		SocketPath: "/tmp/m.sock",
		Forwards:   []clikit.DetachedMuxForwardResult{{Direction: engine.ForwardLocal, BindAddr: "127.0.0.1:9000", TargetAddr: "10.0.0.2:80"}},
	}
	rtOn, outOn, errOn := newColorTestRuntime(t, domi18n.LocaleEn, termstyle.ModeAlways)
	_ = RenderDetachedMuxResult(rtOn, false, "web", res)
	if !strings.Contains(outOn.String(), "\x1b[32m9001\x1b[0m") || !strings.Contains(outOn.String(), "\x1b[36m/tmp/m.sock\x1b[0m") {
		t.Fatalf("RenderDetachedMuxResult 缺少预期语义着色: %q", outOn.String())
	}
	rtJSON, outJSON, _ := newColorTestRuntime(t, domi18n.LocaleEn, termstyle.ModeAlways)
	_ = RenderDetachedMuxResult(rtJSON, true, "web", res)
	if strings.Contains(outJSON.String(), "\x1b") {
		t.Fatalf("RenderDetachedMuxResult JSON 模式严禁含 ANSI: %q", outJSON.String())
	}

	procFail, err := engine.NewProcessResult(engine.ProcessResultSpec{ExitStatus: execution.NewExitCode(7)})
	if err != nil {
		t.Fatalf("NewProcessResult: %v", err)
	}
	ReportLocalCommandResult(rtOn, procFail)
	if !strings.HasPrefix(errOn.String(), "\x1b[33m") || !strings.Contains(errOn.String(), "7") {
		t.Fatalf("ReportLocalCommandResult 应以 RoleWarn 渲染: %q", errOn.String())
	}
}

func TestMuxInspect_OpenSSHPlainVsHumanColoredAndJSON(t *testing.T) {
	defer goleak.VerifyNone(t)

	ep, _ := netaddr.ParseEndpoint("10.0.0.50:22")
	u, _ := option.ParseUsername("ops")
	persistYes, _ := option.ParseControlPersist("10m")
	info, err := engine.NewMuxConnInfo(engine.MuxConnInfoSpec{
		MasterPID: 123, Endpoint: ep, User: algebraic.Some(u), HopCount: 1,
		HopDigest: plan.HopDigestFromSHA256([32]byte{1, 2, 3}),
		Uptime:    algebraic.FromStdDuration(2 * time.Second),
		Idle:      algebraic.FromStdDuration(500 * time.Millisecond),
		Persist:   persistYes,
	})
	if err != nil {
		t.Fatalf("NewMuxConnInfo: %v", err)
	}

	rtSSHInfo, outSSHInfo, _ := newColorTestRuntime(t, domi18n.LocaleEn, termstyle.ModeAlways)
	_ = RenderMuxConnInfo(rtSSHInfo, false, info)
	if strings.Contains(outSSHInfo.String(), "\x1b") || !strings.Contains(outSSHInfo.String(), "endpoint: 10.0.0.50:22\n") {
		t.Fatalf("ssh -O conninfo 必须零 ANSI: %q", outSSHInfo.String())
	}

	rtHumInfo, outHumInfo, _ := newColorTestRuntime(t, domi18n.LocaleEn, termstyle.ModeAlways)
	_ = RenderMuxConnInfoHuman(rtHumInfo, false, info)
	gotInfo := outHumInfo.String()
	for _, want := range []string{
		"\x1b[2mendpoint:\x1b[0m   \x1b[36m10.0.0.50:22\x1b[0m",
		"\x1b[2muptime:\x1b[0m     \x1b[2m2.0s\x1b[0m",
		"\x1b[2mpersist:\x1b[0m    \x1b[32m600s\x1b[0m",
	} {
		if !strings.Contains(gotInfo, want) {
			t.Fatalf("mux info(en) 缺少预期着色 %q:\n%q", want, gotInfo)
		}
	}
	infoNoPersist, _ := engine.NewMuxConnInfo(engine.MuxConnInfoSpec{
		MasterPID: 123, Endpoint: ep, HopCount: 1,
		HopDigest: plan.HopDigestFromSHA256([32]byte{1, 2, 3}),
	})
	rtNoPers, outNoPers, _ := newColorTestRuntime(t, domi18n.LocaleEn, termstyle.ModeAlways)
	_ = RenderMuxConnInfoHuman(rtNoPers, false, infoNoPersist)
	if !strings.Contains(outNoPers.String(), "\x1b[2mpersist:\x1b[0m    \x1b[2mno\x1b[0m") {
		t.Fatalf("mux info persist=no 应弱化着色: %q", outNoPers.String())
	}
	rtHumInfoZH, outHumInfoZH, _ := newColorTestRuntime(t, domi18n.LocaleZh, termstyle.ModeAlways)
	_ = RenderMuxConnInfoHuman(rtHumInfoZH, false, info)
	if !strings.Contains(outHumInfoZH.String(), "\x1b[2m目标端点：\x1b[0m\x1b[36m10.0.0.50:22\x1b[0m") {
		t.Fatalf("mux info(zh) 缺少预期标签/端点着色: %q", outHumInfoZH.String())
	}
	rtHumInfoOff, outHumInfoOff, _ := newColorTestRuntime(t, domi18n.LocaleEn, termstyle.ModeNever)
	_ = RenderMuxConnInfoHuman(rtHumInfoOff, false, info)
	if strings.Contains(outHumInfoOff.String(), "\x1b") || !strings.Contains(outHumInfoOff.String(), "endpoint:   10.0.0.50:22\n") {
		t.Fatalf("mux info 禁用态必须纯文本: %q", outHumInfoOff.String())
	}
	rtHumInfoJSON, outHumInfoJSON, _ := newColorTestRuntime(t, domi18n.LocaleEn, termstyle.ModeAlways)
	_ = RenderMuxConnInfoHuman(rtHumInfoJSON, true, info)
	if strings.Contains(outHumInfoJSON.String(), "\x1b") {
		t.Fatalf("mux info JSON 严禁含 ANSI: %q", outHumInfoJSON.String())
	}

	assertMuxChannelsColors(t)
}

func assertMuxChannelsColors(t *testing.T) {
	t.Helper()
	fwd, err := engine.NewActiveForwardSnapshot(engine.ActiveForwardSnapshotSpec{
		Direction: "local", BindKind: "tcp", BindAddr: "127.0.0.1:8080",
		TargetKind: "tcp", TargetAddr: "10.0.0.9:80",
		BoundAddr: "127.0.0.1:8080", ActiveConns: 3,
	})
	if err != nil {
		t.Fatalf("NewActiveForwardSnapshot: %v", err)
	}
	snap, err := engine.NewActiveChannelSnapshot(engine.ActiveChannelSnapshotSpec{
		ActiveSessions: 2, Forwards: []engine.ActiveForwardSnapshot{fwd},
	})
	if err != nil {
		t.Fatalf("NewActiveChannelSnapshot: %v", err)
	}

	rtSSH, outSSH, _ := newColorTestRuntime(t, domi18n.LocaleEn, termstyle.ModeAlways)
	_ = RenderMuxChannels(rtSSH, false, snap)
	if strings.Contains(outSSH.String(), "\x1b") || !strings.Contains(outSSH.String(), "active_sessions: 2\n") {
		t.Fatalf("ssh -O channels 必须零 ANSI: %q", outSSH.String())
	}

	rtHum, outHum, _ := newColorTestRuntime(t, domi18n.LocaleEn, termstyle.ModeAlways)
	_ = RenderMuxChannelsHuman(rtHum, false, snap)
	for _, want := range []string{
		"\x1b[1mactive sessions:\x1b[0m \x1b[32m2\x1b[0m",
		"\x1b[1mactive forwards:\x1b[0m \x1b[32m1\x1b[0m (connections=\x1b[36m3\x1b[0m)",
		"  [\x1b[32mlocal\x1b[0m] \x1b[36m127.0.0.1:8080\x1b[0m -> \x1b[36m10.0.0.9:80\x1b[0m (conns=\x1b[36m3\x1b[0m)",
	} {
		if !strings.Contains(outHum.String(), want) {
			t.Fatalf("mux channels 缺少预期着色 %q:\n%q", want, outHum.String())
		}
	}
	rtOff, outOff, _ := newColorTestRuntime(t, domi18n.LocaleEn, termstyle.ModeNever)
	_ = RenderMuxChannelsHuman(rtOff, false, snap)
	if strings.Contains(outOff.String(), "\x1b") || !strings.Contains(outOff.String(), "  [local] 127.0.0.1:8080 -> 10.0.0.9:80 (conns=3)\n") {
		t.Fatalf("mux channels 禁用态失配: %q", outOff.String())
	}
	rtJSON, outJSON, _ := newColorTestRuntime(t, domi18n.LocaleEn, termstyle.ModeAlways)
	_ = RenderMuxChannelsHuman(rtJSON, true, snap)
	if strings.Contains(outJSON.String(), "\x1b") {
		t.Fatalf("mux channels JSON 严禁含 ANSI: %q", outJSON.String())
	}
}

func TestSSHConfigDump_StrictlyZeroANSIEvenWhenColorAlways(t *testing.T) {
	defer goleak.VerifyNone(t)

	ep, err := netaddr.ParseEndpoint("10.0.0.10:2222")
	if err != nil {
		t.Fatalf("ParseEndpoint: %v", err)
	}
	unset := option.UnsetOptionLayer()
	pol, err := option.ResolveEffectivePolicy(option.OriginManaged, ep, unset, unset, unset, unset)
	if err != nil {
		t.Fatalf("ResolveEffectivePolicy: %v", err)
	}

	rtText, outText, _ := newColorTestRuntime(t, domi18n.LocaleEn, termstyle.ModeAlways)
	if code := renderSSHConfigDumpPolicy(rtText, "web-1", pol, false); code != clikit.ExitOK {
		t.Fatalf("renderSSHConfigDumpPolicy(text) code=%d", code)
	}
	if strings.Contains(outText.String(), "\x1b") || !strings.Contains(outText.String(), "hostname 10.0.0.10\n") {
		t.Fatalf("ssh -G 文本输出即使 --color=always 也必须严格零 ANSI: %q", outText.String())
	}

	rtJSON, outJSON, _ := newColorTestRuntime(t, domi18n.LocaleEn, termstyle.ModeAlways)
	if code := renderSSHConfigDumpPolicy(rtJSON, "web-1", pol, true); code != clikit.ExitOK {
		t.Fatalf("renderSSHConfigDumpPolicy(json) code=%d", code)
	}
	if strings.Contains(outJSON.String(), "\x1b") || !strings.Contains(outJSON.String(), `"option_count":52`) {
		t.Fatalf("ssh -G JSON 输出严禁含 ANSI: %q", outJSON.String())
	}

	if got := batchSummaryRole(0, 0, 0, errors.New("canceled")); got != termstyle.RoleError {
		t.Fatalf("runErr != nil 时汇总角色应为 RoleError，实际=%v", got)
	}
}
