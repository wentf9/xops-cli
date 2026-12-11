package wirecodec_test

import (
	"context"
	"encoding/base64"
	jsonv2 "encoding/json/v2"
	"errors"
	"io/fs"
	"testing"
	"time"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime/protocol"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime/tools/internal/wirecodec"
	"github.com/wentf9/xops-cli/core/internal/sim"
	ucsess "github.com/wentf9/xops-cli/core/internal/usecase/session"
	"github.com/wentf9/xops-cli/core/ports"
)

func mustTestFileStat(t *testing.T, rawPath string, size int64, mode fs.FileMode) ports.RemoteFileStat {
	t.Helper()
	rp, err := pathalg.ParseRemotePath(rawPath)
	if err != nil {
		t.Fatalf("ParseRemotePath(%q): %v", rawPath, err)
	}
	ft := ports.RemoteFileRegular
	if mode&fs.ModeDir != 0 {
		ft = ports.RemoteFileDir
	}
	anc, err := ports.NewRemoteFileAnchor(ft, true, 7, 42)
	if err != nil {
		t.Fatalf("NewRemoteFileAnchor: %v", err)
	}
	st, err := ports.NewRemoteFileStat(ports.RemoteFileStatSpec{
		Path: rp, Size: size, Mode: mode, ModTime: time.Date(2026, 5, 2, 10, 0, 0, 0, time.UTC), Anchor: anc,
	})
	if err != nil {
		t.Fatalf("NewRemoteFileStat: %v", err)
	}
	return st
}

func assertStatHasModeFields(t *testing.T, label string, statObj any, wantMode fs.FileMode, wantOctal string) {
	t.Helper()
	m, ok := statObj.(map[string]any)
	if !ok {
		t.Fatalf("%s: stat 非对象类型: %T", label, statObj)
	}
	if m["mode"] != float64(uint32(wantMode)) || m["mode_octal"] != wantOctal || m["mode_str"] != wantMode.String() {
		t.Fatalf("%s: mode 投影失配 got=%+v want=(%d, %q, %q)", label, m, uint32(wantMode), wantOctal, wantMode.String())
	}
}

func TestUniformRemoteFileStatModeFields(t *testing.T) {
	defer goleak.VerifyNone(t)
	stBefore := mustTestFileStat(t, "/etc/app.conf", 16, 0o640)
	stAfter := mustTestFileStat(t, "/etc/app.conf", 24, 0o755)
	digBefore := security.DigestBytes([]byte("old-config-12345"))
	digAfter := security.DigestBytes([]byte("new-config-1234567890123"))

	readMap := decodeStructuredMap(t, func() (protocol.CallToolResult, error) {
		return wirecodec.EncodeFileReadResult(stBefore, digBefore, []byte("old-config-12345"), 0, 0, false, false, false)
	})
	assertStatHasModeFields(t, "file.read", readMap["stat"], 0o640, "0640")

	writeMap := decodeStructuredMap(t, func() (protocol.CallToolResult, error) {
		return wirecodec.EncodeFileWriteResult(stAfter, 24, digAfter)
	})
	assertStatHasModeFields(t, "file.write", writeMap["stat"], 0o755, "0755")
	if writeMap["bytes_written"] != float64(24) || writeMap["digest"] != digAfter.String() {
		t.Fatalf("file.write 其余字段失配: %+v", writeMap)
	}

	patchMap := decodeStructuredMap(t, func() (protocol.CallToolResult, error) {
		return wirecodec.EncodeFilePatchResult(stBefore, stAfter, digBefore, digAfter, 2, 24, "trailing token")
	})
	assertStatHasModeFields(t, "file.patch.before_stat", patchMap["before_stat"], 0o640, "0640")
	assertStatHasModeFields(t, "file.patch.after_stat", patchMap["after_stat"], 0o755, "0755")
	if patchMap["replacements"] != float64(2) || patchMap["lint_warning"] != "trailing token" {
		t.Fatalf("file.patch 其余字段失配: %+v", patchMap)
	}

	stSticky := mustTestFileStat(t, "/tmp/shared", 4096, fs.ModeDir|fs.ModeSticky|0o777)
	statMap := decodeStructuredMap(t, func() (protocol.CallToolResult, error) {
		return wirecodec.EncodeFileStatResult(stSticky)
	})
	assertStatHasModeFields(t, "file.stat", statMap["stat"], fs.ModeDir|fs.ModeSticky|0o777, "1777")
}

func mustTestPTYHandle(t *testing.T, seed uint64, gen uint64) plan.ManagedHandle[plan.KindPTY] {
	t.Helper()
	rng := sim.NewSeededRand(seed)
	hid, err := plan.NewHandleIDFrom(rng.Fork())
	if err != nil {
		t.Fatalf("NewHandleIDFrom: %v", err)
	}
	rawDig := security.DigestBytes([]byte("plan-pty"))
	pDig, err := plan.ParsePlanDigest(rawDig.String())
	if err != nil {
		t.Fatalf("ParsePlanDigest: %v", err)
	}
	bind, err := security.NewOperationBinding(security.OperationBindingSpec{
		Capability: security.CapabilityKindOf[security.CapExecute](),
		Tool:       protocol.ToolNameTerminalSession,
		Action:     "pty_open",
		NodeID:     "n1",
		PlanDigest: algebraic.Some(rawDig),
	})
	if err != nil {
		t.Fatalf("NewOperationBinding: %v", err)
	}
	h, err := plan.NewManagedHandle[plan.KindPTY](hid, gen, pDig, bind)
	if err != nil {
		t.Fatalf("NewManagedHandle: %v", err)
	}
	return h
}

func TestPTYCodec_ListWriteReadTimeoutAndPruning(t *testing.T) {
	defer goleak.VerifyNone(t)

	emptyMap := decodeStructuredMap(t, func() (protocol.CallToolResult, error) {
		return wirecodec.EncodePTYListResult(nil)
	})
	if sessions, ok := emptyMap["sessions"].([]any); !ok || len(sessions) != 0 {
		t.Fatalf("空 PTY 列表应编码为 []: %+v", emptyMap)
	}
	listMap := decodeStructuredMap(t, func() (protocol.CallToolResult, error) {
		return wirecodec.EncodePTYListResult([]wirecodec.PTYMeta{
			{HandleToken: "pty:z", Target: "n2", NodeID: "n2", Term: "xterm", Cols: 120, Rows: 40, CreatedAt: "2026-05-02T10:00:00Z"},
			{HandleToken: "pty:a", Target: "n1", NodeID: "n1", Term: "vt100", Cols: 80, Rows: 24, CreatedAt: "2026-05-02T09:00:00Z"},
		})
	})
	sessions := listMap["sessions"].([]any)
	if len(sessions) != 2 || sessions[0].(map[string]any)["handle_token"] != "pty:a" || sessions[1].(map[string]any)["cols"] != float64(120) {
		t.Fatalf("PTY 列表排序或字段失配: %+v", listMap)
	}

	woMap := decodeStructuredMap(t, func() (protocol.CallToolResult, error) {
		return wirecodec.EncodePTYWriteOnlyResult(6)
	})
	if len(woMap) != 1 || woMap["bytes_written"] != float64(6) {
		t.Fatalf("无 wait_ms 写入应保持精确 {bytes_written}: %+v", woMap)
	}
	rawOut := []byte("\x1b[32mok\x1b[0m\r\n")
	wrMap := decodeStructuredMap(t, func() (protocol.CallToolResult, error) {
		return wirecodec.EncodePTYWriteReadResult(5, rawOut, false, 3, true, true)
	})
	if wrMap["bytes_written"] != float64(5) || wrMap["data"] != "ok\r\n" || wrMap["is_utf8"] != true ||
		wrMap["data_b64"] != base64.StdEncoding.EncodeToString(rawOut) || wrMap["dropped_bytes"] != float64(3) {
		t.Fatalf("write+read 响应失配: %+v", wrMap)
	}
	if _, hasTO := wrMap["timed_out"]; hasTO {
		t.Fatalf("正常读回不应包含 timed_out: %+v", wrMap)
	}
	wtMap := decodeStructuredMap(t, func() (protocol.CallToolResult, error) {
		return wirecodec.EncodePTYWriteTimeoutResult(5)
	})
	if wtMap["bytes_written"] != float64(5) || wtMap["timed_out"] != true || wtMap["data"] != "" || wtMap["is_utf8"] != true {
		t.Fatalf("write+read 超时响应失配: %+v", wtMap)
	}

	assertInspectLivePTYSessionsAndBoundedRead(t)
}

func assertInspectLivePTYSessionsAndBoundedRead(t *testing.T) {
	t.Helper()
	hLive := mustTestPTYHandle(t, 100, 1)
	hNotFound := mustTestPTYHandle(t, 101, 1)
	hClosed := mustTestPTYHandle(t, 102, 1)
	hInactive := mustTestPTYHandle(t, 103, 1)
	liveSz, _ := ports.NewTerminalSize(120, 40)

	snaps := []wirecodec.PTYListEntry{
		{Token: hLive.String(), Handle: hLive, Meta: wirecodec.PTYMeta{Target: "n0", NodeID: "n0"}},
		{Token: hNotFound.String(), Handle: hNotFound, Meta: wirecodec.PTYMeta{Target: "n1"}},
		{Token: hClosed.String(), Handle: hClosed, Meta: wirecodec.PTYMeta{Target: "n2"}},
		{Token: hInactive.String(), Handle: hInactive, Meta: wirecodec.PTYMeta{Target: "n3"}},
	}
	live, stale, err := wirecodec.InspectLivePTYSessions(context.Background(), func(_ context.Context, h plan.ManagedHandle[plan.KindPTY]) (wirecodec.PTYStatusSnap, error) {
		switch {
		case h.Equal(hLive):
			return wirecodec.PTYStatusSnap{Active: true, Term: "xterm-256color", Size: liveSz}, nil
		case h.Equal(hNotFound):
			return wirecodec.PTYStatusSnap{}, ucsess.ErrHandleNotFound
		case h.Equal(hClosed):
			return wirecodec.PTYStatusSnap{}, ucsess.ErrPTYClosed
		default:
			return wirecodec.PTYStatusSnap{Active: false}, nil
		}
	}, snaps)
	if err != nil || len(live) != 1 || len(stale) != 3 || live[0].Term != "xterm-256color" || live[0].Cols != 120 || live[0].Rows != 40 {
		t.Fatalf("InspectLivePTYSessions 探活/剔除失配: live=%+v stale=%d err=%v", live, len(stale), err)
	}

	if _, _, err := wirecodec.InspectLivePTYSessions(context.Background(), func(context.Context, plan.ManagedHandle[plan.KindPTY]) (wirecodec.PTYStatusSnap, error) {
		return wirecodec.PTYStatusSnap{}, gate.ErrGateHalted
	}, snaps[:1]); !errors.Is(err, gate.ErrGateHalted) {
		t.Fatalf("Gate Halted 期望原样返回，实际=%v", err)
	}
	if _, err := wirecodec.BuildPTYMeta(context.Background(), func(context.Context, plan.ManagedHandle[plan.KindPTY]) (wirecodec.PTYStatusSnap, error) {
		return wirecodec.PTYStatusSnap{}, gate.ErrGateHalted
	}, nil, hLive, "n0", "n0", "", 0, 0); !errors.Is(err, gate.ErrGateHalted) {
		t.Fatalf("BuildPTYMeta 遇 Gate Halted 必须 fail-closed 返回，实际=%v", err)
	}

	_, timedOut, err := wirecodec.ReadPTYBounded(context.Background(), func(rCtx context.Context, req ucsess.PTYReadRequest) (wirecodec.PTYReadSnap, error) {
		if !req.Wait {
			t.Fatal("hasWaitMS=true 必须强制置位 Wait=true")
		}
		<-rCtx.Done()
		return wirecodec.PTYReadSnap{}, rCtx.Err()
	}, hNotFound, 0, false, 5, true, 0)
	if err != nil || !timedOut {
		t.Fatalf("内部 wait_ms 超时期望 timedOut=true 且 err=nil，实际 timedOut=%v err=%v", timedOut, err)
	}

	canceledCtx, cancel := context.WithCancel(context.Background())
	cancel()
	_, timedOut2, err2 := wirecodec.ReadPTYBounded(canceledCtx, func(rCtx context.Context, _ ucsess.PTYReadRequest) (wirecodec.PTYReadSnap, error) {
		return wirecodec.PTYReadSnap{}, rCtx.Err()
	}, hNotFound, 0, false, 50, true, 0)
	if !errors.Is(err2, context.Canceled) || timedOut2 {
		t.Fatalf("外层取消 ctx 期望 context.Canceled，实际 timedOut=%v err=%v", timedOut2, err2)
	}
}

func TestGUISessionListMetadataFields(t *testing.T) {
	defer goleak.VerifyNone(t)
	res, err := wirecodec.EncodeGUISessionListResult([]wirecodec.GUISessionItem{
		{
			HandleToken: "gui-b", Target: "n2", SessionKind: "vnc", DisplayNum: 2,
			BoundAddr: "127.0.0.1:5902", RemoteTarget: "127.0.0.1:5902",
			CreatedAt: "2026-05-02T10:00:00Z", ExpiresAt: "2026-05-02T10:05:00Z", RequestID: "req-gui-2",
		},
		{
			HandleToken: "gui-a", Target: "n1", SessionKind: "x11", DisplayNum: 1,
			BoundAddr: "127.0.0.1:6001", RemoteTarget: "127.0.0.1:6001",
		},
	})
	if err != nil {
		t.Fatalf("EncodeGUISessionListResult: %v", err)
	}
	var m map[string]any
	if err := jsonv2.Unmarshal(res.StructuredContent, &m); err != nil {
		t.Fatalf("Unmarshal: %v", err)
	}
	items := m["sessions"].([]any)
	first := items[0].(map[string]any)
	second := items[1].(map[string]any)
	if first["handle_token"] != "gui-a" {
		t.Fatalf("期望 gui-a 排首位: %+v", first)
	}
	for _, omitKey := range []string{"created_at", "expires_at", "request_id"} {
		if _, exists := first[omitKey]; exists {
			t.Fatalf("未设置字段 %q 应省略: %+v", omitKey, first)
		}
	}
	if second["created_at"] != "2026-05-02T10:00:00Z" || second["expires_at"] != "2026-05-02T10:05:00Z" || second["request_id"] != "req-gui-2" {
		t.Fatalf("GUI 会话 TTL/幂等元数据失配: %+v", second)
	}
}

func makeQueuedPTYReadFn(queue []wirecodec.PTYReadSnap) (func(context.Context, ucsess.PTYReadRequest) (wirecodec.PTYReadSnap, error), *int) {
	idx := 0
	calls := 0
	fn := func(rCtx context.Context, req ucsess.PTYReadRequest) (wirecodec.PTYReadSnap, error) {
		calls++
		if idx < len(queue) {
			snap := queue[idx]
			idx++
			if req.MaxBytes > 0 && len(snap.Data) > req.MaxBytes {
				snap.Data = snap.Data[:req.MaxBytes]
			}
			return snap, nil
		}
		<-rCtx.Done()
		return wirecodec.PTYReadSnap{}, rCtx.Err()
	}
	return fn, &calls
}

func TestReadPTYBounded_QuietSettleCoalescing(t *testing.T) {
	defer goleak.VerifyNone(t)
	h := mustTestPTYHandle(t, 301, 1)

	fnMulti, callsMulti := makeQueuedPTYReadFn([]wirecodec.PTYReadSnap{
		{Data: []byte("echo hi"), DroppedBytes: 10},
		{Data: []byte("\r\nhi"), DroppedBytes: 10},
		{Data: []byte("\r\n$ "), DroppedBytes: 12},
	})
	snap, timedOut, err := wirecodec.ReadPTYBounded(context.Background(), fnMulti, h, 0, true, 300, true, 15)
	if err != nil || timedOut || string(snap.Data) != "echo hi\r\nhi\r\n$ " || snap.DroppedBytes != 12 || *callsMulti != 4 {
		t.Fatalf("多分片聚合失配: snap=%+v timedOut=%v err=%v calls=%d", snap, timedOut, err, *callsMulti)
	}
	if _, _, negErr := wirecodec.ReadPTYBounded(context.Background(), fnMulti, h, -1, true, 200, true, 15); !errors.Is(negErr, protocol.ErrInvalidParams) {
		t.Fatalf("max_bytes=-1 期望 ErrInvalidParams，实际=%v", negErr)
	}

	fnZero, callsZero := makeQueuedPTYReadFn([]wirecodec.PTYReadSnap{
		{Data: []byte("echo hi")},
		{Data: []byte("\r\nhi\r\n$ ")},
	})
	snap0, timedOut0, err0 := wirecodec.ReadPTYBounded(context.Background(), fnZero, h, 0, true, 300, true, 0)
	if err0 != nil || timedOut0 || string(snap0.Data) != "echo hi" || *callsZero != 1 {
		t.Fatalf("idle_ms=0 期望单次返回首包: snap=%q timedOut=%v err=%v calls=%d", snap0.Data, timedOut0, err0, *callsZero)
	}

	fnCap, callsCap := makeQueuedPTYReadFn([]wirecodec.PTYReadSnap{
		{Data: []byte("12345")},
		{Data: []byte("67890")},
		{Data: []byte("ignored")},
	})
	snapCap, toCap, errCap := wirecodec.ReadPTYBounded(context.Background(), fnCap, h, 8, true, 1000, true, 500)
	if errCap != nil || toCap || string(snapCap.Data) != "12345678" || *callsCap != 2 {
		t.Fatalf("max_bytes 上限未立即终止聚合: data=%q timedOut=%v err=%v calls=%d", snapCap.Data, toCap, errCap, *callsCap)
	}

	fnEOF, callsEOF := makeQueuedPTYReadFn([]wirecodec.PTYReadSnap{
		{Data: []byte("part1")},
		{Data: []byte("part2"), EOF: true},
	})
	snapEOF, toEOF, errEOF := wirecodec.ReadPTYBounded(context.Background(), fnEOF, h, 0, true, 1000, true, 500)
	if errEOF != nil || toEOF || !snapEOF.EOF || string(snapEOF.Data) != "part1part2" || *callsEOF != 2 {
		t.Fatalf("EOF 未立即终止聚合: snap=%+v timedOut=%v err=%v calls=%d", snapEOF, toEOF, errEOF, *callsEOF)
	}

	fnSpin, callsSpin := makeQueuedPTYReadFn([]wirecodec.PTYReadSnap{
		{Data: []byte("ok")},
		{Data: nil, EOF: false},
		{Data: []byte("never")},
	})
	snapSpin, toSpin, errSpin := wirecodec.ReadPTYBounded(context.Background(), fnSpin, h, 0, true, 1000, true, 500)
	if errSpin != nil || toSpin || string(snapSpin.Data) != "ok" || *callsSpin != 2 {
		t.Fatalf("零字节非 EOF 守卫失配: data=%q timedOut=%v err=%v calls=%d", snapSpin.Data, toSpin, errSpin, *callsSpin)
	}

	assertCoalesceErrorsAndFirstTimeout(t, h)
}

func assertCoalesceErrorsAndFirstTimeout(t *testing.T, h plan.ManagedHandle[plan.KindPTY]) {
	t.Helper()
	_, toFirst, errFirst := wirecodec.ReadPTYBounded(context.Background(), func(rCtx context.Context, _ ucsess.PTYReadRequest) (wirecodec.PTYReadSnap, error) {
		<-rCtx.Done()
		return wirecodec.PTYReadSnap{}, rCtx.Err()
	}, h, 0, true, 10, true, 5)
	if errFirst != nil || !toFirst {
		t.Fatalf("启用 idle_ms 时首包超时期望 timedOut=true: timedOut=%v err=%v", toFirst, errFirst)
	}

	step := 0
	_, toHalt, errHalt := wirecodec.ReadPTYBounded(context.Background(), func(_ context.Context, _ ucsess.PTYReadRequest) (wirecodec.PTYReadSnap, error) {
		step++
		if step == 1 {
			return wirecodec.PTYReadSnap{Data: []byte("first")}, nil
		}
		return wirecodec.PTYReadSnap{}, gate.ErrGateHalted
	}, h, 0, true, 300, true, 50)
	if !errors.Is(errHalt, gate.ErrGateHalted) || toHalt {
		t.Fatalf("收敛期间 Gate Halted 期望透传，实际 timedOut=%v err=%v", toHalt, errHalt)
	}

	pCtx, cancel := context.WithCancel(context.Background())
	step2 := 0
	_, toCan, errCan := wirecodec.ReadPTYBounded(pCtx, func(rCtx context.Context, _ ucsess.PTYReadRequest) (wirecodec.PTYReadSnap, error) {
		step2++
		if step2 == 1 {
			cancel()
			return wirecodec.PTYReadSnap{Data: []byte("first")}, nil
		}
		return wirecodec.PTYReadSnap{}, rCtx.Err()
	}, h, 0, true, 300, true, 50)
	if !errors.Is(errCan, context.Canceled) || toCan {
		t.Fatalf("收敛期间外层取消期望 context.Canceled，实际 timedOut=%v err=%v", toCan, errCan)
	}
}
