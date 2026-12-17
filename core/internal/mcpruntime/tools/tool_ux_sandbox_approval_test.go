package tools

import (
	"context"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"errors"
	"strings"
	"testing"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/fsm"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime/protocol"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime/tools/internal/toolutil"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime/tools/internal/wirecodec"
	uctrans "github.com/wentf9/xops-cli/core/internal/usecase/transfer"
)

func TestSentinelsAndSandboxErrorClassification(t *testing.T) {
	defer goleak.VerifyNone(t)

	if !errors.Is(ErrHandleNotFound, protocol.ErrHandleNotFound) {
		t.Fatalf("tools.ErrHandleNotFound 必须重导出 protocol.ErrHandleNotFound")
	}
	code, payload := protocol.ClassifyError(ErrHandleNotFound)
	if code != protocol.CodeInvalidState || payload.Code != "handle_not_found" {
		t.Fatalf("ErrHandleNotFound 分类失配: code=%d payload=%+v", code, payload)
	}

	_, err := toolutil.RequireSandboxTransferRoot(algebraic.None[pathalg.LocalDir]())
	if !errors.Is(err, protocol.ErrSandboxNotConfigured) {
		t.Fatalf("缺失 TransferRoot 期望 ErrSandboxNotConfigured，实际=%v", err)
	}
	sCode, sPayload := protocol.ClassifyError(err)
	if sCode != protocol.CodeInvalidState || sPayload.Code != "sandbox_unconfigured" ||
		!strings.Contains(sPayload.Message, "TransferRoot") {
		t.Fatalf("TransferRoot 缺席分类或提示失配: code=%d payload=%+v", sCode, sPayload)
	}

	_, gErr := toolutil.ResolveGUIArtifact("shot.png", algebraic.None[pathalg.LocalDir](), algebraic.None[pathalg.LocalDir]())
	if !errors.Is(gErr, protocol.ErrSandboxNotConfigured) || !strings.Contains(gErr.Error(), "ArtifactRoot/TransferRoot") {
		t.Fatalf("缺失 ArtifactRoot/TransferRoot 期望 ErrSandboxNotConfigured + ArtifactRoot/TransferRoot，实际=%v", gErr)
	}

	assertTransferAliasAndPermValidation(t)
}

func assertTransferAliasAndPermValidation(t *testing.T) {
	t.Helper()
	got, err := toolutil.ResolveLocalDestParam("", "sub/out.bin")
	if err != nil || got != "sub/out.bin" {
		t.Fatalf("local_path 别名解析失败: got=%q err=%v", got, err)
	}
	gotEq, err := toolutil.ResolveLocalDestParam("sub/out.bin", " sub/out.bin ")
	if err != nil || gotEq != "sub/out.bin" {
		t.Fatalf("相等的 local_dest/local_path 应放行: got=%q err=%v", gotEq, err)
	}
	if _, err := toolutil.ResolveLocalDestParam("a.bin", "b.bin"); !errors.Is(err, protocol.ErrInvalidParams) {
		t.Fatalf("冲突的 local_dest/local_path 期望 ErrInvalidParams，实际=%v", err)
	}

	root, _ := pathalg.ParseLocalDir("/sandbox/transfers")
	dest, opts, err := toolutil.BuildTransferDestAndOpts(toolutil.TransferDestInput{
		Direction:    fsm.TransferDirectionDownload,
		RemotePath:   "/srv/a.bin",
		LocalPath:    "dl/a.bin",
		PermOctal:    algebraic.Some("0640"),
		TransferRoot: algebraic.Some(root),
	})
	if err != nil || !dest.IsValid() || opts.Perm.OrElse(0) != 0o640 {
		t.Fatalf("start(download) local_path + perm_octal 编译失败: dest=%v opts=%+v err=%v", dest, opts, err)
	}
	if _, _, err := toolutil.BuildTransferDestAndOpts(toolutil.TransferDestInput{
		Direction:    fsm.TransferDirectionUpload,
		RemotePath:   "/srv/a.bin",
		Perm:         algebraic.Some(uint32(0o644)),
		PermOctal:    algebraic.Some("0644"),
		TransferRoot: algebraic.Some(root),
	}); !errors.Is(err, protocol.ErrInvalidParams) {
		t.Fatalf("perm 与 perm_octal 同时传入期望 ErrInvalidParams，实际=%v", err)
	}
	if _, _, err := toolutil.BuildTransferDestAndOpts(toolutil.TransferDestInput{
		Direction:    fsm.TransferDirectionUpload,
		RemotePath:   "/srv/a.bin",
		Perm:         algebraic.Some(uint32(0o644)),
		PermOctal:    algebraic.Some(""),
		TransferRoot: algebraic.Some(root),
	}); !errors.Is(err, protocol.ErrInvalidParams) {
		t.Fatalf("perm 与显式空 perm_octal 同时传入期望 ErrInvalidParams，实际=%v", err)
	}
}

func TestGUIMetaEvictionCleanupAndHTTPStreamPath(t *testing.T) {
	defer goleak.VerifyNone(t)
	h := newP2ToolHarness(t, true)
	h.reg.maxHandles = 1

	h1 := mustTestTunnelHandle(t, h.rng, 1)
	h2 := mustTestTunnelHandle(t, h.rng, 2)
	h.reg.mu.Lock()
	tok1, _, _ := toolutil.StoreHandleMapWithEvict(h.reg.guiHandles, h.reg.maxHandles, h1)
	h.reg.guiMeta[tok1] = &guiMetaRecord{item: wirecodec.GUISessionItem{
		HandleToken: tok1, Target: "node-1", SessionKind: "x11", DisplayNum: 1, BoundAddr: "127.0.0.1:6001", RemoteTarget: "127.0.0.1:6001",
	}}
	tok2, evKey, evicted := toolutil.StoreHandleMapWithEvict(h.reg.guiHandles, h.reg.maxHandles, h2)
	if evicted {
		h.reg.markGUIHandleClosedLocked(evKey)
	}
	h.reg.guiMeta[tok2] = &guiMetaRecord{item: wirecodec.GUISessionItem{
		HandleToken: tok2, Target: "node-2", SessionKind: "vnc", DisplayNum: 2, BoundAddr: "127.0.0.1:5902", RemoteTarget: "127.0.0.1:5902",
	}}
	h.reg.mu.Unlock()

	if !evicted || evKey != tok1 {
		t.Fatalf("MaxHandles=1 插入第 2 个 GUI 句柄应淘汰第 1 个: evicted=%v evKey=%q want=%q", evicted, evKey, tok1)
	}
	listRes, err := h.reg.guiListSessions(context.Background())
	if err != nil {
		t.Fatalf("guiListSessions: %v", err)
	}
	listMap := decodeToolResultMap(t, listRes)
	sessions, _ := listMap["sessions"].([]any)
	if len(sessions) != 1 || sessions[0].(map[string]any)["handle_token"] != tok2 {
		t.Fatalf("淘汰后 guiListSessions 期望仅保留第 2 条，实际=%+v", listMap)
	}

	h.reg.ClearTrackedHandles()
	afterClear, err := h.reg.guiListSessions(context.Background())
	if err != nil {
		t.Fatalf("guiListSessions after clear: %v", err)
	}
	if len(decodeToolResultMap(t, afterClear)["sessions"].([]any)) != 0 {
		t.Fatalf("ClearTrackedHandles 后 guiMeta 必须清空")
	}

	h.reg.mu.Lock()
	h.reg.guiHandles[tok2] = h2
	h.reg.guiMeta[tok2] = &guiMetaRecord{item: wirecodec.GUISessionItem{HandleToken: tok2, Target: "node-2", SessionKind: "vnc"}}
	h.reg.mu.Unlock()
	h.reg.CloseEphemeralHandles(context.Background())
	h.reg.mu.Lock()
	remMeta := len(h.reg.guiMeta)
	h.reg.mu.Unlock()
	if remMeta != 0 {
		t.Fatalf("CloseEphemeralHandles 后 guiMeta 必须清空，实际=%d", remMeta)
	}

	assertTransferHTTPStreamPathToggle(t, h)
	assertPhase32Schemas(t)
	assertPhase32RevOrthogonalMuxAndSameKeyEvict(t, h)
}

func assertPhase32RevOrthogonalMuxAndSameKeyEvict(t *testing.T, h *p2ToolHarness) {
	t.Helper()
	if err := toolutil.ValidateStartMuxPolicy(option.UnsetControlPolicy()); !errors.Is(err, protocol.ErrInvalidParams) || !strings.Contains(err.Error(), "socket_path(ControlPath)") {
		t.Fatalf("缺 ControlPath 期望报 socket_path(ControlPath)，实际=%v", err)
	}
	pathSpec, _ := option.ParseControlPath("/tmp/mux.sock")
	if err := toolutil.ValidateStartMuxPolicy(option.UnsetControlPolicy().WithPath(pathSpec).WithMaster(option.ControlMasterNo)); !errors.Is(err, protocol.ErrInvalidParams) || !strings.Contains(
		err.Error(),
		"control_master",
	) {
		t.Fatalf("有 ControlPath 且 ControlMaster=no 期望报 control_master，实际=%v", err)
	}
	if err := toolutil.ValidateStartMuxPolicy(option.UnsetControlPolicy().WithPath(pathSpec).WithMaster(option.ControlMasterAuto)); err != nil {
		t.Fatalf("有 ControlPath 且 ControlMaster=auto 期望通过，实际=%v", err)
	}

	h.reg.maxHandles = 2
	h.reg.mu.Lock()
	clear(h.reg.transfers)
	h.reg.mu.Unlock()
	base := uctrans.CallBase{NodeID: "n1"}
	info1 := mustTestTransferHandleInfo(t, h, "op-evict-samekey-1", 1)
	info2 := mustTestTransferHandleInfo(t, h, "op-evict-samekey-2", 1)
	info1Gen2 := mustTestTransferHandleInfo(t, h, "op-evict-samekey-1", 2)
	if _, err := h.reg.recordAndEncodeTransferHandle(base, info1, algebraic.None[pathalg.LocalDir](), ""); err != nil {
		t.Fatalf("record info1: %v", err)
	}
	if _, err := h.reg.recordAndEncodeTransferHandle(base, info2, algebraic.None[pathalg.LocalDir](), ""); err != nil {
		t.Fatalf("record info2: %v", err)
	}
	if _, err := h.reg.recordAndEncodeTransferHandle(base, info1Gen2, algebraic.None[pathalg.LocalDir](), ""); err != nil {
		t.Fatalf("record info1Gen2: %v", err)
	}
	h.reg.mu.Lock()
	got1, ok1 := h.reg.transfers[info1.TransferID.String()]
	_, ok2 := h.reg.transfers[info2.TransferID.String()]
	total := len(h.reg.transfers)
	h.reg.mu.Unlock()
	if total != 2 || !ok1 || !ok2 || got1.handle.Generation() != 2 {
		t.Fatalf("同键覆盖不得误淘汰另一活跃传输: total=%d ok1=%v ok2=%v gen1=%d", total, ok1, ok2, got1.handle.Generation())
	}
}

func mustTestTransferHandleInfo(t *testing.T, h *p2ToolHarness, rawID string, gen uint64) uctrans.TransferHandleInfo {
	t.Helper()
	tid, _ := security.ParseOperationID(rawID)
	rp, _ := pathalg.ParseRemotePath("/tmp/a.bin")
	dest, _ := fsm.NewUploadDest(rp)
	meta, err := fsm.NewTransferMeta(fsm.TransferMetaSpec{
		TransferID: tid, Dest: dest, TotalBytes: 16, JournalVersion: fsm.JournalVersionV2, Generation: gen,
	})
	if err != nil {
		t.Fatalf("NewTransferMeta: %v", err)
	}
	st, err := fsm.NewTransferState(meta)
	if err != nil {
		t.Fatalf("NewTransferState: %v", err)
	}
	hid, _ := plan.NewHandleIDFrom(h.rng.Fork())
	rawDig := security.DigestBytes([]byte("plan-" + rawID))
	pDig, _ := plan.ParsePlanDigest(rawDig.String())
	bind, _ := security.NewOperationBinding(security.OperationBindingSpec{
		Capability: security.CapabilityKindOf[security.CapTransfer](), Tool: protocol.ToolNameTransfer, Action: "start", NodeID: "n1",
		PlanDigest: algebraic.Some(rawDig), Parameters: map[string]string{"transfer_id": tid.String()},
	})
	th, err := plan.NewManagedHandle[plan.KindTransfer](hid, gen, pDig, bind)
	if err != nil {
		t.Fatalf("NewManagedHandle: %v", err)
	}
	return uctrans.TransferHandleInfo{TransferID: tid, Handle: th, Meta: meta, State: st}
}

func assertTransferHTTPStreamPathToggle(t *testing.T, h *p2ToolHarness) {
	t.Helper()
	tid, _ := security.ParseOperationID("op-http-toggle-1")
	rp, _ := pathalg.ParseRemotePath("/tmp/a.bin")
	dest, _ := fsm.NewUploadDest(rp)
	meta, err := fsm.NewTransferMeta(fsm.TransferMetaSpec{
		TransferID: tid, Dest: dest, TotalBytes: 16, JournalVersion: fsm.JournalVersionV2, Generation: 1,
	})
	if err != nil {
		t.Fatalf("NewTransferMeta: %v", err)
	}
	st, err := fsm.NewTransferState(meta)
	if err != nil {
		t.Fatalf("NewTransferState: %v", err)
	}
	hid, err := plan.NewHandleIDFrom(h.rng.Fork())
	if err != nil {
		t.Fatalf("NewHandleIDFrom: %v", err)
	}
	rawDig := security.DigestBytes([]byte("plan-http-toggle"))
	pDig, _ := plan.ParsePlanDigest(rawDig.String())
	bind, _ := security.NewOperationBinding(security.OperationBindingSpec{
		Capability: security.CapabilityKindOf[security.CapTransfer](), Tool: protocol.ToolNameTransfer, Action: "start", NodeID: "n1",
		PlanDigest: algebraic.Some(rawDig),
	})
	th, err := plan.NewManagedHandle[plan.KindTransfer](hid, 1, pDig, bind)
	if err != nil {
		t.Fatalf("NewManagedHandle: %v", err)
	}
	info := uctrans.TransferHandleInfo{TransferID: tid, Handle: th, Meta: meta, State: st}

	stdioRes, err := toolutil.EncodeTransferHandleResult(info, false)
	if err != nil {
		t.Fatalf("EncodeTransferHandleResult(stdio): %v", err)
	}
	if _, hasPath := decodeToolResultMap(t, stdioRes)["http_stream_path"]; hasPath {
		t.Fatalf("stdio 模式必须省略 http_stream_path: %s", stdioRes.StructuredContent)
	}

	httpRes, err := toolutil.EncodeTransferHandleResult(info, true)
	if err != nil {
		t.Fatalf("EncodeTransferHandleResult(http): %v", err)
	}
	wantPath := "/transfers/" + tid.String() + "/stream"
	if gotPath := decodeToolResultMap(t, httpRes)["http_stream_path"]; gotPath != wantPath {
		t.Fatalf("HTTP 模式 http_stream_path 失配: got=%v want=%q", gotPath, wantPath)
	}
}

func assertPhase32Schemas(t *testing.T) {
	t.Helper()
	descs, err := protocol.ToolDescriptors()
	if err != nil {
		t.Fatalf("ToolDescriptors: %v", err)
	}
	byName := make(map[string]map[string]any, len(descs))
	for _, d := range descs {
		var s map[string]any
		if err := jsonv2.Unmarshal(d.InputSchema, &s); err != nil {
			t.Fatalf("Unmarshal schema %s: %v", d.Name, err)
		}
		byName[d.Name] = s["properties"].(map[string]any)
	}
	for _, prop := range []string{"wait_ms", "strip_ansi", "include_b64"} {
		if _, ok := byName[protocol.ToolNameTerminalSession][prop]; !ok {
			t.Fatalf("terminal_session schema 缺少 %q", prop)
		}
	}
	for _, prop := range []string{"perm_octal", "include_b64"} {
		if _, ok := byName[protocol.ToolNameFile][prop]; !ok {
			t.Fatalf("file schema 缺少 %q", prop)
		}
	}
	if _, ok := byName[protocol.ToolNameTransfer]["perm_octal"]; !ok {
		t.Fatalf("transfer schema 缺少 perm_octal")
	}
	guiAct := byName[protocol.ToolNameGUI]["action"].(map[string]any)["enum"].([]any)
	foundList := false
	for _, v := range guiAct {
		if v == "list_sessions" {
			foundList = true
		}
	}
	if !foundList {
		t.Fatalf("gui schema action.enum 缺少 list_sessions: %v", guiAct)
	}
}

func TestAllSevenToolArgsRejectUnknownApprovalField(t *testing.T) {
	defer goleak.VerifyNone(t)
	raw := jsontext.Value(`{"action":"list","approval":{"verdict":"allow"}}`)
	decoders := []struct {
		name string
		fn   func(jsontext.Value) error
	}{
		{protocol.ToolNameNodes, func(v jsontext.Value) error { _, err := toolutil.DecodeToolArgs[nodesArgs](v); return err }},
		{protocol.ToolNameTerminalExec, func(v jsontext.Value) error { _, err := toolutil.DecodeToolArgs[terminalExecArgs](v); return err }},
		{protocol.ToolNameTerminalSession, func(v jsontext.Value) error { _, err := toolutil.DecodeToolArgs[terminalSessionArgs](v); return err }},
		{protocol.ToolNameFile, func(v jsontext.Value) error { _, err := toolutil.DecodeToolArgs[fileArgs](v); return err }},
		{protocol.ToolNameTransfer, func(v jsontext.Value) error { _, err := toolutil.DecodeToolArgs[transferArgs](v); return err }},
		{protocol.ToolNameTunnel, func(v jsontext.Value) error { _, err := toolutil.DecodeToolArgs[toolutil.TunnelArgs](v); return err }},
		{protocol.ToolNameGUI, func(v jsontext.Value) error { _, err := toolutil.DecodeToolArgs[guiArgs](v); return err }},
	}
	for _, d := range decoders {
		err := d.fn(raw)
		code, payload := protocol.ClassifyError(err)
		if !errors.Is(err, protocol.ErrInvalidParams) || code != protocol.CodeInvalidParams || payload.Code != "invalid_params" {
			t.Fatalf("工具 %q 入参携带废弃 approval 期望 -32602/invalid_params，实际 code=%d payload=%+v err=%v", d.name, code, payload, err)
		}
	}
}
