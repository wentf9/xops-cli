package tools

import (
	"bytes"
	"context"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"errors"
	"io"
	"slices"
	"strings"
	"testing"
	"unicode/utf8"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime/protocol"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime/tools/internal/toolutil"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime/tools/internal/wirecodec"
	ucobs "github.com/wentf9/xops-cli/core/internal/usecase/observability"
	ucsess "github.com/wentf9/xops-cli/core/internal/usecase/session"
	"github.com/wentf9/xops-cli/core/ports"
)

func sampleGBKLine() []byte {
	return []byte{0xB0, 0xE6, 0xB1, 0xBE, 0xB2, 0xE2, 0xCA, 0xD4, '\n'}
}

func sampleGBKErr() []byte {
	return []byte{0xD6, 0xD0, 0xCE, 0xC4, 0xB4, 0xED, 0xCE, 0xF3}
}

func TestExecFoldAndReadArtifact_GBKClosedLoopAndBinarySafety(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	h := newP2ToolHarness(t, true)
	completed, err := execution.NewOutcomeCompleted(execution.NewExitCode(0), false)
	if err != nil {
		t.Fatalf("NewOutcomeCompleted: %v", err)
	}

	assertInlineGBKExecResult(t, h, completed)
	assertFoldedGBKSpillAndReadArtifactLoop(t, ctx, h, completed)
	assertGBKExpansionWindowLocalSpill(t, ctx, h, completed)
	assertMixedUTF8TruncatedAndGBKLocalArtifact(t, ctx, h, completed)
	assertTruncatedGBKCaptureBoundarySafety(t, h, completed)
	assertBinaryAndRemoteSpillDefenseInDepth(t, h, completed)
}

func assertInlineGBKExecResult(t *testing.T, h *p2ToolHarness, completed execution.ExecutionOutcome) {
	t.Helper()
	outBuf := toolutil.NewExecCaptureBuffer(toolutil.MaxLocalArtifactBytes)
	errBuf := toolutil.NewExecCaptureBuffer(toolutil.MaxLocalArtifactBytes)
	winOut := append([]byte("Microsoft Windows ["), 0xB0, 0xE6, 0xB1, 0xBE)
	winOut = append(winOut, []byte(" 10.0]\r\n")...)
	_, _ = outBuf.Write(winOut)
	_, _ = errBuf.Write(sampleGBKErr())

	res, err := toolutil.FinalizeLocalOrTruncateResult(toolutil.LocalSpillFinalizeInput{
		NodeID: "win-11", Outcome: completed, Stdout: outBuf, Stderr: errBuf,
		MaxInline: toolutil.DefaultExecMaxInlineBytes, FoldEnabled: true,
		EffMode: toolutil.SpillModeLocalArtifact, ArtRoot: algebraic.Some(h.artRoot),
		ScopedFS: h.scopedFS, NextSeq: func() uint64 { return h.reg.artifactSeq.Add(1) },
	})
	if err != nil {
		t.Fatalf("FinalizeLocalOrTruncateResult(inline GBK): %v", err)
	}
	body := decodeToolResultMap(t, res)
	if body["stdout"] != "Microsoft Windows [版本 10.0]\r\n" || body["stdout_encoding"] != "gb18030" {
		t.Fatalf("内联 GBK stdout 解码失配: %+v", body)
	}
	if body["stderr"] != "中文错误" || body["stderr_encoding"] != "gb18030" {
		t.Fatalf("内联 GBK stderr 解码失配: %+v", body)
	}
	if _, hasLossy := body["stdout_lossy"]; hasLossy {
		t.Fatalf("无损 GBK stdout 不应置位 stdout_lossy: %+v", body)
	}
}

func assertFoldedGBKSpillAndReadArtifactLoop(t *testing.T, ctx context.Context, h *p2ToolHarness, completed execution.ExecutionOutcome) {
	t.Helper()
	outBuf := toolutil.NewExecCaptureBuffer(toolutil.MaxLocalArtifactBytes)
	errBuf := toolutil.NewExecCaptureBuffer(toolutil.MaxLocalArtifactBytes)
	gbLine := sampleGBKLine()
	for range 400 {
		_, _ = outBuf.Write(gbLine)
	}
	res, err := toolutil.FinalizeLocalOrTruncateResult(toolutil.LocalSpillFinalizeInput{
		NodeID: "win-11", Outcome: completed, Stdout: outBuf, Stderr: errBuf,
		MaxInline: 2048, FoldEnabled: true,
		EffMode: toolutil.SpillModeLocalArtifact, ArtRoot: algebraic.Some(h.artRoot),
		ScopedFS: h.scopedFS, NextSeq: func() uint64 { return h.reg.artifactSeq.Add(1) },
	})
	if err != nil {
		t.Fatalf("FinalizeLocalOrTruncateResult(folded GBK): %v", err)
	}
	body := decodeToolResultMap(t, res)
	stdoutStr, _ := body["stdout"].(string)
	artID, _ := body["artifact_id"].(string)
	if body["folded"] != true || body["stdout_encoding"] != "gb18030" || artID == "" {
		t.Fatalf("折叠 GBK 响应元数据失配: %+v", body)
	}
	if len(stdoutStr) > 2048 || !utf8.ValidString(stdoutStr) || strings.ContainsRune(stdoutStr, utf8.RuneError) || !strings.Contains(stdoutStr, "版本测试") {
		t.Fatalf("折叠后 GBK 预览超限或发生字符撕裂: len=%d text=%q", len(stdoutStr), stdoutStr)
	}

	rawArgs := jsontext.Value(`{"action":"read_artifact","artifact_id":"` + artID + `","start_line":2,"end_line":3,"line_numbers":true}`)
	readRes, code, err := h.reg.CallTool(ctx, protocol.ToolNameTerminalExec, rawArgs, nil)
	if err != nil || code != 0 || readRes.IsError {
		t.Fatalf("CallTool(read_artifact) 失败: code=%d err=%v res=%+v", code, err, readRes)
	}
	readBody := decodeToolResultMap(t, readRes)
	if readBody["artifact_id"] != artID || readBody["content"] != "2: 版本测试\n3: 版本测试" ||
		readBody["truncated"] != true || int(readBody["total_lines"].(float64)) != 400 {
		t.Fatalf("read_artifact 回读 UTF-8 落盘产物结果失配: %+v", readBody)
	}
	if _, hasEnc := readBody["encoding"]; hasEnc {
		t.Fatalf("UTF-8 落盘产物回读不应标注 encoding: %+v", readBody)
	}
	assertLegacyTruncatedGBKArtifactRead(t, ctx, h)
}

func assertLegacyTruncatedGBKArtifactRead(t *testing.T, ctx context.Context, h *p2ToolHarness) {
	t.Helper()
	legDest, _ := pathalg.ParseLocalRootedDest("exec-legacy_gbk.log")
	legRaw := append(sampleGBKLine(), sampleGBKErr()[:7]...)
	if err := h.scopedFS.WithRoot(h.artRoot, func(root ports.RootHandle) error {
		return root.AtomicReplace(legDest, 0o600, func(w io.Writer) error {
			_, wErr := w.Write(legRaw)
			return wErr
		})
	}); err != nil {
		t.Fatalf("写入历史 GBK 产物失败: %v", err)
	}
	legRes, code, err := h.reg.CallTool(ctx, protocol.ToolNameTerminalExec, jsontext.Value(`{"action":"read_artifact","artifact_id":"legacy_gbk"}`), nil)
	if err != nil || code != 0 || legRes.IsError {
		t.Fatalf("CallTool(read_artifact legacy_gbk) 失败: code=%d err=%v", code, err)
	}
	legBody := decodeToolResultMap(t, legRes)
	if legBody["encoding"] != "gb18030" || legBody["content"] != "版本测试\n中文错" {
		t.Fatalf("历史截断 GBK 产物回读失配: %+v", legBody)
	}
}

func assertGBKExpansionWindowLocalSpill(t *testing.T, ctx context.Context, h *p2ToolHarness, completed execution.ExecutionOutcome) {
	t.Helper()
	outBuf := toolutil.NewExecCaptureBuffer(toolutil.MaxLocalArtifactBytes)
	errBuf := toolutil.NewExecCaptureBuffer(toolutil.MaxLocalArtifactBytes)
	_, _ = outBuf.Write(bytes.Repeat([]byte{0xD6, 0xD0}, 800))
	res, err := toolutil.FinalizeLocalOrTruncateResult(toolutil.LocalSpillFinalizeInput{
		NodeID: "win-11", Outcome: completed, Stdout: outBuf, Stderr: errBuf,
		MaxInline: 2048, FoldEnabled: true,
		EffMode: toolutil.SpillModeLocalArtifact, ArtRoot: algebraic.Some(h.artRoot),
		ScopedFS: h.scopedFS, NextSeq: func() uint64 { return h.reg.artifactSeq.Add(1) },
	})
	if err != nil {
		t.Fatalf("FinalizeLocalOrTruncateResult(GBK expansion window): %v", err)
	}
	body := decodeToolResultMap(t, res)
	artID, _ := body["artifact_id"].(string)
	if body["folded"] != true || body["stdout_encoding"] != "gb18030" || artID == "" || len(body["stdout"].(string)) > 2048 {
		t.Fatalf("GBK 膨胀窗口 local_artifact 响应失配: %+v", body)
	}
	readRes, _, err := h.reg.CallTool(ctx, protocol.ToolNameTerminalExec, jsontext.Value(`{"action":"read_artifact","artifact_id":"`+artID+`"}`), nil)
	if err != nil || readRes.IsError {
		t.Fatalf("回读 GBK 膨胀产物失败: err=%v", err)
	}
	if decodeToolResultMap(t, readRes)["content"] != strings.Repeat("中", 800) {
		t.Fatalf("GBK 膨胀产物回读内容失配")
	}
}

func assertMixedUTF8TruncatedAndGBKLocalArtifact(t *testing.T, ctx context.Context, h *p2ToolHarness, completed execution.ExecutionOutcome) {
	t.Helper()
	outBuf := toolutil.NewExecCaptureBuffer(1024)
	errBuf := toolutil.NewExecCaptureBuffer(1024)
	_, _ = outBuf.Write(bytes.Repeat([]byte("你好世界\n"), 200))
	_, _ = errBuf.Write(sampleGBKErr())
	res, err := toolutil.FinalizeLocalOrTruncateResult(toolutil.LocalSpillFinalizeInput{
		NodeID: "win-mixed", Outcome: completed, Stdout: outBuf, Stderr: errBuf,
		MaxInline: 1024, FoldEnabled: true,
		EffMode: toolutil.SpillModeLocalArtifact, ArtRoot: algebraic.Some(h.artRoot),
		ScopedFS: h.scopedFS, NextSeq: func() uint64 { return h.reg.artifactSeq.Add(1) },
	})
	if err != nil {
		t.Fatalf("FinalizeLocalOrTruncateResult(mixed UTF-8 + GBK): %v", err)
	}
	body := decodeToolResultMap(t, res)
	artID, _ := body["artifact_id"].(string)
	if _, hasOutEnc := body["stdout_encoding"]; hasOutEnc || body["stderr_encoding"] != "gb18030" || artID == "" {
		t.Fatalf("混编流响应元信息失配: %+v", body)
	}
	readRes, _, err := h.reg.CallTool(ctx, protocol.ToolNameTerminalExec, jsontext.Value(`{"action":"read_artifact","artifact_id":"`+artID+`"}`), nil)
	if err != nil || readRes.IsError {
		t.Fatalf("回读混编产物失败: err=%v", err)
	}
	rb := decodeToolResultMap(t, readRes)
	content := rb["content"].(string)
	if !strings.Contains(content, "你好世界\n") || !strings.Contains(content, "--- stderr ---\n中文错误") || strings.ContainsRune(content, utf8.RuneError) {
		t.Fatalf("混编产物回读损坏: %q", content)
	}
	if _, hasLossy := rb["lossy"]; hasLossy {
		t.Fatalf("混编产物不应退化为 lossy: %+v", rb)
	}
}

func assertTruncatedGBKCaptureBoundarySafety(t *testing.T, h *p2ToolHarness, completed execution.ExecutionOutcome) {
	t.Helper()
	capOut := toolutil.NewExecCaptureBuffer(1025)
	capErr := toolutil.NewExecCaptureBuffer(1025)
	_, _ = capOut.Write(bytes.Repeat(sampleGBKLine(), 600))
	res, err := toolutil.FinalizeLocalOrTruncateResult(toolutil.LocalSpillFinalizeInput{
		NodeID: "win-11", Outcome: completed, Stdout: capOut, Stderr: capErr,
		MaxInline: 2048, FoldEnabled: true, EffMode: toolutil.SpillModeTruncateOnly,
	})
	if err != nil {
		t.Fatalf("FinalizeLocalOrTruncateResult(truncated GBK): %v", err)
	}
	body := decodeToolResultMap(t, res)
	outStr, _ := body["stdout"].(string)
	if body["stdout_encoding"] != "gb18030" || !utf8.ValidString(outStr) || strings.ContainsRune(outStr, utf8.RuneError) || !strings.Contains(outStr, "[output folded]") {
		t.Fatalf("超上限截断 GBK 折叠结果异常: %+v", body)
	}
}

func assertBinaryAndRemoteSpillDefenseInDepth(t *testing.T, h *p2ToolHarness, completed execution.ExecutionOutcome) {
	t.Helper()
	outBuf := toolutil.NewExecCaptureBuffer(4096)
	errBuf := toolutil.NewExecCaptureBuffer(4096)
	_, _ = outBuf.Write([]byte{0x00, 0xFF, 0xFE, 'o', 'k'})
	resLocal, err := toolutil.FinalizeLocalOrTruncateResult(toolutil.LocalSpillFinalizeInput{
		NodeID: "n1", Outcome: completed, Stdout: outBuf, Stderr: errBuf,
		MaxInline: 2048, FoldEnabled: true, EffMode: toolutil.SpillModeTruncateOnly,
	})
	if err != nil {
		t.Fatalf("FinalizeLocalOrTruncateResult(binary): %v", err)
	}
	locBody := decodeToolResultMap(t, resLocal)
	if locBody["stdout_lossy"] != true {
		t.Fatalf("二进制 stdout 期望 stdout_lossy=true，实际=%+v", locBody)
	}
	if _, hasEnc := locBody["stdout_encoding"]; hasEnc {
		t.Fatalf("二进制 stdout 不应误标 stdout_encoding: %+v", locBody)
	}

	bigOut := toolutil.NewExecCaptureBuffer(4096)
	_, _ = bigOut.Write(bytes.Repeat([]byte{0xD6, 0xD0}, 800))
	resRem, err := toolutil.FinalizeRemoteSpillResult("n1", ucsess.ExecSpillResult{
		Outcome: completed,
		Spill:   ucsess.RemoteSpillResult{ArtifactID: "should-omit", Spilled: false},
	}, bigOut, errBuf, 2048)
	if err != nil {
		t.Fatalf("FinalizeRemoteSpillResult(defense-in-depth): %v", err)
	}
	remBody := decodeToolResultMap(t, resRem)
	if remBody["folded"] != true || remBody["spill_mode"] != toolutil.SpillModeTruncateOnly {
		t.Fatalf("未落盘且无错误折叠必须降级 spill_mode=truncate_only，实际=%+v", remBody)
	}
	if _, hasID := remBody["artifact_id"]; hasID {
		t.Fatalf("未落盘且无错误不得暴露 artifact_id: %+v", remBody)
	}
}

func TestFoldBudgets_TruncatedSmallAndTwoStreamInvariants(t *testing.T) {
	defer goleak.VerifyNone(t)

	outSmall := toolutil.NewExecCaptureBuffer(10)
	errLarge := toolutil.NewExecCaptureBuffer(4096)
	_, _ = outSmall.Write([]byte("123456789012"))
	_, _ = errLarge.Write(bytes.Repeat([]byte("E"), 1012))
	outP, errP := toolutil.FoldCapturePair(outSmall, errLarge, 1024)
	if len(outP)+len(errP) > 1024 || !strings.Contains(outP, "[output folded]") {
		t.Fatalf("截断小流+完整大流违反 maxInline=1024: out=%d err=%d outP=%q", len(outP), len(errP), outP)
	}

	tinyOut, tinyErr := toolutil.FoldPreviewPair(bytes.Repeat([]byte("A"), 100), bytes.Repeat([]byte("B"), 100), 30)
	if !strings.Contains(tinyOut, "[output folded]") || !strings.Contains(tinyErr, "[output folded]") {
		t.Fatalf("双非空极小 maxInline 期望双侧安全折叠: out=%q err=%q", tinyOut, tinyErr)
	}

	for _, maxInline := range []uint64{1024, 2048, 16384} {
		cOut := toolutil.NewExecCaptureBuffer(1024)
		cErr := toolutil.NewExecCaptureBuffer(4096)
		_, _ = cOut.Write(bytes.Repeat([]byte("中文输出行\n"), 200))
		_, _ = cErr.Write(bytes.Repeat([]byte("错误日志行\n"), 200))
		pOut, pErr := toolutil.FoldCapturePair(cOut, cErr, maxInline)
		if uint64(len(pOut)+len(pErr)) > maxInline || !utf8.ValidString(pOut) || !utf8.ValidString(pErr) {
			t.Fatalf("maxInline=%d 折叠违例: out=%d err=%d valid=(%v,%v)", maxInline, len(pOut), len(pErr), utf8.ValidString(pOut), utf8.ValidString(pErr))
		}
	}
}

func TestReadArtifact_CallToolSecurityGuardsAndSchema(t *testing.T) {
	defer goleak.VerifyNone(t)
	assertReadArtifactSecurityGuards(t)
	assertTerminalExecReadArtifactSchema(t)
}

func assertReadArtifactSecurityGuards(t *testing.T) {
	t.Helper()
	ctx := context.Background()

	h := newP2ToolHarness(t, true)
	badCalls := []string{
		`{"action":"read_artifact","artifact_id":"../secret"}`,
		`{"action":"read_artifact","artifact_id":"abc123","max_bytes":0}`,
		`{"action":"read_artifact","artifact_id":"abc123","max_bytes":-1}`,
		`{"action":"read_artifact","artifact_id":"abc123","max_bytes":8388609}`,
	}
	for _, payload := range badCalls {
		errRes, code, err := h.reg.CallTool(ctx, protocol.ToolNameTerminalExec, jsontext.Value(payload), nil)
		if !errors.Is(err, protocol.ErrInvalidParams) || code != protocol.CodeInvalidParams || !errRes.IsError {
			t.Fatalf("非法入参 %s 期望 ErrInvalidParams，实际 code=%d err=%v", payload, code, err)
		}
	}

	hNoArt := newP2ToolHarness(t, false)
	errRes2, code2, err := hNoArt.reg.CallTool(ctx, protocol.ToolNameTerminalExec, jsontext.Value(`{"action":"read_artifact","artifact_id":"abc123"}`), nil)
	var errBody2 protocol.ToolErrorPayload
	if !errors.Is(err, protocol.ErrSandboxNotConfigured) || code2 != protocol.CodeInvalidState || !errRes2.IsError ||
		jsonv2.Unmarshal(errRes2.StructuredContent, &errBody2) != nil ||
		errBody2.Code != "sandbox_unconfigured" || !strings.Contains(errBody2.Message, "ArtifactRoot") || strings.Contains(errBody2.Message, "--transfer-root") {
		t.Fatalf("缺省 ArtifactRoot 期望 ErrSandboxNotConfigured/sandbox_unconfigured(ArtifactRoot)，实际 code=%d body=%+v err=%v", code2, errBody2, err)
	}

	_ = h.scopedFS.EnsureRoot(h.artRoot, 0o700)
	linkDest, _ := pathalg.ParseLocalRootedDest("exec-link01.log")
	if err := h.scopedFS.WithRoot(h.artRoot, func(root ports.RootHandle) error {
		return root.CreateSymlink(linkDest, "other.log")
	}); err != nil {
		t.Fatalf("CreateSymlink: %v", err)
	}
	if _, code, err := h.reg.CallTool(
		ctx,
		protocol.ToolNameTerminalExec,
		jsontext.Value(`{"action":"read_artifact","artifact_id":"link01"}`),
		nil,
	); !errors.Is(err, ports.ErrSymlinkRejected) || code != protocol.CodeAuthorizationDenied {
		t.Fatalf("符号链接产物期望 ErrSymlinkRejected/CodeAuthorizationDenied，实际 code=%d err=%v", code, err)
	}

	if errRes, code, err := h.reg.CallTool(
		ctx,
		protocol.ToolNameTerminalExec,
		jsontext.Value(`{"action":"read_artifact","artifact_id":"abc123","risk":"moderate"}`),
		nil,
	); !errors.Is(err, gate.ErrApprovalRequired) || code != protocol.CodeApprovalRequired || !errRes.IsError {
		t.Fatalf("risk=moderate 无审批通道期望 ErrApprovalRequired/CodeApprovalRequired，实际 code=%d err=%v", code, err)
	}
}

func findToolSchema(t *testing.T, name string) (protocol.ToolDescriptor, map[string]any) {
	t.Helper()
	defs, err := protocol.ToolDescriptors()
	if err != nil {
		t.Fatalf("ToolDescriptors: %v", err)
	}
	for _, d := range defs {
		if d.Name == name {
			var schema map[string]any
			if err := jsonv2.Unmarshal(d.InputSchema, &schema); err != nil {
				t.Fatalf("Unmarshal %s schema: %v", name, err)
			}
			return d, schema
		}
	}
	t.Fatalf("tool descriptor %q not found", name)
	return protocol.ToolDescriptor{}, nil
}

func assertTerminalExecReadArtifactSchema(t *testing.T) {
	t.Helper()
	execDesc, execSchema := findToolSchema(t, protocol.ToolNameTerminalExec)
	if !strings.Contains(strings.ToLower(execDesc.Description), "artifact") {
		t.Fatalf("terminal_exec 描述缺少 artifact 说明: %q", execDesc.Description)
	}
	props, _ := execSchema["properties"].(map[string]any)
	actProp, _ := props["action"].(map[string]any)
	rawEnum, _ := actProp["enum"].([]any)
	actions := make([]string, 0, len(rawEnum))
	for _, v := range rawEnum {
		if s, ok := v.(string); ok {
			actions = append(actions, s)
		}
	}
	if !slices.Contains(actions, "read_artifact") {
		t.Fatalf("terminal_exec action.enum 缺少 read_artifact: %v", actions)
	}
	for _, prop := range []string{"artifact_id", "start_line", "end_line", "line_numbers", "max_bytes"} {
		if _, ok := props[prop]; !ok {
			t.Fatalf("terminal_exec schema 缺少属性 %q", prop)
		}
	}
	artProp, _ := props["artifact_id"].(map[string]any)
	if artProp["pattern"] != "^[A-Za-z0-9_-]{1,64}$" {
		t.Fatalf("artifact_id schema pattern 失配: %+v", artProp)
	}
}

func TestEncodeGUIExecResult_NonUTF8AndTruncatedSafety(t *testing.T) {
	defer goleak.VerifyNone(t)
	completed, err := execution.NewOutcomeCompleted(execution.NewExitCode(1), false)
	if err != nil {
		t.Fatalf("NewOutcomeCompleted: %v", err)
	}

	resUTF8Cut, err := wirecodec.EncodeGUIExecResult(
		ucobs.GUIActionScreenshot, completed, "", string([]byte("你好世界\n")[:10]),
		algebraic.FromStdDuration(0), algebraic.None[pathalg.LocalRootedDest](), algebraic.None[ucobs.ProcessedScreenshot](),
	)
	if err != nil {
		t.Fatalf("EncodeGUIExecResult(truncated UTF-8 stderr): %v", err)
	}
	bodyUTF8 := decodeToolResultMap(t, resUTF8Cut)
	if bodyUTF8["stderr"] != "你好世" {
		t.Fatalf("gui exec 偶数截断 UTF-8 stderr 恢复失配: %+v", bodyUTF8)
	}
	if _, hasEnc := bodyUTF8["stderr_encoding"]; hasEnc {
		t.Fatalf("截断 UTF-8 stderr 不应误标 stderr_encoding: %+v", bodyUTF8)
	}

	resGB, err := wirecodec.EncodeGUIExecResult(
		ucobs.GUIActionScreenshot, completed, "", string(sampleGBKErr()[:7]),
		algebraic.FromStdDuration(0), algebraic.None[pathalg.LocalRootedDest](), algebraic.None[ucobs.ProcessedScreenshot](),
	)
	if err != nil {
		t.Fatalf("EncodeGUIExecResult(truncated GBK stderr): %v", err)
	}
	bodyGB := decodeToolResultMap(t, resGB)
	if bodyGB["stderr"] != "中文错" || bodyGB["stderr_encoding"] != "gb18030" {
		t.Fatalf("gui exec 奇数截断 GBK stderr 解码失配: %+v", bodyGB)
	}

	resBin, err := wirecodec.EncodeGUIExecResult(
		ucobs.GUIActionScreenshot, completed, "", string([]byte{0x00, 0xFF, 0xFE}),
		algebraic.FromStdDuration(0), algebraic.None[pathalg.LocalRootedDest](), algebraic.None[ucobs.ProcessedScreenshot](),
	)
	if err != nil {
		t.Fatalf("EncodeGUIExecResult(binary stderr): %v", err)
	}
	bodyBin := decodeToolResultMap(t, resBin)
	if bodyBin["stderr_lossy"] != true {
		t.Fatalf("gui exec 二进制 stderr 期望 stderr_lossy=true，实际=%+v", bodyBin)
	}
}
