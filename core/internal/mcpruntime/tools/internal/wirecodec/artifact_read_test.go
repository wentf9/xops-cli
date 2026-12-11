package wirecodec_test

import (
	"bytes"
	"context"
	jsonv2 "encoding/json/v2"
	"errors"
	"io"
	"strings"
	"testing"
	"unicode/utf8"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime/protocol"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime/tools/internal/wirecodec"
	"github.com/wentf9/xops-cli/core/internal/sim"
	"github.com/wentf9/xops-cli/core/ports"
)

type artifactTestHarness struct {
	clk        *sim.SimClock
	auditClust *sim.SimAuditCluster
	auditSink  *sim.SimAuditSink
	scopedFS   *sim.SimScopedRootFS
	artRoot    pathalg.LocalDir
	gate       *gate.Gate
}

func newArtifactHarness(t *testing.T, threshold security.RiskLevel) *artifactTestHarness {
	t.Helper()
	clk := sim.NewSimClock(sim.DefaultBaseTime())
	rng := sim.NewSeededRand(20261204)
	auditClust := sim.NewSimAuditCluster()
	auditSink, err := auditClust.NewSinkFromEntropy(rng.Fork())
	if err != nil {
		t.Fatalf("NewSinkFromEntropy: %v", err)
	}
	pol, err := gate.NewGuardrailPolicy(gate.GuardrailPolicySpec{
		ApprovalThreshold: threshold,
	})
	if err != nil {
		t.Fatalf("NewGuardrailPolicy: %v", err)
	}
	g, err := gate.NewGate(gate.GateConfig{
		Profile:   gate.PolicyProfileStrictAgent,
		Policy:    pol,
		AuditSink: auditSink,
		Clock:     clk,
		Entropy:   rng.Fork(),
	})
	if err != nil {
		t.Fatalf("NewGate: %v", err)
	}
	scopedFS := sim.NewSimScopedRootFS(clk)
	artRoot, err := pathalg.ParseLocalDir("/mcp-artifacts")
	if err != nil {
		t.Fatalf("ParseLocalDir: %v", err)
	}
	if err := scopedFS.EnsureRoot(artRoot, 0o700); err != nil {
		t.Fatalf("EnsureRoot: %v", err)
	}
	t.Cleanup(func() { _ = auditSink.Close() })
	return &artifactTestHarness{
		clk: clk, auditClust: auditClust, auditSink: auditSink,
		scopedFS: scopedFS, artRoot: artRoot, gate: g,
	}
}

func (h *artifactTestHarness) writeArtifact(t *testing.T, id string, data []byte) {
	t.Helper()
	dest, err := pathalg.ParseLocalRootedDest("exec-" + id + ".log")
	if err != nil {
		t.Fatalf("ParseLocalRootedDest: %v", err)
	}
	if err := h.scopedFS.WithRoot(h.artRoot, func(root ports.RootHandle) error {
		return root.AtomicReplace(dest, 0o600, func(w io.Writer) error {
			_, wErr := w.Write(data)
			return wErr
		})
	}); err != nil {
		t.Fatalf("AtomicReplace(%s): %v", id, err)
	}
}

func decodeResultMap(t *testing.T, res protocol.CallToolResult) map[string]any {
	t.Helper()
	if res.IsError || len(res.Content) == 0 {
		t.Fatalf("期望成功工具结果，实际=%+v", res)
	}
	var out map[string]any
	if err := jsonv2.Unmarshal([]byte(res.Content[0].Text), &out); err != nil {
		t.Fatalf("Unmarshal result: %v", err)
	}
	return out
}

func TestIsSafeArtifactID(t *testing.T) {
	defer goleak.VerifyNone(t)

	for _, okID := range []string{"a", "deadbeef01234567", "A_Z-09", strings.Repeat("x", 64)} {
		if !wirecodec.IsSafeArtifactID(okID) {
			t.Fatalf("合法 artifact_id %q 应返回 true", okID)
		}
	}
	for _, badID := range []string{
		"", "..", "../secret", "a/b", `a\b`, "exec-1.log", "id with space", "id\n",
		"中文id", strings.Repeat("x", 65),
	} {
		if wirecodec.IsSafeArtifactID(badID) {
			t.Fatalf("非法 artifact_id %q 必须返回 false", badID)
		}
	}
}

func TestReadLocalExecArtifact_UTF8GB18030BinaryAndLineSlicing(t *testing.T) {
	defer goleak.VerifyNone(t)
	h := newArtifactHarness(t, security.RiskModerate)
	assertArtifactUTF8AndGBKReads(t, h)
	assertArtifactTruncatedUTF8BinaryAndAudit(t, h)
}

func assertArtifactUTF8AndGBKReads(t *testing.T, h *artifactTestHarness) {
	t.Helper()
	ctx := context.Background()
	h.writeArtifact(t, "utf8_01", []byte("line1\nline2\nline3\nline4\n"))
	res, err := wirecodec.ReadLocalExecArtifact(ctx, wirecodec.ReadLocalExecArtifactInput{
		Gate: h.gate, ScopedFS: h.scopedFS, ArtifactRoot: algebraic.Some(h.artRoot),
		ArtifactID: "utf8_01", StartLine: algebraic.Some(2), EndLine: algebraic.Some(3), LineNumbers: true,
	})
	if err != nil {
		t.Fatalf("ReadLocalExecArtifact(utf8_01): %v", err)
	}
	body := decodeResultMap(t, res)
	if body["artifact_id"] != "utf8_01" || body["artifact_path"] != "exec-utf8_01.log" ||
		body["content"] != "2: line2\n3: line3" || body["truncated"] != true ||
		int(body["total_lines"].(float64)) != 4 || int(body["returned_start_line"].(float64)) != 2 ||
		int(body["returned_end_line"].(float64)) != 3 {
		t.Fatalf("UTF-8 产物切片响应失配: %+v", body)
	}
	if _, hasEnc := body["encoding"]; hasEnc {
		t.Fatalf("合法 UTF-8 产物不应输出 encoding 字段: %+v", body)
	}
	if _, hasLossy := body["lossy"]; hasLossy {
		t.Fatalf("合法 UTF-8 产物不应输出 lossy 字段: %+v", body)
	}

	gbFull := mustEncodeGB18030(t, "第一行：Windows版本\r\n第二行：执行成功")
	h.writeArtifact(t, "gbk-02", gbFull[:len(gbFull)-1])
	resGB, err := wirecodec.ReadLocalExecArtifact(ctx, wirecodec.ReadLocalExecArtifactInput{
		Gate: h.gate, ScopedFS: h.scopedFS, ArtifactRoot: algebraic.Some(h.artRoot),
		ArtifactID: "gbk-02", StartLine: algebraic.Some(2), EndLine: algebraic.Some(2),
	})
	if err != nil {
		t.Fatalf("ReadLocalExecArtifact(gbk-02): %v", err)
	}
	bodyGB := decodeResultMap(t, resGB)
	if bodyGB["content"] != "第二行：执行成" || bodyGB["encoding"] != wirecodec.EncodingGB18030 {
		t.Fatalf("GB18030 截断产物解码失配: %+v", bodyGB)
	}
}

func assertArtifactTruncatedUTF8BinaryAndAudit(t *testing.T, h *artifactTestHarness) {
	t.Helper()
	ctx := context.Background()
	h.writeArtifact(t, "utf8-cut-03", bytes.Repeat([]byte("你好世界\n"), 100)[:1024])
	resUTF8Cut, err := wirecodec.ReadLocalExecArtifact(ctx, wirecodec.ReadLocalExecArtifactInput{
		Gate: h.gate, ScopedFS: h.scopedFS, ArtifactRoot: algebraic.Some(h.artRoot), ArtifactID: "utf8-cut-03",
	})
	if err != nil {
		t.Fatalf("ReadLocalExecArtifact(utf8-cut-03): %v", err)
	}
	bodyCut := decodeResultMap(t, resUTF8Cut)
	if _, hasEnc := bodyCut["encoding"]; hasEnc || !strings.Contains(bodyCut["content"].(string), "你好世界\n") {
		t.Fatalf("偶数截断 UTF-8 产物不应误判 GB18030: %+v", bodyCut)
	}

	h.writeArtifact(t, "bin_04", []byte{0x00, 0xFF, 0xFE, 'A'})
	resBin, err := wirecodec.ReadLocalExecArtifact(ctx, wirecodec.ReadLocalExecArtifactInput{
		Gate: h.gate, ScopedFS: h.scopedFS, ArtifactRoot: algebraic.Some(h.artRoot), ArtifactID: "bin_04",
	})
	if err != nil {
		t.Fatalf("ReadLocalExecArtifact(bin_04): %v", err)
	}
	bodyBin := decodeResultMap(t, resBin)
	if bodyBin["lossy"] != true {
		t.Fatalf("二进制产物期望 lossy=true，实际=%+v", bodyBin)
	}
	if _, hasEnc := bodyBin["encoding"]; hasEnc {
		t.Fatalf("二进制产物不应误标 encoding: %+v", bodyBin)
	}

	entries := h.auditClust.Entries()
	if len(entries) < 4 {
		t.Fatalf("期望至少 4 条审计记录，实际=%d", len(entries))
	}
	b := entries[0].Binding()
	if b.Tool() != protocol.ToolNameTerminalExec || b.Action() != "read_artifact" ||
		b.Capability() != security.CapabilityKindOf[security.CapInspect]() {
		t.Fatalf("审计绑定失配: tool=%q action=%q cap=%v", b.Tool(), b.Action(), b.Capability())
	}
}

func TestReadLocalExecArtifact_SecurityBoundsAndGateApproval(t *testing.T) {
	defer goleak.VerifyNone(t)
	h := newArtifactHarness(t, security.RiskModerate)
	assertArtifactInvalidIDAndSandboxGuards(t, h)
	assertArtifactMaxBytesAndApprovalFlow(t, h)
	assertArtifactHaltedGateFailClosed(t)
}

func assertArtifactInvalidIDAndSandboxGuards(t *testing.T, h *artifactTestHarness) {
	t.Helper()
	ctx := context.Background()
	for _, badID := range []string{"", "..", "../etc/passwd", "a/b", `a\b`, "bad.log"} {
		_, err := wirecodec.ReadLocalExecArtifact(ctx, wirecodec.ReadLocalExecArtifactInput{
			Gate: h.gate, ScopedFS: h.scopedFS, ArtifactRoot: algebraic.Some(h.artRoot), ArtifactID: badID,
		})
		if !errors.Is(err, protocol.ErrInvalidParams) {
			t.Fatalf("非法 artifact_id=%q 期望 ErrInvalidParams，实际=%v", badID, err)
		}
	}
	for _, tc := range []struct {
		name     string
		wantComp string
		in       wirecodec.ReadLocalExecArtifactInput
	}{
		{"missing_artifact_root", "ArtifactRoot", wirecodec.ReadLocalExecArtifactInput{
			Gate: h.gate, ScopedFS: h.scopedFS, ArtifactRoot: algebraic.None[pathalg.LocalDir](), ArtifactID: "valid01",
		}},
		{"nil_scoped_fs", "ScopedFS", wirecodec.ReadLocalExecArtifactInput{
			Gate: h.gate, ScopedFS: nil, ArtifactRoot: algebraic.Some(h.artRoot), ArtifactID: "valid01",
		}},
	} {
		_, err := wirecodec.ReadLocalExecArtifact(ctx, tc.in)
		code, payload := protocol.ClassifyError(err)
		if !errors.Is(err, protocol.ErrSandboxNotConfigured) || code != protocol.CodeInvalidState ||
			payload.Code != "sandbox_unconfigured" || !strings.Contains(payload.Message, tc.wantComp) || strings.Contains(payload.Message, "--transfer-root") {
			t.Fatalf("%s 期望 ErrSandboxNotConfigured/sandbox_unconfigured(%s)，实际 code=%d payload=%+v err=%v", tc.name, tc.wantComp, code, payload, err)
		}
	}
	linkDest, _ := pathalg.ParseLocalRootedDest("exec-symlink01.log")
	if err := h.scopedFS.WithRoot(h.artRoot, func(root ports.RootHandle) error {
		return root.CreateSymlink(linkDest, "other.log")
	}); err != nil {
		t.Fatalf("CreateSymlink: %v", err)
	}
	if _, err := wirecodec.ReadLocalExecArtifact(ctx, wirecodec.ReadLocalExecArtifactInput{
		Gate: h.gate, ScopedFS: h.scopedFS, ArtifactRoot: algebraic.Some(h.artRoot), ArtifactID: "symlink01",
	}); !errors.Is(err, ports.ErrSymlinkRejected) {
		t.Fatalf("符号链接产物必须拒绝 ErrSymlinkRejected，实际=%v", err)
	}
	if _, err := wirecodec.ReadLocalExecArtifact(ctx, wirecodec.ReadLocalExecArtifactInput{
		Gate: h.gate, ScopedFS: h.scopedFS, ArtifactRoot: algebraic.Some(h.artRoot), ArtifactID: "missing99",
	}); !errors.Is(err, ports.ErrNotFound) {
		t.Fatalf("缺失产物期望 ErrNotFound，实际=%v", err)
	}
}

func assertArtifactMaxBytesAndApprovalFlow(t *testing.T, h *artifactTestHarness) {
	t.Helper()
	ctx := context.Background()
	h.writeArtifact(t, "bounded01", []byte(strings.Repeat("A", 512)))

	for _, badMax := range []int64{0, -1, wirecodec.MaxArtifactReadMaxBytes + 1} {
		_, err := wirecodec.ReadLocalExecArtifact(ctx, wirecodec.ReadLocalExecArtifactInput{
			Gate: h.gate, ScopedFS: h.scopedFS, ArtifactRoot: algebraic.Some(h.artRoot),
			ArtifactID: "bounded01", MaxBytes: algebraic.Some(badMax),
		})
		if !errors.Is(err, protocol.ErrInvalidParams) {
			t.Fatalf("越界 max_bytes=%d 期望 ErrInvalidParams，实际=%v", badMax, err)
		}
	}

	capRes, err := wirecodec.ReadLocalExecArtifact(ctx, wirecodec.ReadLocalExecArtifactInput{
		Gate: h.gate, ScopedFS: h.scopedFS, ArtifactRoot: algebraic.Some(h.artRoot),
		ArtifactID: "bounded01", MaxBytes: algebraic.Some(int64(128)),
	})
	if err != nil {
		t.Fatalf("ReadLocalExecArtifact(max_bytes=128): %v", err)
	}
	capBody := decodeResultMap(t, capRes)
	if len(capBody["content"].(string)) != 128 || capBody["truncated"] != true || int(capBody["total_bytes"].(float64)) != 512 {
		t.Fatalf("响应预算裁剪失配: %+v", capBody)
	}

	_, err = wirecodec.ReadLocalExecArtifact(ctx, wirecodec.ReadLocalExecArtifactInput{
		Gate: h.gate, ScopedFS: h.scopedFS, ArtifactRoot: algebraic.Some(h.artRoot),
		ArtifactID: "bounded01", Risk: algebraic.Some(security.RiskModerate),
		Approver: ports.DeniedApprovalPort(),
	})
	if !errors.Is(err, gate.ErrApprovalRequired) {
		t.Fatalf("抬升 RiskModerate 无审批通道期望 ErrApprovalRequired，实际=%v", err)
	}
	denyPort := sim.NewSimApprovalPort(true, ports.ApprovalChannelMCPElicitation)
	denyPort.SetDecision(ports.ApprovalDecisionDenied)
	_, err = wirecodec.ReadLocalExecArtifact(ctx, wirecodec.ReadLocalExecArtifactInput{
		Gate: h.gate, ScopedFS: h.scopedFS, ArtifactRoot: algebraic.Some(h.artRoot),
		ArtifactID: "bounded01", Risk: algebraic.Some(security.RiskModerate),
		Approver: denyPort,
	})
	if !errors.Is(err, gate.ErrApprovalRejected) || denyPort.PromptCount() != 1 {
		t.Fatalf("拒绝审批期望 ErrApprovalRejected 且 PromptCount=1，实际 err=%v count=%d", err, denyPort.PromptCount())
	}
	allowPort := sim.NewSimApprovalPort(true, ports.ApprovalChannelMCPElicitation)
	allowPort.SetPolicy(ports.ApprovalDecisionApproved, "approved", nil, false)
	approvedRes, err := wirecodec.ReadLocalExecArtifact(ctx, wirecodec.ReadLocalExecArtifactInput{
		Gate: h.gate, ScopedFS: h.scopedFS, ArtifactRoot: algebraic.Some(h.artRoot),
		ArtifactID: "bounded01", Risk: algebraic.Some(security.RiskModerate),
		Approver: allowPort,
	})
	if err != nil || allowPort.PromptCount() != 1 || len(decodeResultMap(t, approvedRes)["content"].(string)) != 512 {
		t.Fatalf("审批后读取失配: err=%v count=%d", err, allowPort.PromptCount())
	}
}

func assertArtifactHaltedGateFailClosed(t *testing.T) {
	t.Helper()
	ctx := context.Background()
	h := newArtifactHarness(t, security.RiskDangerous)
	h.auditSink.SetBoundaryHook(func(b sim.AuditBoundary, _ security.OperationID) {
		if b == sim.AuditBoundaryAfterAuthorized {
			h.auditClust.SetENOSPC(true)
		}
	})
	binding, _ := security.NewOperationBinding(security.OperationBindingSpec{
		Capability: security.CapabilityKindOf[security.CapInspect](), Tool: "test", Action: "halt",
	})
	gReq, _ := gate.NewGateRequest[security.CapInspect](gate.GateRequestSpec[security.CapInspect]{
		Binding: binding, Risk: security.RiskSafe, ScopeSummary: "halt",
	})
	_ = gate.WithAuthorized[security.CapInspect](ctx, h.gate, gReq, func(context.Context, gate.Authorized[security.CapInspect]) error {
		return nil
	})
	h.auditSink.SetBoundaryHook(nil)
	h.auditClust.SetENOSPC(false)
	if !h.gate.IsHalted() {
		t.Fatalf("前置失配：期望 Gate 进入 Halted")
	}
	if _, err := wirecodec.ReadLocalExecArtifact(ctx, wirecodec.ReadLocalExecArtifactInput{
		Gate: h.gate, ScopedFS: h.scopedFS, ArtifactRoot: algebraic.Some(h.artRoot), ArtifactID: "does_not_exist",
	}); !errors.Is(err, gate.ErrGateHalted) {
		t.Fatalf("Halted Gate 须前置返回 ErrGateHalted（零 FS 探测），实际=%v", err)
	}
}

func TestReadLocalExecArtifact_LargeArtifactPaginationAndDiskCap(t *testing.T) {
	defer goleak.VerifyNone(t)
	h := newArtifactHarness(t, security.RiskModerate)
	assertLargeArtifactPagination(t, h)
	assertArtifactUTF8CapAndOversizeDiskGuard(t, h)
}

func assertLargeArtifactPagination(t *testing.T, h *artifactTestHarness) {
	t.Helper()
	ctx := context.Background()
	const totalLines = 150000
	largeData := bytes.Repeat([]byte(strings.Repeat("L", 63)+"\n"), totalLines)
	h.writeArtifact(t, "large9m", largeData)

	defRes, err := wirecodec.ReadLocalExecArtifact(ctx, wirecodec.ReadLocalExecArtifactInput{
		Gate: h.gate, ScopedFS: h.scopedFS, ArtifactRoot: algebraic.Some(h.artRoot), ArtifactID: "large9m",
	})
	if err != nil {
		t.Fatalf("9 MiB 产物默认 read_artifact 失败: %v", err)
	}
	defBody := decodeResultMap(t, defRes)
	defContent := defBody["content"].(string)
	wantEndLine := strings.Count(strings.TrimSuffix(defContent, "\n"), "\n") + 1
	if len(defContent) > wirecodec.DefaultArtifactReadMaxBytes || !utf8.ValidString(defContent) ||
		defBody["truncated"] != true || int(defBody["total_bytes"].(float64)) != len(largeData) ||
		int(defBody["total_lines"].(float64)) != totalLines || int(defBody["returned_end_line"].(float64)) != wantEndLine {
		t.Fatalf("9 MiB 默认读取失配: len=%d wantEnd=%d body=%+v", len(defContent), wantEndLine, defBody)
	}

	rangeRes, err := wirecodec.ReadLocalExecArtifact(ctx, wirecodec.ReadLocalExecArtifactInput{
		Gate: h.gate, ScopedFS: h.scopedFS, ArtifactRoot: algebraic.Some(h.artRoot), ArtifactID: "large9m",
		StartLine: algebraic.Some(1), EndLine: algebraic.Some(100000),
	})
	if err != nil || len(decodeResultMap(t, rangeRes)["content"].(string)) > wirecodec.DefaultArtifactReadMaxBytes {
		t.Fatalf("省略 max_bytes 大范围切片失配: err=%v", err)
	}

	tailRes, err := wirecodec.ReadLocalExecArtifact(ctx, wirecodec.ReadLocalExecArtifactInput{
		Gate: h.gate, ScopedFS: h.scopedFS, ArtifactRoot: algebraic.Some(h.artRoot), ArtifactID: "large9m",
		StartLine: algebraic.Some(totalLines - 9), EndLine: algebraic.Some(totalLines),
		LineNumbers: true, MaxBytes: algebraic.Some(int64(65536)),
	})
	if err != nil {
		t.Fatalf("9 MiB 尾段分页失败: %v", err)
	}
	tailBody := decodeResultMap(t, tailRes)
	if int(tailBody["returned_start_line"].(float64)) != totalLines-9 ||
		int(tailBody["returned_end_line"].(float64)) != totalLines || tailBody["truncated"] != true {
		t.Fatalf("尾段分页元信息失配: %+v", tailBody)
	}
}

func assertArtifactUTF8CapAndOversizeDiskGuard(t *testing.T, h *artifactTestHarness) {
	t.Helper()
	ctx := context.Background()
	h.writeArtifact(t, "cjk_cap", []byte("你好\n世界\n"))
	cjkRes, err := wirecodec.ReadLocalExecArtifact(ctx, wirecodec.ReadLocalExecArtifactInput{
		Gate: h.gate, ScopedFS: h.scopedFS, ArtifactRoot: algebraic.Some(h.artRoot),
		ArtifactID: "cjk_cap", MaxBytes: algebraic.Some(int64(4)),
	})
	if err != nil {
		t.Fatalf("cjk_cap(4B): %v", err)
	}
	cjkBody := decodeResultMap(t, cjkRes)
	if cjkBody["content"] != "你" || int(cjkBody["returned_start_line"].(float64)) != 1 ||
		int(cjkBody["returned_end_line"].(float64)) != 1 || cjkBody["truncated"] != true {
		t.Fatalf("cjk_cap(4B) 边界裁剪失配: %+v", cjkBody)
	}
	cjk1Res, err := wirecodec.ReadLocalExecArtifact(ctx, wirecodec.ReadLocalExecArtifactInput{
		Gate: h.gate, ScopedFS: h.scopedFS, ArtifactRoot: algebraic.Some(h.artRoot),
		ArtifactID: "cjk_cap", MaxBytes: algebraic.Some(int64(1)),
	})
	if err != nil {
		t.Fatalf("cjk_cap(1B): %v", err)
	}
	cjk1Body := decodeResultMap(t, cjk1Res)
	if cjk1Body["content"] != "" || int(cjk1Body["returned_start_line"].(float64)) != 0 ||
		int(cjk1Body["returned_end_line"].(float64)) != 0 || cjk1Body["truncated"] != true {
		t.Fatalf("cjk_cap(1B) 边界裁剪失配: %+v", cjk1Body)
	}

	h.writeArtifact(t, "oversize16m", bytes.Repeat([]byte("X"), wirecodec.MaxLocalArtifactBytes+1))
	if _, err := wirecodec.ReadLocalExecArtifact(ctx, wirecodec.ReadLocalExecArtifactInput{
		Gate: h.gate, ScopedFS: h.scopedFS, ArtifactRoot: algebraic.Some(h.artRoot), ArtifactID: "oversize16m",
	}); !errors.Is(err, ports.ErrLimitExceeded) {
		t.Fatalf("超 16 MiB 外部产物期望 ErrLimitExceeded，实际=%v", err)
	}
}
