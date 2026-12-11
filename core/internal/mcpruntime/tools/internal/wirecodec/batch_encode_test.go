package wirecodec

import (
	"bytes"
	"context"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"go.uber.org/goleak"
	"golang.org/x/text/encoding/simplifiedchinese"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime/protocol"
	"github.com/wentf9/xops-cli/core/internal/sim"
	ucauto "github.com/wentf9/xops-cli/core/internal/usecase/automation"
	"github.com/wentf9/xops-cli/core/ports"
)

func mustEncodeGB18030Internal(t *testing.T, s string) []byte {
	t.Helper()
	out, err := simplifiedchinese.GB18030.NewEncoder().Bytes([]byte(s))
	if err != nil {
		t.Fatalf("encode GB18030 %q: %v", s, err)
	}
	return out
}

func mustBatchNodeID(t *testing.T, raw string) inventory.NodeID {
	t.Helper()
	id, err := inventory.ParseNodeID(raw)
	if err != nil {
		t.Fatalf("ParseNodeID(%q): %v", raw, err)
	}
	return id
}

func decodeBatchBody(t *testing.T, res protocol.CallToolResult) map[string]any {
	t.Helper()
	var m map[string]any
	if err := jsonv2.Unmarshal([]byte(res.StructuredContent), &m); err != nil {
		t.Fatalf("Unmarshal StructuredContent: %v raw=%s", err, res.StructuredContent)
	}
	if len(res.Content) != 1 || res.Content[0].Text != string(res.StructuredContent) {
		t.Fatalf("Content 与 StructuredContent 失配: content=%+v", res.Content)
	}
	return m
}

func TestResolveBatchMaxInline(t *testing.T) {
	defer goleak.VerifyNone(t)
	v, err := ResolveBatchMaxInline(algebraic.None[uint64]())
	if err != nil || v != DefaultBatchMaxInlinePerNode {
		t.Fatalf("缺省期望 %d，实际 v=%d err=%v", DefaultBatchMaxInlinePerNode, v, err)
	}
	for _, okVal := range []uint64{MinBatchMaxInlinePerNode, 8192, MaxBatchMaxInlinePerNode} {
		got, gErr := ResolveBatchMaxInline(algebraic.Some(okVal))
		if gErr != nil || got != okVal {
			t.Fatalf("合法值 %d 意外失败: got=%d err=%v", okVal, got, gErr)
		}
	}
	for _, bad := range []uint64{0, 512, MinBatchMaxInlinePerNode - 1, MaxBatchMaxInlinePerNode + 1} {
		if _, bErr := ResolveBatchMaxInline(algebraic.Some(bad)); !errors.Is(bErr, protocol.ErrInvalidParams) {
			t.Fatalf("越界值 %d 期望 ErrInvalidParams，实际=%v", bad, bErr)
		}
	}
}

func TestEncodeBatchExecResult_ZeroAndPreRunErrors(t *testing.T) {
	defer goleak.VerifyNone(t)
	var zeroRep ucauto.BatchExecReport

	if _, _, err := EncodeBatchExecResult(zeroRep, 0, nil); !errors.Is(err, ucauto.ErrInvalidRequest) {
		t.Fatalf("零值报表且无错误期望 ErrInvalidRequest，实际=%v", err)
	}
	if _, code, err := EncodeBatchExecResult(zeroRep, 0, gate.ErrGateHalted); code != protocol.CodeGateHalted || !errors.Is(err, gate.ErrGateHalted) {
		t.Fatalf("ErrGateHalted 期望 CodeGateHalted，实际 code=%d err=%v", code, err)
	}
	if _, code, err := EncodeBatchExecResult(zeroRep, 0, ports.ErrAuditPostWrite); code != protocol.CodeGateHalted || !errors.Is(err, ports.ErrAuditPostWrite) {
		t.Fatalf("ErrAuditPostWrite 期望 CodeGateHalted，实际 code=%d err=%v", code, err)
	}
	for _, preErr := range []error{ucauto.ErrNoTargets, gate.ErrAuthorizationDenied, protocol.ErrInvalidParams, mustApprovalRequiredErr(t)} {
		if _, code, err := EncodeBatchExecResult(zeroRep, 0, preErr); code != 0 || !errors.Is(err, preErr) {
			t.Fatalf("前置错误 %v 期望原样透传(code=0)，实际 code=%d err=%v", preErr, code, err)
		}
	}
}

func mustApprovalRequiredErr(t *testing.T) error {
	t.Helper()
	clk := sim.NewSimClock(sim.DefaultBaseTime())
	rng := sim.NewSeededRand(202612041)
	sink, err := sim.NewSimAuditCluster().NewSinkFromEntropy(rng.Fork())
	if err != nil {
		t.Fatalf("NewSinkFromEntropy: %v", err)
	}
	t.Cleanup(func() { _ = sink.Close() })
	pol, err := gate.NewGuardrailPolicy(gate.GuardrailPolicySpec{
		ApprovalThreshold: security.RiskDangerous,
	})
	if err != nil {
		t.Fatalf("NewGuardrailPolicy: %v", err)
	}
	g, err := gate.NewGate(gate.GateConfig{
		Profile: gate.PolicyProfileStrictAgent, Policy: pol, AuditSink: sink, Clock: clk, Entropy: rng.Fork(),
	})
	if err != nil {
		t.Fatalf("NewGate: %v", err)
	}
	binding, err := security.NewOperationBinding(security.OperationBindingSpec{
		Capability: security.CapabilityKindOf[security.CapExecute](), Tool: "automation", Action: "batch_exec",
	})
	if err != nil {
		t.Fatalf("NewOperationBinding: %v", err)
	}
	gReq, err := gate.NewGateRequest[security.CapExecute](gate.GateRequestSpec[security.CapExecute]{
		Binding: binding, Risk: security.RiskDangerous, ScopeSummary: "batch approval test", Approver: ports.DeniedApprovalPort(),
	})
	if err != nil {
		t.Fatalf("NewGateRequest: %v", err)
	}
	authErr := gate.WithAuthorized[security.CapExecute](context.Background(), g, gReq, func(context.Context, gate.Authorized[security.CapExecute]) error {
		return nil
	})
	if !errors.Is(authErr, gate.ErrApprovalRequired) {
		t.Fatalf("期望真实 gate.ErrApprovalRequired，实际=%v", authErr)
	}
	return authErr
}

func TestEncodeBatchExecNodes_PrecedenceAndRichFields(t *testing.T) {
	defer goleak.VerifyNone(t)
	inputs, summary := buildSampleRichBatchInputs(t)
	assertBatchFailedPreservation(t, inputs, summary)
	assertBatchUncertainAndHaltPrecedence(t, inputs[:1])
	assertBatchSuccessCleanPayload(t, inputs[:1])
}

func buildSampleRichBatchInputs(t *testing.T) ([]batchNodeInput, batchReportSummary) {
	t.Helper()
	outOK, _ := execution.NewOutcomeCompleted(execution.NewExitCode(0), false)
	outFail, _ := execution.NewOutcomeCompleted(execution.NewExitCode(42), false)
	sigKill, _ := execution.NewExitSignal("KILL", false, "killed")
	outSig, _ := execution.NewOutcomeCompleted(sigKill, false)
	outNotStarted, _ := execution.NewOutcomeNotStarted(execution.StartPhaseDial, "dial_err", "connection refused")
	outFile, _ := pathalg.ParseLocalRootedDest("web-01.stdout.log")
	errFile, _ := pathalg.ParseLocalRootedDest("web-01.stderr.log")

	gbkOut := mustEncodeGB18030Internal(t, "版本测试\n")
	utf8Cut := []byte("中文输出")[:len("中文输出")-1]
	binErr := []byte{0x00, 0xFF, 'e', 'r', 'r'}

	inputs := []batchNodeInput{
		{
			nodeID: mustBatchNodeID(t, "n-ok"), outcome: outOK, stdout: gbkOut, stderr: nil,
			succeeded: true, duration: algebraic.FromStdDuration(25 * time.Millisecond),
			stdoutFile: algebraic.Some(outFile), stderrFile: algebraic.Some(errFile),
		},
		{
			nodeID: mustBatchNodeID(t, "n-fail"), outcome: outFail, stdout: utf8Cut, stderr: binErr,
			succeeded: false, truncated: true, duration: algebraic.FromStdDuration(10 * time.Millisecond),
			errMsg: "remote exit 42\x1b[31m",
		},
		{
			nodeID: mustBatchNodeID(t, "n-sig"), outcome: outSig,
			succeeded: false, duration: algebraic.FromStdDuration(5 * time.Millisecond),
		},
		{
			nodeID: mustBatchNodeID(t, "n-ns"), outcome: outNotStarted,
			succeeded: false, duration: algebraic.ZeroDuration(), errMsg: "dial failed",
		},
	}
	summary := batchReportSummary{
		succeededCount: 1, failedCount: 3, notStartedCount: 1,
		duration: algebraic.FromStdDuration(40 * time.Millisecond), valid: true,
	}
	return inputs, summary
}

func assertBatchFailedPreservation(t *testing.T, inputs []batchNodeInput, summary batchReportSummary) {
	t.Helper()
	resFail, codeFail, err := encodeBatchExecNodes(inputs, summary, 4096, ucauto.ErrBatchFailed)
	if err != nil || !resFail.IsError || codeFail != protocol.CodeInternalError {
		t.Fatalf("ErrBatchFailed 期望 IsError=true & err=nil，实际 isErr=%v code=%d err=%v", resFail.IsError, codeFail, err)
	}
	bodyFail := decodeBatchBody(t, resFail)
	if bodyFail["code"] != "batch_failed" || bodyFail["retryable"] != false {
		t.Fatalf("batch_failed 顶层字段失配: %+v", bodyFail)
	}
	if _, hasUnc := bodyFail["uncertain"]; hasUnc {
		t.Fatalf("普通 batch_failed 不应设置 uncertain 字段: %+v", bodyFail)
	}
	results, _ := bodyFail["results"].([]any)
	if len(results) != 4 {
		t.Fatalf("期望保留 4 个节点结果，实际=%d", len(results))
	}
	assertDecodedRichBatchNodes(t, results)
}

func assertBatchUncertainAndHaltPrecedence(t *testing.T, base []batchNodeInput) {
	t.Helper()
	outUnk, _ := execution.NewOutcomeUnknown(execution.ExecPhaseTransportLost, "eof", "connection dropped")
	unkInputs := append(append([]batchNodeInput(nil), base...), batchNodeInput{
		nodeID: mustBatchNodeID(t, "n-unk"), outcome: outUnk, stdout: []byte("halfway\n"),
		succeeded: false, duration: algebraic.FromStdDuration(15 * time.Millisecond), errMsg: "eof mid-flight",
	})
	unkSummary := batchReportSummary{
		succeededCount: 1, unknownCount: 1, hasUnknownOutcome: true,
		duration: algebraic.FromStdDuration(40 * time.Millisecond), valid: true,
	}
	resUnk, codeUnk, err := encodeBatchExecNodes(unkInputs, unkSummary, 4096, ucauto.ErrUncertainOutcome)
	if err != nil || !resUnk.IsError || codeUnk != protocol.CodeUncertainOutcome {
		t.Fatalf("ErrUncertainOutcome 编码失配: isErr=%v code=%d err=%v", resUnk.IsError, codeUnk, err)
	}
	bodyUnk := decodeBatchBody(t, resUnk)
	if bodyUnk["code"] != "uncertain_outcome" || bodyUnk["uncertain"] != true || bodyUnk["retryable"] != false {
		t.Fatalf("uncertain_outcome 顶层字段失配: %+v", bodyUnk)
	}
	unkList, _ := bodyUnk["results"].([]any)
	if len(unkList) != 2 || unkList[1].(map[string]any)["outcome_kind"] != "unknown" {
		t.Fatalf("uncertain_outcome 应明确定位 unknown 节点: %+v", unkList)
	}
	bothErr := fmt.Errorf("%w: %w", ucauto.ErrUncertainOutcome, gate.ErrGateHalted)
	if _, hCode, hErr := encodeBatchExecNodes(unkInputs, unkSummary, 4096, bothErr); hCode != protocol.CodeGateHalted || !errors.Is(hErr, gate.ErrGateHalted) {
		t.Fatalf("GateHalted 必须严格优先于 ErrUncertainOutcome: code=%d err=%v", hCode, hErr)
	}
}

func assertBatchSuccessCleanPayload(t *testing.T, okNodes []batchNodeInput) {
	t.Helper()
	okSummary := batchReportSummary{succeededCount: 1, duration: algebraic.FromStdDuration(25 * time.Millisecond), valid: true}
	resOK, codeOK, err := encodeBatchExecNodes(okNodes, okSummary, 4096, nil)
	if err != nil || resOK.IsError || codeOK != 0 {
		t.Fatalf("全成功编码失败: isErr=%v code=%d err=%v", resOK.IsError, codeOK, err)
	}
	bodyOK := decodeBatchBody(t, resOK)
	if _, hasCode := bodyOK["code"]; hasCode {
		t.Fatalf("成功响应不应包含 code 字段: %+v", bodyOK)
	}
	if int(bodyOK["succeeded_count"].(float64)) != 1 {
		t.Fatalf("succeeded_count 失配: %+v", bodyOK)
	}
}

func assertDecodedRichBatchNodes(t *testing.T, results []any) {
	t.Helper()
	n0 := results[0].(map[string]any)
	if n0["node_id"] != "n-ok" || n0["outcome_kind"] != "completed" || int(n0["exit_code"].(float64)) != 0 ||
		n0["succeeded"] != true || n0["truncated"] != false ||
		n0["stdout"] != "版本测试\n" || n0["stdout_encoding"] != EncodingGB18030 ||
		int(n0["stdout_bytes"].(float64)) != 9 || n0["stdout_file"] != "web-01.stdout.log" || n0["stderr_file"] != "web-01.stderr.log" {
		t.Fatalf("节点 n-ok 编码字段失配: %+v", n0)
	}
	n1 := results[1].(map[string]any)
	if n1["node_id"] != "n-fail" || int(n1["exit_code"].(float64)) != 42 || n1["succeeded"] != false ||
		n1["truncated"] != true || n1["stdout"] != "中文输" || n1["stderr_lossy"] != true ||
		!strings.Contains(fmt.Sprint(n1["error_message"]), "remote exit 42") {
		t.Fatalf("节点 n-fail 编码字段失配: %+v", n1)
	}
	if _, hasEnc := n1["stdout_encoding"]; hasEnc {
		t.Fatalf("截断合法 UTF-8 不应误标 stdout_encoding: %+v", n1)
	}
	n2 := results[2].(map[string]any)
	if _, hasEC := n2["exit_code"]; hasEC || n2["outcome_kind"] != "completed" {
		t.Fatalf("ExitSignal 不应输出 exit_code: %+v", n2)
	}
	n3 := results[3].(map[string]any)
	if _, hasEC := n3["exit_code"]; hasEC || n3["outcome_kind"] != "not_started" {
		t.Fatalf("OutcomeNotStarted 不应输出 exit_code: %+v", n3)
	}
}

func TestEncodeBatchExecNodes_AggregateBudgetAndNoStarvation(t *testing.T) {
	defer goleak.VerifyNone(t)
	outOK, _ := execution.NewOutcomeCompleted(execution.NewExitCode(0), false)
	outFail, _ := execution.NewOutcomeCompleted(execution.NewExitCode(1), false)

	noisyPayload := bytes.Repeat([]byte("中文正常输出行1234567890\n"), 600)
	const totalNodes = 64
	inputs := make([]batchNodeInput, totalNodes)
	for i := range totalNodes - 1 {
		inputs[i] = batchNodeInput{
			nodeID: mustBatchNodeID(t, fmt.Sprintf("node-%02d", i)), outcome: outOK,
			stdout: noisyPayload, succeeded: true, duration: algebraic.FromStdDuration(time.Millisecond),
		}
	}
	inputs[totalNodes-1] = batchNodeInput{
		nodeID: mustBatchNodeID(t, "node-63-fail"), outcome: outFail,
		stderr: []byte("fatal: disk full\n"), succeeded: false,
		duration: algebraic.FromStdDuration(time.Millisecond), errMsg: "exit 1",
	}
	summary := batchReportSummary{
		succeededCount: totalNodes - 1, failedCount: 1,
		duration: algebraic.FromStdDuration(time.Second), valid: true,
	}

	res, _, err := encodeBatchExecNodes(inputs, summary, 65536, ucauto.ErrBatchFailed)
	if err != nil || !res.IsError {
		t.Fatalf("64 节点批量编码失败: isErr=%v err=%v", res.IsError, err)
	}
	results := decodeBatchBody(t, res)["results"].([]any)
	assertAggregateBudgetInvariants(t, results, totalNodes-1)
}

func assertAggregateBudgetInvariants(t *testing.T, results []any, noisyCount int) {
	t.Helper()
	totalInline := 0
	for i, item := range results {
		m := item.(map[string]any)
		sOut, _ := m["stdout"].(string)
		sErr, _ := m["stderr"].(string)
		if !utf8.ValidString(sOut) || !utf8.ValidString(sErr) {
			t.Fatalf("节点 %d 预览非合法 UTF-8", i)
		}
		totalInline += len(sOut) + len(sErr)
		if i < noisyCount && (m["truncated"] != true || !strings.Contains(sOut, "[output folded]")) {
			t.Fatalf("大输出节点 %d 期望折叠并置 truncated=true，实际 truncated=%v len=%d", i, m["truncated"], len(sOut))
		}
	}
	if totalInline > MaxBatchTotalInlineBytes {
		t.Fatalf("64 节点内联总字节 %d 超过上限 %d", totalInline, MaxBatchTotalInlineBytes)
	}
	last := results[noisyCount].(map[string]any)
	if last["stderr"] != "fatal: disk full\n" || last["truncated"] != false {
		t.Fatalf("末尾短报错节点不应被前序噪声节点饿死: %+v", last)
	}
}

func TestEncodeBatchExecNodes_CompleteGBKTrailingHanziAndTruncatedUTF8(t *testing.T) {
	defer goleak.VerifyNone(t)
	outOK, _ := execution.NewOutcomeCompleted(execution.NewExitCode(0), false)
	gbkJuan := mustEncodeGB18030Internal(t, "ok涓")
	gbkZhen := mustEncodeGB18030Internal(t, "ok稹")
	utf8Cut := []byte("中文输出")[:len("中文输出")-1]

	inputs := []batchNodeInput{
		{
			nodeID: mustBatchNodeID(t, "win-juan"), outcome: outOK,
			stdout: gbkJuan, stderr: gbkJuan, succeeded: true, truncated: false,
			duration: algebraic.FromStdDuration(time.Millisecond),
		},
		{
			nodeID: mustBatchNodeID(t, "win-zhen"), outcome: outOK,
			stdout: gbkZhen, succeeded: true, truncated: false,
			duration: algebraic.FromStdDuration(time.Millisecond),
		},
		{
			nodeID: mustBatchNodeID(t, "linux-trunc"), outcome: outOK,
			stdout: utf8Cut, succeeded: true, truncated: true,
			duration: algebraic.FromStdDuration(time.Millisecond),
		},
	}
	summary := batchReportSummary{succeededCount: 3, duration: algebraic.FromStdDuration(time.Millisecond), valid: true}
	res, code, err := encodeBatchExecNodes(inputs, summary, 4096, nil)
	if err != nil || res.IsError || code != 0 {
		t.Fatalf("编码失败: isErr=%v code=%d err=%v", res.IsError, code, err)
	}
	results := decodeBatchBody(t, res)["results"].([]any)
	n0 := results[0].(map[string]any)
	if n0["stdout"] != "ok涓" || n0["stdout_encoding"] != EncodingGB18030 || n0["stderr"] != "ok涓" || n0["stderr_encoding"] != EncodingGB18030 {
		t.Fatalf("完整流末尾 GBK \"ok涓\" 解码失配: %+v", n0)
	}
	if _, hasLossy := n0["stdout_lossy"]; hasLossy {
		t.Fatalf("完整 GBK 流不应置 stdout_lossy: %+v", n0)
	}
	n1 := results[1].(map[string]any)
	if n1["stdout"] != "ok稹" || n1["stdout_encoding"] != EncodingGB18030 {
		t.Fatalf("完整流末尾 GBK \"ok稹\" 解码失配: %+v", n1)
	}
	n2 := results[2].(map[string]any)
	if n2["stdout"] != "中文输" || n2["truncated"] != true {
		t.Fatalf("截断 UTF-8 流期望无损恢复 \"中文输\": %+v", n2)
	}
	if _, hasEnc := n2["stdout_encoding"]; hasEnc {
		t.Fatalf("截断合法 UTF-8 不应误标 stdout_encoding: %+v", n2)
	}
}
