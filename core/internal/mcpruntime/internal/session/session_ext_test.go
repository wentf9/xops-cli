package session_test

import (
	"bytes"
	"context"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"errors"
	"io"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unicode"
	"unicode/utf8"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime/internal/session"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime/protocol"
	"github.com/wentf9/xops-cli/core/internal/sim"
	"github.com/wentf9/xops-cli/core/ports"
)

type recordedFrameSink struct {
	mu           sync.Mutex
	canPush      atomic.Bool
	frames       [][]byte
	frameCh      chan []byte
	keepalives   atomic.Int32
	keepaliveCh  chan struct{}
	sendErr      error
	keepaliveErr error
}

func newRecordedFrameSink(canPush bool) *recordedFrameSink {
	s := &recordedFrameSink{
		frameCh:     make(chan []byte, 32),
		keepaliveCh: make(chan struct{}, 16),
	}
	s.canPush.Store(canPush)
	return s
}

func (s *recordedFrameSink) CanPushServerRequest() bool { return s.canPush.Load() }

func (s *recordedFrameSink) SendFrame(_ context.Context, canonicalJSON []byte) error {
	if err := protocol.ValidateSingleLineJSON(canonicalJSON); err != nil {
		return err
	}
	s.mu.Lock()
	err := s.sendErr
	if err == nil {
		cp := append([]byte(nil), canonicalJSON...)
		s.frames = append(s.frames, cp)
		select {
		case s.frameCh <- cp:
		default:
		}
	}
	s.mu.Unlock()
	return err
}

func (s *recordedFrameSink) SendKeepalive(ctx context.Context) error {
	if ctx != nil && ctx.Err() != nil {
		return ctx.Err()
	}
	s.mu.Lock()
	err := s.keepaliveErr
	s.mu.Unlock()
	s.keepalives.Add(1)
	select {
	case s.keepaliveCh <- struct{}{}:
	default:
	}
	return err
}

func (s *recordedFrameSink) setKeepaliveErr(err error) {
	s.mu.Lock()
	s.keepaliveErr = err
	s.mu.Unlock()
}

func mustPromptReq(t *testing.T, clk *sim.SimClock, rng *sim.SeededRand, escalated bool, summary string) ports.ApprovalPromptRequest {
	t.Helper()
	opID, err := security.ParseOperationID("op-elicit-1")
	if err != nil {
		t.Fatalf("ParseOperationID: %v", err)
	}
	ep, err := netaddr.ParseEndpoint("10.0.0.10:22")
	if err != nil {
		t.Fatalf("ParseEndpoint: %v", err)
	}
	cmdDig := security.DigestBytes([]byte("rm -rf /tmp/demo"))
	planDig := security.DigestBytes([]byte("plan-v1"))
	binding, err := security.NewOperationBinding(security.OperationBindingSpec{
		Capability:     security.CapabilityKindOf[security.CapFileMut](),
		Tool:           "file",
		Action:         "write",
		NodeID:         "prod-1",
		NodeIDs:        []string{"prod-1", "prod-2", "prod-3"},
		Endpoint:       algebraic.Some(ep),
		CanonicalPaths: []string{"/etc/nginx.conf", "/var/www/app.conf"},
		RecursivePaths: []string{"/etc/nginx/conf.d"},
		CommandDigest:  algebraic.Some(cmdDig),
		PlanDigest:     algebraic.Some(planDig),
	})
	if err != nil {
		t.Fatalf("NewOperationBinding: %v", err)
	}
	dec, err := security.NewDecisionNeedApproval(security.RiskDangerous, "protected path match")
	if err != nil {
		t.Fatalf("NewDecisionNeedApproval: %v", err)
	}
	nonce, err := security.NewApprovalNonceFrom(rng)
	if err != nil {
		t.Fatalf("NewApprovalNonceFrom: %v", err)
	}
	env, err := security.NewApprovalEnvelope(security.ApprovalEnvelopeSpec{
		OperationID:  opID,
		Binding:      binding,
		Risk:         security.RiskDangerous,
		Decision:     dec,
		ScopeSummary: summary,
		IssuedAt:     clk.Now().UTC(),
		TTL:          algebraic.FromStdDuration(5 * time.Minute),
		Nonce:        nonce,
	})
	if err != nil {
		t.Fatalf("NewApprovalEnvelope: %v", err)
	}
	dig, err := env.Digest()
	if err != nil {
		t.Fatalf("Digest: %v", err)
	}
	var reasons []security.EscalationReason
	if escalated {
		reasons = []security.EscalationReason{security.EscalationProtectedTransition, security.EscalationRiskIncreased}
	}
	req, err := ports.NewApprovalPromptRequest(ports.ApprovalPromptRequestSpec{
		Envelope:          env,
		EnvelopeDigest:    dig,
		Escalated:         escalated,
		EscalationReasons: reasons,
		PolicyProfile:     "strict_agent",
		ApprovalThreshold: security.RiskModerate,
		Reason:            "protected path /etc/nginx.conf\x1b[31m\u202e",
	})
	if err != nil {
		t.Fatalf("NewApprovalPromptRequest: %v", err)
	}
	return req
}

func mustInitializedSession(t *testing.T, clk *sim.SimClock, protoVer, rawCaps string, maxQueued int) *session.Session {
	t.Helper()
	sess, err := session.NewSession("sid-test", clk.Now().UTC(), 1, maxQueued)
	if err != nil {
		t.Fatalf("NewSession: %v", err)
	}
	caps, err := protocol.ParseClientCapabilities(protoVer, jsontext.Value(rawCaps))
	if err != nil {
		t.Fatalf("ParseClientCapabilities: %v", err)
	}
	if err := sess.CompleteInitialize(protoVer, caps); err != nil {
		t.Fatalf("CompleteInitialize: %v", err)
	}
	return sess
}

func TestSession_ZeroValueLifecycleInflightAndSingleClaim(t *testing.T) {
	defer goleak.VerifyNone(t)
	clk := sim.NewSimClock(sim.DefaultBaseTime())
	rng := sim.NewSeededRand(20260401)

	id1 := assertSessionZeroAndConstructorGuards(t, clk, rng)
	sess := mustInitializedSession(t, clk, protocol.LatestProtocolVersion, `{"elicitation":{"form":{}}}`, 4)
	defer sess.Close(nil)

	assertSessionInitFreeze(t, sess)
	assertSessionInflightAndUnknownResp(t, sess, id1)
}

func assertSessionZeroAndConstructorGuards(t *testing.T, clk *sim.SimClock, rng *sim.SeededRand) protocol.RequestID {
	t.Helper()
	var zeroSess session.Session
	var zeroEntry session.InflightEntry
	var zeroApp session.ElicitationApprover
	if zeroSess.IsValid() || !zeroSess.IsClosed() || zeroSess.IsInitialized() || zeroEntry.IsValid() || zeroApp.CanApprove() || zeroApp.Channel() != ports.ApprovalChannelInvalid {
		t.Fatalf("零值对象必须严格失败关闭")
	}
	if _, err := session.NewSession("", clk.Now(), 1, 0); !errors.Is(err, ports.ErrInvalidArgument) {
		t.Fatalf("空 session_id 期望 ErrInvalidArgument，实际=%v", err)
	}
	if _, err := session.NewSession("s1", clk.Now(), 1, session.MaxAllowedQueuedApprovals+1); !errors.Is(err, ports.ErrInvalidArgument) {
		t.Fatalf("越界 maxQueuedApprovals 期望 ErrInvalidArgument，实际=%v", err)
	}
	if _, err := session.NewElicitRequestID(nil); !errors.Is(err, ports.ErrInvalidArgument) {
		t.Fatalf("nil entropy 期望 ErrInvalidArgument，实际=%v", err)
	}
	id1, err := session.NewElicitRequestID(rng)
	if err != nil || !strings.HasPrefix(id1.String(), "xops-elicit-") || len(id1.String()) != len("xops-elicit-")+32 {
		t.Fatalf("NewElicitRequestID 格式异常: id=%q err=%v", id1.String(), err)
	}
	return id1
}

func assertSessionInitFreeze(t *testing.T, sess *session.Session) {
	t.Helper()
	caps, _ := protocol.ParseClientCapabilities(protocol.LatestProtocolVersion, jsontext.Value(`{}`))
	if err := sess.CompleteInitialize(protocol.LatestProtocolVersion, caps); !errors.Is(err, protocol.ErrReinitForbidden) {
		t.Fatalf("重复 initialize 期望 ErrReinitForbidden，实际=%v", err)
	}
	sess.MarkInitializedNotification()
	if !sess.HasInitializedNotification() {
		t.Fatal("MarkInitializedNotification 未生效")
	}
}

func assertSessionInflightAndUnknownResp(t *testing.T, sess *session.Session, unknownID protocol.RequestID) {
	t.Helper()
	initID := protocol.IntRequestID(1)
	initCtx, initCancel := context.WithCancelCause(context.Background())
	defer initCancel(nil)
	initEntry, err := sess.BeginInflight(initID, initCancel, false)
	if err != nil || sess.InflightCount() != 1 {
		t.Fatalf("BeginInflight init 失败: err=%v count=%d", err, sess.InflightCount())
	}
	if sess.CancelInflight(initID, "client try cancel init") || initEntry.WasCancelledByClient() || initCtx.Err() != nil {
		t.Fatalf("initialize 不得允许被 CancelInflight 取消")
	}
	if _, err := sess.BeginInflight(initID, initCancel, true); !errors.Is(err, protocol.ErrDuplicateRequestID) {
		t.Fatalf("重复在途 RequestID 期望 ErrDuplicateRequestID，实际=%v", err)
	}

	callID := protocol.IntRequestID(2)
	callCtx, callCancel := context.WithCancelCause(context.Background())
	defer callCancel(nil)
	callEntry, err := sess.BeginInflight(callID, callCancel, true)
	if err != nil || sess.InflightCount() != 2 {
		t.Fatalf("BeginInflight call 失败: err=%v count=%d", err, sess.InflightCount())
	}
	sess.EndInflight(callID, initEntry)
	if sess.InflightCount() != 2 {
		t.Fatal("指针不一致的 EndInflight 误删了在途条目")
	}
	if !sess.CancelInflight(callID, "operator aborted") || !callEntry.WasCancelledByClient() || !errors.Is(context.Cause(callCtx), session.ErrClientCancelled) {
		t.Fatalf("CancelInflight 未正确置位或取消: cancelled=%v cause=%v", callEntry.WasCancelledByClient(), context.Cause(callCtx))
	}
	sess.EndInflight(initID, initEntry)
	sess.EndInflight(callID, callEntry)
	if sess.InflightCount() != 0 {
		t.Fatalf("EndInflight 后计数应为 0，实际=%d", sess.InflightCount())
	}
	unknownResp, _ := protocol.NewResultResponse(unknownID, protocol.EmptyResult{})
	if err := sess.DeliverResponse(unknownResp); !errors.Is(err, protocol.ErrResponseUnknown) {
		t.Fatalf("未知响应期望 ErrResponseUnknown，实际=%v", err)
	}
}

func TestFormatApprovalPromptMessage_AntiInjectionAndUTF8Bounds(t *testing.T) {
	defer goleak.VerifyNone(t)
	clk := sim.NewSimClock(sim.DefaultBaseTime())
	rng := sim.NewSeededRand(20260402)

	req := mustPromptReq(t, clk, rng, true, "write /etc/nginx.conf\r\nFAKE HEADER\x1b[31m\u202e")
	msg, err := session.FormatApprovalPromptMessage(req)
	if err != nil {
		t.Fatalf("FormatApprovalPromptMessage: %v", err)
	}
	assertValidEnglishPrompt(t, msg)
	assertPromptContainsSections(t, msg, []string{
		"XOps Guardrail Approval Required [DANGEROUS] [SCOPE ESCALATED:",
		"Operation: file / write (capability=file_mut, op_id=op-elicit-1)",
		"Target: prod-1 (endpoint=10.0.0.10:22, node_ids=[prod-1, prod-2, prod-3])",
		"Policy: strict_agent (threshold=moderate)",
		"Reason:",
		"Paths: /etc/nginx.conf, /var/www/app.conf",
		"RecursivePaths: /etc/nginx/conf.d",
		"CommandSHA: sha256:",
		"PlanSHA: sha256:",
		"Summary:",
		"ExpiresAt:",
		"Digest: " + req.EnvelopeDigest().String(),
	})
	id, _ := session.NewElicitRequestID(rng)
	if _, err := protocol.NewApprovalElicitRequest(id, protocol.LatestProtocolVersion, msg); err != nil {
		t.Fatalf("NewApprovalElicitRequest 拒收格式化正文: %v", err)
	}
	assertHugePromptUTF8Bounds(t, clk, rng)
}

func assertValidEnglishPrompt(t *testing.T, msg string) {
	t.Helper()
	if len(msg) > protocol.MaxElicitMessageBytes || !utf8.ValidString(msg) {
		t.Fatalf("格式化正文超长或非法 UTF-8: len=%d valid=%v", len(msg), utf8.ValidString(msg))
	}
	if strings.ContainsAny(msg, "\r\x1b\u202e") {
		t.Fatalf("审批提示未净化控制/Bidi 字符: %q", msg)
	}
	for _, r := range msg {
		if unicode.Is(unicode.Han, r) || (r >= 0x3000 && r <= 0x303F) || (r >= 0xFF00 && r <= 0xFFEF) {
			t.Fatalf("审批提示必须纯英文，检测到字符 %q", r)
		}
	}
}

func assertPromptContainsSections(t *testing.T, msg string, wants []string) {
	t.Helper()
	for _, want := range wants {
		if !strings.Contains(msg, want) {
			t.Fatalf("审批提示缺少预期段 %q:\n%s", want, msg)
		}
	}
}

func assertHugePromptUTF8Bounds(t *testing.T, clk *sim.SimClock, rng *sim.SeededRand) {
	t.Helper()
	reqHuge := mustPromptReq(t, clk, rng, true, strings.Repeat("é", 3000))
	msgHuge, err := session.FormatApprovalPromptMessage(reqHuge)
	if err != nil {
		t.Fatalf("FormatApprovalPromptMessage(huge): %v", err)
	}
	if len(msgHuge) > protocol.MaxElicitMessageBytes || !utf8.ValidString(msgHuge) {
		t.Fatalf("超长多字节截断异常: len=%d valid=%v", len(msgHuge), utf8.ValidString(msgHuge))
	}
	if !strings.HasPrefix(msgHuge, "XOps Guardrail Approval Required [DANGEROUS]") || !strings.HasSuffix(msgHuge, "Digest: "+reqHuge.EnvelopeDigest().String()) {
		t.Fatalf("截断破坏了头部或尾部 Digest:\n%s", msgHuge)
	}
}

func TestElicitationApprover_DecisionsMismatchQueueKeepaliveAndCancel(t *testing.T) {
	defer goleak.VerifyNone(t)
	clk := sim.NewSimClock(sim.DefaultBaseTime())
	rng := sim.NewSeededRand(20260403)

	for _, tc := range []struct {
		ver     string
		caps    string
		canPush bool
		want    bool
	}{
		{protocol.ProtocolVersion20250326, `{"elicitation":{}}`, true, false},
		{protocol.LatestProtocolVersion, `{"elicitation":{"url":{}}}`, true, false},
		{protocol.LatestProtocolVersion, `{"elicitation":{"form":{}}}`, false, false},
		{protocol.ProtocolVersion20250618, `{"elicitation":{}}`, true, true},
		{protocol.LatestProtocolVersion, `{"elicitation":{"form":{}}}`, true, true},
	} {
		sess := mustInitializedSession(t, clk, tc.ver, tc.caps, 4)
		sink := newRecordedFrameSink(tc.canPush)
		app, err := session.NewElicitationApprover(sess, sink, clk, rng.Fork(), 15*time.Second)
		if err != nil {
			t.Fatalf("NewElicitationApprover: %v", err)
		}
		if app.CanApprove() != tc.want {
			t.Fatalf("CanApprove(%s,%s,push=%v)=%v want=%v", tc.ver, tc.caps, tc.canPush, app.CanApprove(), tc.want)
		}
		sess.Close(nil)
	}

	assertApproverDecisionsAndMismatch(t, clk, rng)
	assertApproverQueueLimitAndExpiredInQueue(t, clk, rng)
	assertApproverKeepaliveDisconnectAndCancelNotify(t, clk, rng)
}

func assertApproverDecisionsAndMismatch(t *testing.T, clk *sim.SimClock, rng *sim.SeededRand) {
	t.Helper()
	sess := mustInitializedSession(t, clk, protocol.LatestProtocolVersion, `{"elicitation":{"form":{}}}`, 4)
	defer sess.Close(nil)
	sink := newRecordedFrameSink(true)
	app, err := session.NewElicitationApprover(sess, sink, clk, rng.Fork(), 15*time.Second)
	if err != nil {
		t.Fatalf("NewElicitationApprover: %v", err)
	}
	req := mustPromptReq(t, clk, rng, false, "write /tmp/a")

	resp, pErr := driveSingleElicit(t, sess, sink, app, context.Background(), req, func(rpcID protocol.RequestID) protocol.Response {
		r, _ := protocol.NewResultResponse(rpcID, map[string]any{
			"action":  "accept",
			"content": map[string]any{"confirm": true, "comment": "lgtm"},
		})
		return r
	}, true)
	if pErr != nil || !resp.Approved() || resp.Channel() != ports.ApprovalChannelMCPElicitation || resp.Comment() != "lgtm" {
		t.Fatalf("accept 批准失配: resp=%+v err=%v", resp, pErr)
	}

	_, mmErr := driveSingleElicit(t, sess, sink, app, context.Background(), req, func(rpcID protocol.RequestID) protocol.Response {
		r, _ := protocol.NewResultResponse(rpcID, map[string]any{
			"action":  "accept",
			"content": map[string]any{"wrong": true},
		})
		return r
	}, false)
	if !errors.Is(mmErr, gate.ErrApprovalMismatch) || !errors.Is(mmErr, protocol.ErrElicitationInvalid) {
		t.Fatalf("畸形 ElicitResult 期望包装 gate.ErrApprovalMismatch，实际=%v", mmErr)
	}

	_, rpcErr := driveSingleElicit(t, sess, sink, app, context.Background(), req, func(rpcID protocol.RequestID) protocol.Response {
		r, _ := protocol.NewErrorResponse(algebraic.Some(rpcID), -32000, "dialog crashed", nil)
		return r
	}, false)
	if !errors.Is(rpcErr, protocol.ErrElicitationInvalid) || errors.Is(rpcErr, gate.ErrApprovalMismatch) {
		t.Fatalf("JSON-RPC error 期望 ErrElicitationInvalid(非 ErrApprovalMismatch)，实际=%v", rpcErr)
	}
}

func driveSingleElicit(
	t *testing.T,
	sess *session.Session,
	sink *recordedFrameSink,
	app *session.ElicitationApprover,
	ctx context.Context,
	req ports.ApprovalPromptRequest,
	buildResp func(rpcID protocol.RequestID) protocol.Response,
	checkReplay bool,
) (ports.ApprovalDecisionResponse, error) {
	t.Helper()
	var (
		gotResp ports.ApprovalDecisionResponse
		gotErr  error
	)
	runErr := conc.RunWait(context.Background(), func(_ context.Context, n *conc.Nursery) error {
		if err := n.Go(func(context.Context) error {
			gotResp, gotErr = app.PromptApproval(ctx, req)
			return nil
		}); err != nil {
			return err
		}
		return n.Go(func(context.Context) error {
			return deliverNextElicitFrame(sess, sink, buildResp, checkReplay)
		})
	})
	if runErr != nil {
		t.Fatalf("driveSingleElicit: %v", runErr)
	}
	return gotResp, gotErr
}

func deliverNextElicitFrame(
	sess *session.Session,
	sink *recordedFrameSink,
	buildResp func(rpcID protocol.RequestID) protocol.Response,
	checkReplay bool,
) error {
	var srvReq protocol.ServerRequest
	if err := jsonv2.Unmarshal(<-sink.frameCh, &srvReq); err != nil {
		return err
	}
	reply := buildResp(srvReq.ID)
	if err := sess.DeliverResponse(reply); err != nil {
		return err
	}
	if checkReplay && !errors.Is(sess.DeliverResponse(reply), protocol.ErrResponseUnknown) {
		return errors.New("expected ErrResponseUnknown on duplicate delivery")
	}
	return nil
}

func spawnQueuedElicit(n *conc.Nursery, app *session.ElicitationApprover, req ports.ApprovalPromptRequest, outErr *error, rejectedCh chan<- struct{}) error {
	return n.Go(func(context.Context) error {
		_, err := app.PromptApproval(context.Background(), req)
		*outErr = err
		if errors.Is(err, gate.ErrPendingLimitExceeded) {
			rejectedCh <- struct{}{}
		}
		return nil
	})
}

func assertApproverQueueLimitAndExpiredInQueue(t *testing.T, clk *sim.SimClock, rng *sim.SeededRand) {
	t.Helper()
	sess := mustInitializedSession(t, clk, protocol.LatestProtocolVersion, `{"elicitation":{"form":{}}}`, 2)
	defer sess.Close(nil)
	sink := newRecordedFrameSink(true)
	app, _ := session.NewElicitationApprover(sess, sink, clk, rng.Fork(), 15*time.Second)
	req := mustPromptReq(t, clk, rng, false, "queue-test")

	var err1, err2, err3 error
	var resp1 ports.ApprovalDecisionResponse
	err := conc.RunWait(context.Background(), func(_ context.Context, n *conc.Nursery) error {
		if gErr := n.Go(func(context.Context) error {
			resp1, err1 = app.PromptApproval(context.Background(), req)
			return nil
		}); gErr != nil {
			return gErr
		}
		var srvReq1 protocol.ServerRequest
		if uErr := jsonv2.Unmarshal(<-sink.frameCh, &srvReq1); uErr != nil {
			return uErr
		}
		rejectedCh := make(chan struct{}, 2)
		if gErr := spawnQueuedElicit(n, app, req, &err2, rejectedCh); gErr != nil {
			return gErr
		}
		if gErr := spawnQueuedElicit(n, app, req, &err3, rejectedCh); gErr != nil {
			return gErr
		}
		<-rejectedCh
		clk.Advance(6 * time.Minute)
		reply1, _ := protocol.NewResultResponse(srvReq1.ID, map[string]any{"action": "decline"})
		return sess.DeliverResponse(reply1)
	})
	if err != nil {
		t.Fatalf("queue test: %v", err)
	}
	assertQueueLimitResults(t, sink, resp1, err1, err2, err3)
}

func assertQueueLimitResults(t *testing.T, sink *recordedFrameSink, resp1 ports.ApprovalDecisionResponse, err1, err2, err3 error) {
	t.Helper()
	if err1 != nil || !resp1.Denied() {
		t.Fatalf("req1 期望 decline 拒绝: resp=%+v err=%v", resp1, err1)
	}
	gotQueueFull := errors.Is(err2, gate.ErrPendingLimitExceeded) || errors.Is(err3, gate.ErrPendingLimitExceeded)
	gotExpired := errors.Is(err2, gate.ErrApprovalExpired) || errors.Is(err3, gate.ErrApprovalExpired)
	if !gotQueueFull || !gotExpired {
		t.Fatalf("期望 1 条 ErrPendingLimitExceeded + 1 条 ErrApprovalExpired，实际 err2=%v err3=%v", err2, err3)
	}
	if len(sink.frameCh) != 0 {
		t.Fatalf("已过期的排队请求绝不得再发送第二条 elicitation/create 帧")
	}
}

func advanceWhenTimersReady(clk *sim.SimClock, minTimers int, d time.Duration) error {
	waitCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := clk.WaitPending(waitCtx, minTimers); err != nil {
		return err
	}
	clk.Advance(d)
	return nil
}

func assertApproverKeepaliveDisconnectAndCancelNotify(t *testing.T, clk *sim.SimClock, rng *sim.SeededRand) {
	t.Helper()
	assertApproverKeepaliveDisconnect(t, clk, rng)
	assertApproverHaltedCancelNotify(t, clk, rng)
}

func assertApproverKeepaliveDisconnect(t *testing.T, clk *sim.SimClock, rng *sim.SeededRand) {
	t.Helper()
	sess1 := mustInitializedSession(t, clk, protocol.LatestProtocolVersion, `{"elicitation":{"form":{}}}`, 4)
	defer sess1.Close(nil)
	sink1 := newRecordedFrameSink(true)
	app1, _ := session.NewElicitationApprover(sess1, sink1, clk, rng.Fork(), 10*time.Second)
	req1 := mustPromptReq(t, clk, rng, false, "keepalive-test")

	var pErr1 error
	runErr := conc.RunWait(context.Background(), func(_ context.Context, n *conc.Nursery) error {
		if gErr := n.Go(func(context.Context) error {
			_, pErr1 = app1.PromptApproval(context.Background(), req1)
			return nil
		}); gErr != nil {
			return gErr
		}
		<-sink1.frameCh
		if err := advanceWhenTimersReady(clk, 1, 10*time.Second); err != nil {
			return err
		}
		<-sink1.keepaliveCh
		sink1.setKeepaliveErr(io.ErrClosedPipe)
		if err := advanceWhenTimersReady(clk, 1, 10*time.Second); err != nil {
			return err
		}
		<-sink1.keepaliveCh
		return nil
	})
	if runErr != nil {
		t.Fatalf("keepalive test: %v", runErr)
	}
	if !errors.Is(pErr1, ports.ErrApprovalChannelUnavailable) || sink1.keepalives.Load() < 2 {
		t.Fatalf("保活写错期望 ErrApprovalChannelUnavailable 且 >=2 次心跳: err=%v ka=%d", pErr1, sink1.keepalives.Load())
	}
	if len(sink1.frameCh) != 0 {
		t.Fatalf("底层写错断连时不得再下发 notifications/cancelled")
	}
}

func assertApproverHaltedCancelNotify(t *testing.T, clk *sim.SimClock, rng *sim.SeededRand) {
	t.Helper()
	sess2 := mustInitializedSession(t, clk, protocol.LatestProtocolVersion, `{"elicitation":{"form":{}}}`, 4)
	sink2 := newRecordedFrameSink(true)
	app2, _ := session.NewElicitationApprover(sess2, sink2, clk, rng.Fork(), 15*time.Second)
	req2 := mustPromptReq(t, clk, rng, false, "halted-cancel-test")
	var pErr2 error
	var sentID protocol.RequestID
	_ = conc.RunWait(context.Background(), func(_ context.Context, n *conc.Nursery) error {
		if gErr := n.Go(func(context.Context) error {
			_, pErr2 = app2.PromptApproval(context.Background(), req2)
			return nil
		}); gErr != nil {
			return gErr
		}
		raw := <-sink2.frameCh
		var srvReq protocol.ServerRequest
		_ = jsonv2.Unmarshal(raw, &srvReq)
		sentID = srvReq.ID
		sess2.Close(gate.ErrGateHalted)
		return nil
	})
	if !errors.Is(pErr2, gate.ErrGateHalted) {
		t.Fatalf("Halted 关闭期望 gate.ErrGateHalted，实际=%v", pErr2)
	}
	cancelRaw := <-sink2.frameCh
	var note protocol.ServerNotification
	if err := jsonv2.Unmarshal(cancelRaw, &note); err != nil || note.Method != protocol.MethodCancelledNote {
		t.Fatalf("Halted 必须下发 notifications/cancelled: err=%v note=%+v", err, note)
	}
	cParams, err := protocol.DecodeCancelledParams(note.Params)
	if err != nil || !cParams.RequestID.Equal(sentID) {
		t.Fatalf("取消通知 requestId 失配: got=%+v want=%v err=%v", cParams, sentID, err)
	}
}

func TestStoreAndNDJSONFrameSink_IdleEvictionBusyAndCloseAll(t *testing.T) {
	defer goleak.VerifyNone(t)
	clk := sim.NewSimClock(sim.DefaultBaseTime())
	rng := sim.NewSeededRand(20260409)

	var buf bytes.Buffer
	sink := session.NewNDJSONFrameSink(&buf)
	if !sink.CanPushServerRequest() || sink.SendKeepalive(context.Background()) != nil {
		t.Fatal("NDJSONFrameSink 基础行为异常")
	}
	if err := sink.SendFrame(context.Background(), []byte("{\"a\":1}\n{\"b\":2}")); !errors.Is(err, protocol.ErrInvalidJSONRPC) {
		t.Fatalf("含换行帧期望 ErrInvalidJSONRPC，实际=%v", err)
	}
	if err := sink.SendFrame(context.Background(), []byte(`{"ok":true}`)); err != nil || buf.String() != "{\"ok\":true}\n" {
		t.Fatalf("SendFrame 输出异常: err=%v buf=%q", err, buf.String())
	}

	var zeroStore session.Store
	if _, ok := zeroStore.GetHTTP("any"); ok {
		t.Fatal("零值 Store 不得返回会话")
	}
	caps, _ := protocol.ParseClientCapabilities(protocol.LatestProtocolVersion, jsontext.Value(`{"elicitation":{"form":{}}}`))
	st := session.NewStore(2, 4)
	s1, err := st.CreateHTTP(rng, clk.Now(), protocol.LatestProtocolVersion, caps, errors.New("evict"), nil)
	if err != nil {
		t.Fatalf("CreateHTTP s1: %v", err)
	}
	s2, err := st.CreateHTTP(rng, clk.Now(), protocol.LatestProtocolVersion, caps, errors.New("evict"), nil)
	if err != nil {
		t.Fatalf("CreateHTTP s2: %v", err)
	}
	e1, _ := s1.BeginInflight(protocol.IntRequestID(1), nil, true)
	s3, err := st.CreateHTTP(rng, clk.Now(), protocol.LatestProtocolVersion, caps, errors.New("evict"), nil)
	if err != nil || s1.IsClosed() || !s2.IsClosed() || !st.HasHTTP(s3.ID()) {
		t.Fatalf("空闲优先驱逐失配: err=%v s1Closed=%v s2Closed=%v hasS3=%v", err, s1.IsClosed(), s2.IsClosed(), st.HasHTTP(s3.ID()))
	}
	e3, _ := s3.BeginInflight(protocol.IntRequestID(1), nil, true)
	if _, busyErr := st.CreateHTTP(rng, clk.Now(), protocol.LatestProtocolVersion, caps, errors.New("evict"), nil); !errors.Is(busyErr, protocol.ErrServerBusy) {
		t.Fatalf("全繁忙期望 ErrServerBusy，实际=%v", busyErr)
	}
	s1.EndInflight(protocol.IntRequestID(1), e1)
	s3.EndInflight(protocol.IntRequestID(1), e3)
	st.CloseAll(gate.ErrGateHalted)
	if !s1.IsClosed() || !s3.IsClosed() || st.HasHTTP(s1.ID()) || st.HasHTTP(s3.ID()) {
		t.Fatal("CloseAll 后全部会话须关闭并清空")
	}
}

func TestHasExplicitMediaType_RFC9110(t *testing.T) {
	defer goleak.VerifyNone(t)
	for _, tc := range []struct {
		hdr  []string
		want bool
	}{
		{[]string{"text/event-stream"}, true},
		{[]string{"application/json, text/event-stream;q=0.5"}, true},
		{[]string{"text/event-stream;q=1.000"}, true},
		{[]string{"*/*"}, false},
		{[]string{"text/*"}, false},
		{[]string{"text/event-stream;q=0"}, false},
		{[]string{"text/event-stream;q=0.000"}, false},
		{[]string{"text/event-stream;q=1.001"}, false},
		{[]string{"text/event-stream;q=abc"}, false},
	} {
		if got := session.HasExplicitMediaType(tc.hdr, "text/event-stream"); got != tc.want {
			t.Fatalf("HasExplicitMediaType(%v)=%v want=%v", tc.hdr, got, tc.want)
		}
	}
}

func TestElicitationApprover_KeepaliveRaceWithCancelAndDeadlineExceeded(t *testing.T) {
	defer goleak.VerifyNone(t)
	clk := sim.NewSimClock(sim.DefaultBaseTime())
	rng := sim.NewSeededRand(20260410)
	sess := mustInitializedSession(t, clk, protocol.LatestProtocolVersion, `{"elicitation":{"form":{}}}`, 4)
	defer sess.Close(nil)

	sink := newRecordedFrameSink(true)
	app, err := session.NewElicitationApprover(sess, sink, clk, rng.Fork(), 15*time.Second)
	if err != nil {
		t.Fatalf("NewElicitationApprover: %v", err)
	}
	req := mustPromptReq(t, clk, rng, false, "deadline-keepalive-race")

	dlCtx, dlCancel := context.WithDeadline(context.Background(), time.Unix(1, 0))
	defer dlCancel()
	if _, err := app.PromptApproval(dlCtx, req); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("预超时上下文期望 context.DeadlineExceeded，实际=%v", err)
	}

	assertKeepaliveCancelSimultaneousRace(t, clk, sink, app, req)
}

func assertKeepaliveCancelSimultaneousRace(
	t *testing.T,
	clk *sim.SimClock,
	sink *recordedFrameSink,
	app *session.ElicitationApprover,
	req ports.ApprovalPromptRequest,
) {
	t.Helper()
	pCtx, pCancel := context.WithCancelCause(context.Background())
	defer pCancel(nil)
	var pErr error
	var sentID protocol.RequestID
	runErr := conc.RunWait(context.Background(), func(_ context.Context, n *conc.Nursery) error {
		if gErr := n.Go(func(context.Context) error {
			_, pErr = app.PromptApproval(pCtx, req)
			return nil
		}); gErr != nil {
			return gErr
		}
		var srvReq protocol.ServerRequest
		_ = jsonv2.Unmarshal(<-sink.frameCh, &srvReq)
		sentID = srvReq.ID
		if err := advanceWhenTimersReady(clk, 1, 0); err != nil {
			return err
		}
		pCancel(gate.ErrApprovalExpired)
		clk.Advance(15 * time.Second)
		return nil
	})
	if runErr != nil || !errors.Is(pErr, gate.ErrApprovalExpired) {
		t.Fatalf("并发保活与 TTL 取消期望 gate.ErrApprovalExpired: runErr=%v pErr=%v", runErr, pErr)
	}
	var note protocol.ServerNotification
	if err := jsonv2.Unmarshal(<-sink.frameCh, &note); err != nil || note.Method != protocol.MethodCancelledNote {
		t.Fatalf("并发保活与 TTL 取消必发 notifications/cancelled: err=%v note=%+v", err, note)
	}
	if cp, err := protocol.DecodeCancelledParams(note.Params); err != nil || !cp.RequestID.Equal(sentID) {
		t.Fatalf("取消通知 requestId 失配: got=%+v want=%v err=%v", cp, sentID, err)
	}
}

type hookFrameSink struct {
	inner      session.FrameSink
	beforeSend func()
}

func (h *hookFrameSink) CanPushServerRequest() bool { return h.inner.CanPushServerRequest() }

func (h *hookFrameSink) SendFrame(ctx context.Context, canonicalJSON []byte) error {
	if h.beforeSend != nil {
		h.beforeSend()
	}
	return h.inner.SendFrame(ctx, canonicalJSON)
}

func (h *hookFrameSink) SendKeepalive(ctx context.Context) error {
	return h.inner.SendKeepalive(ctx)
}

func TestElicitationApprover_AbortPendingElicitsRacesSendFrame(t *testing.T) {
	defer goleak.VerifyNone(t)
	clk := sim.NewSimClock(sim.DefaultBaseTime())
	rng := sim.NewSeededRand(20260411)

	assertAbortBeforeSendFrameNoStaleWrite(t, clk, rng)
	assertCloseHaltedBeforeSendFrameNoStaleWrite(t, clk, rng)
	assertKeepaliveErrorHaltedDominance(t, clk, rng)
}

func assertAbortBeforeSendFrameNoStaleWrite(t *testing.T, clk *sim.SimClock, rng *sim.SeededRand) {
	t.Helper()
	sess := mustInitializedSession(t, clk, protocol.LatestProtocolVersion, `{"elicitation":{"form":{}}}`, 4)
	defer sess.Close(nil)

	var out bytes.Buffer
	ndjsonSink := session.NewNDJSONFrameSink(&out)
	racedSink := &hookFrameSink{
		inner: ndjsonSink,
		beforeSend: func() {
			// Simulate stdio stdin EOF arriving right between registerPendingElicit and SendFrame.
			sess.AbortPendingElicits(io.EOF)
		},
	}
	app, err := session.NewElicitationApprover(sess, racedSink, clk, rng.Fork(), 15*time.Second)
	if err != nil {
		t.Fatalf("NewElicitationApprover: %v", err)
	}
	req := mustPromptReq(t, clk, rng, false, "stdio-eof-race")

	reqCtx, cancelReq := context.WithCancelCause(context.Background())
	defer cancelReq(nil)

	_, pErr := app.PromptApproval(reqCtx, req)
	if !errors.Is(pErr, ports.ErrApprovalChannelUnavailable) || !errors.Is(pErr, io.EOF) {
		t.Fatalf("AbortPendingElicits(io.EOF) 竞态期望 ErrApprovalChannelUnavailable(io.EOF)，实际=%v", pErr)
	}
	if out.Len() != 0 {
		t.Fatalf("stdin EOF 后严禁再写出陈旧 elicitation/create 帧，实际输出=%q", out.String())
	}
	if reqCtx.Err() != nil {
		t.Fatalf("stdio 半关闭不得取消父请求上下文（需允许只读任务排空），实际=%v", reqCtx.Err())
	}
	if err := ndjsonSink.SendFrame(reqCtx, []byte(`{"jsonrpc":"2.0","id":202,"result":{"ok":true}}`)); err != nil {
		t.Fatalf("半关闭后只读响应仍必须可正常写出，实际=%v", err)
	}
}

func assertCloseHaltedBeforeSendFrameNoStaleWrite(t *testing.T, clk *sim.SimClock, rng *sim.SeededRand) {
	t.Helper()
	sess := mustInitializedSession(t, clk, protocol.LatestProtocolVersion, `{"elicitation":{"form":{}}}`, 4)
	var out bytes.Buffer
	racedSink := &hookFrameSink{
		inner: session.NewNDJSONFrameSink(&out),
		beforeSend: func() {
			sess.Close(gate.ErrGateHalted)
		},
	}
	app, err := session.NewElicitationApprover(sess, racedSink, clk, rng.Fork(), 15*time.Second)
	if err != nil {
		t.Fatalf("NewElicitationApprover: %v", err)
	}
	req := mustPromptReq(t, clk, rng, false, "halt-before-send")
	_, pErr := app.PromptApproval(context.Background(), req)
	if !errors.Is(pErr, gate.ErrGateHalted) {
		t.Fatalf("Close(ErrGateHalted) 竞态 SendFrame 期望 ErrGateHalted，实际=%v", pErr)
	}
	if out.Len() != 0 {
		t.Fatalf("Close(ErrGateHalted) 竞态不得写出陈旧帧，实际=%q", out.String())
	}
}

func assertKeepaliveErrorHaltedDominance(t *testing.T, clk *sim.SimClock, rng *sim.SeededRand) {
	t.Helper()
	sess := mustInitializedSession(t, clk, protocol.LatestProtocolVersion, `{"elicitation":{"form":{}}}`, 4)
	defer sess.Close(nil)
	sink := newRecordedFrameSink(true)
	app, err := session.NewElicitationApprover(sess, sink, clk, rng.Fork(), 10*time.Second)
	if err != nil {
		t.Fatalf("NewElicitationApprover: %v", err)
	}
	req := mustPromptReq(t, clk, rng, false, "keepalive-halt-race")
	var pErr error
	runErr := conc.RunWait(context.Background(), func(_ context.Context, n *conc.Nursery) error {
		if gErr := n.Go(func(context.Context) error {
			_, pErr = app.PromptApproval(context.Background(), req)
			return nil
		}); gErr != nil {
			return gErr
		}
		<-sink.frameCh
		sink.setKeepaliveErr(gate.ErrGateHalted)
		return advanceWhenTimersReady(clk, 1, 10*time.Second)
	})
	if runErr != nil || !errors.Is(pErr, gate.ErrGateHalted) {
		t.Fatalf("keepalive 返回 ErrGateHalted 期望被主导传播: runErr=%v pErr=%v", runErr, pErr)
	}
}

func TestElicitationApprover_NoCancelNotifyOnEOFNonHaltedCloseOrDisconnect(t *testing.T) {
	defer goleak.VerifyNone(t)
	clk := sim.NewSimClock(sim.DefaultBaseTime())
	rng := sim.NewSeededRand(20260416)

	assertNoCancelNotifyOnAbortTrigger(t, clk, rng, "stdio_eof", func(sess *session.Session, _ context.CancelCauseFunc) {
		sess.AbortPendingElicits(io.EOF)
	}, ports.ErrApprovalChannelUnavailable)
	assertNoCancelNotifyOnAbortTrigger(t, clk, rng, "non_halted_close", func(sess *session.Session, _ context.CancelCauseFunc) {
		sess.Close(session.ErrSessionClosed)
	}, ports.ErrApprovalChannelUnavailable)
	assertNoCancelNotifyOnAbortTrigger(t, clk, rng, "http_disconnect", func(_ *session.Session, cancel context.CancelCauseFunc) {
		cancel(context.Canceled)
	}, context.Canceled)
}

func assertNoCancelNotifyOnAbortTrigger(
	t *testing.T,
	clk *sim.SimClock,
	rng *sim.SeededRand,
	label string,
	trigger func(sess *session.Session, cancel context.CancelCauseFunc),
	wantErr error,
) {
	t.Helper()
	sess := mustInitializedSession(t, clk, protocol.LatestProtocolVersion, `{"elicitation":{"form":{}}}`, 4)
	defer sess.Close(nil)
	sink := newRecordedFrameSink(true)
	app, err := session.NewElicitationApprover(sess, sink, clk, rng.Fork(), 15*time.Second)
	if err != nil {
		t.Fatalf("%s NewElicitationApprover: %v", label, err)
	}
	req := mustPromptReq(t, clk, rng, false, "no-cancel-note-"+label)
	reqCtx, cancelReq := context.WithCancelCause(context.Background())
	defer cancelReq(nil)

	var pErr error
	runErr := conc.RunWait(context.Background(), func(_ context.Context, n *conc.Nursery) error {
		if gErr := n.Go(func(context.Context) error {
			_, pErr = app.PromptApproval(reqCtx, req)
			return nil
		}); gErr != nil {
			return gErr
		}
		<-sink.frameCh
		trigger(sess, cancelReq)
		return nil
	})
	if runErr != nil || !errors.Is(pErr, wantErr) {
		t.Fatalf("%s expected err=%v, got runErr=%v pErr=%v", label, wantErr, runErr, pErr)
	}
	if len(sink.frameCh) != 0 {
		t.Fatalf("%s must NOT emit notifications/cancelled onto closed/EOF/disconnected sink, extra frames=%d", label, len(sink.frameCh))
	}
}
