package engine_test

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"time"

	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime/protocol"
	"github.com/wentf9/xops-cli/core/internal/sim"
)

func runDSTHTTPScenario(env *dstMCPEnv, plan dstSeedPlan, approved map[string]string, denied *[]string) ([]string, error) {
	h := env.srv.Handler()
	initRaw, _ := protocol.MarshalCanonical(map[string]any{
		"jsonrpc": "2.0", "id": 1, "method": protocol.MethodInitialize,
		"params": map[string]any{
			"protocolVersion": plan.protoVer,
			"capabilities":    map[string]any{"elicitation": map[string]any{"form": map[string]any{}}},
			"clientInfo":      map[string]any{"name": "dst-http", "version": "1.0"},
		},
	})
	initRec := dstPostHTTPSync(h, "", initRaw)
	sid := initRec.Header().Get("Mcp-Session-Id")
	if initRec.Code != http.StatusOK || sid == "" {
		return nil, fmt.Errorf("http init failed: code=%d sid=%q", initRec.Code, sid)
	}
	var results []string
	reqID := int64(10)
	for i, sp := range plan.steps {
		r, err := runDSTHTTPStep(env, h, sid, reqID, i, sp, approved, denied)
		if err != nil {
			return nil, err
		}
		results = append(results, r)
		reqID += 2
	}
	if plan.doBurst {
		r, err := runDSTHTTPConcurrentBurst(h, sid, reqID, plan.burstVarA, plan.burstVarB, approved, denied)
		if err != nil {
			return nil, err
		}
		results = append(results, r)
		reqID += 4
	}
	if plan.doSiblingHlt {
		r, err := runDSTHTTPSiblingHalt(env, h, sid, reqID, denied)
		if err != nil {
			return nil, err
		}
		results = append(results, r)
	}
	return results, nil
}

func startDSTHTTPSSEPost(n *conc.Nursery, h http.Handler, sid string, raw []byte) (*bufio.Reader, error) {
	pw := newDSTPipeResponseWriter()
	req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1/mcp", bytes.NewReader(raw))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	req.Header.Set("Mcp-Session-Id", sid)
	if err := n.Go(func(_ context.Context) error {
		defer pw.Finish()
		h.ServeHTTP(pw, req)
		return nil
	}); err != nil {
		return nil, err
	}
	return bufio.NewReader(pw), nil
}

func startDSTHTTPElicit(n *conc.Nursery, h http.Handler, sid string, raw []byte) (*bufio.Reader, engineSSEFrame, error) {
	br, err := startDSTHTTPSSEPost(n, h, sid, raw)
	if err != nil {
		return nil, engineSSEFrame{}, err
	}
	el, ok, rErr := dstReadNextSSEFrame(br)
	if rErr != nil || !ok || el.Method != protocol.MethodElicitationCreate {
		return nil, engineSSEFrame{}, fmt.Errorf("http expected elicitation/create: ok=%v f=%+v err=%w", ok, el, rErr)
	}
	return br, el, nil
}

func runDSTHTTPStep(env *dstMCPEnv, h http.Handler, sid string, reqID int64, idx int, sp dstStepSpec, approved map[string]string, denied *[]string) (string, error) {
	path, content := fmt.Sprintf("/work/h-%d.txt", idx), fmt.Sprintf("http-val-%d", idx)
	if sp.kind == dstStepTOCTOU {
		path = "/work/link"
		if err := env.remoteFS.PutSymlink(env.linkPath, "/etc/app.conf"); err != nil {
			return "", err
		}
	}
	rawCall, _ := dstMarshalFileWrite(reqID, path, content)
	var outcome string
	err := conc.RunWait(context.Background(), func(_ context.Context, n *conc.Nursery) error {
		br, el, sErr := startDSTHTTPElicit(n, h, sid, rawCall)
		if sErr != nil {
			return sErr
		}
		var rErr error
		outcome, rErr = resolveDSTHTTPElicit(env, h, sid, reqID, idx, sp, path, content, el, br, approved, denied)
		return rErr
	})
	return outcome, err
}

func resolveDSTHTTPElicit(
	env *dstMCPEnv,
	h http.Handler,
	sid string,
	reqID int64,
	idx int,
	sp dstStepSpec,
	path, content string,
	el engineSSEFrame,
	br *bufio.Reader,
	approved map[string]string,
	denied *[]string,
) (string, error) {
	switch sp.kind {
	case dstStepApprove:
		approved[path] = content
		return sendDSTHTTPReplyAndExpect(h, sid, br, map[string]any{
			"jsonrpc": "2.0", "id": el.ID,
			"result": map[string]any{"action": "accept", "content": map[string]any{"confirm": true, "comment": fmt.Sprintf("http-ok-%d", idx)}},
		}, true, "ok")
	case dstStepDecline:
		*denied = append(*denied, path)
		return sendDSTHTTPReplyAndExpect(h, sid, br, map[string]any{"jsonrpc": "2.0", "id": el.ID, "result": map[string]any{"action": "decline"}}, false, "approval_rejected")
	case dstStepCancel:
		*denied = append(*denied, path)
		return sendDSTHTTPReplyAndExpect(h, sid, br, map[string]any{"jsonrpc": "2.0", "id": el.ID, "result": map[string]any{"action": "cancel"}}, false, "approval_canceled")
	case dstStepMalformed:
		*denied = append(*denied, path)
		reply, wantCode := dstBuildMaliciousReply(sp.variant, el.ID)
		return sendDSTHTTPReplyAndExpect(h, sid, br, reply, false, wantCode)
	case dstStepTTLExpiry:
		*denied = append(*denied, path)
		return finishDSTHTTPTTL(env.clk, br, el.idString())
	case dstStepClientCancel:
		*denied = append(*denied, path)
		return finishDSTHTTPClientCancel(h, sid, reqID, br, el.idString())
	case dstStepTOCTOU:
		if err := env.remoteFS.PutSymlink(env.linkPath, "/etc/shadow"); err != nil {
			return "", err
		}
		return sendDSTHTTPReplyAndExpect(h, sid, br, map[string]any{
			"jsonrpc": "2.0", "id": el.ID,
			"result": map[string]any{"action": "accept", "content": map[string]any{"confirm": true}},
		}, false, "scope_escalated")
	default:
		return "", fmt.Errorf("unexpected dstStep kind: %d", sp.kind)
	}
}

func sendDSTHTTPReplyAndExpect(h http.Handler, sid string, br *bufio.Reader, reply any, wantOK bool, wantCode string) (string, error) {
	if err := dstPostHTTPReply(h, sid, reply); err != nil {
		return "", err
	}
	return expectDSTHTTPOutcome(br, wantOK, wantCode)
}

func finishDSTHTTPTTL(clk *sim.SimClock, br *bufio.Reader, wantElID string) (string, error) {
	if err := dstWaitTimers(clk, 2); err != nil {
		return "", err
	}
	clk.Advance(5 * time.Minute)
	cf, ok, err := dstReadNextSSEFrame(br)
	if err := assertDSTHTTPCancelFrame(cf, ok, err, wantElID, "http TTL"); err != nil {
		return "", err
	}
	return expectDSTHTTPOutcome(br, false, "approval_expired")
}

func finishDSTHTTPClientCancel(h http.Handler, sid string, reqID int64, br *bufio.Reader, wantElID string) (string, error) {
	if err := dstPostHTTPReply(h, sid, map[string]any{
		"jsonrpc": "2.0", "method": protocol.MethodCancelledNote,
		"params": map[string]any{"requestId": reqID, "reason": "dst http cancel"},
	}); err != nil {
		return "", err
	}
	cf, ok, err := dstReadNextSSEFrame(br)
	if err := assertDSTHTTPCancelFrame(cf, ok, err, wantElID, "http cancel"); err != nil {
		return "", err
	}
	if rest, _ := io.ReadAll(br); strings.Contains(string(rest), `"result"`) {
		return "", fmt.Errorf("http canceled call must suppress final result: %s", rest)
	}
	return "client_cancelled", nil
}

func assertDSTHTTPCancelFrame(cf engineSSEFrame, ok bool, err error, wantElID, label string) error {
	if err != nil || !ok || cf.Method != protocol.MethodCancelledNote {
		return fmt.Errorf("%s expected notifications/cancelled, got ok=%v f=%+v err=%w", label, ok, cf, err)
	}
	cp, decErr := protocol.DecodeCancelledParams(cf.Params)
	if decErr != nil || cp.RequestID.String() != wantElID {
		return fmt.Errorf("%s cancel requestId mismatch: got=%+v want=%q err=%w", label, cp, wantElID, decErr)
	}
	return nil
}

func dstPostHTTPReply(h http.Handler, sid string, obj any) error {
	raw, err := protocol.MarshalCanonical(obj)
	if err != nil {
		return err
	}
	rec := dstPostHTTPSync(h, sid, raw)
	if rec.Code != http.StatusAccepted {
		return fmt.Errorf("http reply expected 202, got %d body=%s", rec.Code, rec.Body.String())
	}
	return nil
}

func expectDSTHTTPOutcome(br *bufio.Reader, wantOK bool, wantCode string) (string, error) {
	f, ok, err := dstReadNextSSEFrame(br)
	if err != nil || !ok {
		return "", fmt.Errorf("http expected final SSE frame: ok=%v err=%w", ok, err)
	}
	gotOK, code, err := dstDecodeCallOutcome(f)
	if err != nil {
		return "", err
	}
	if gotOK != wantOK || code != wantCode {
		return "", fmt.Errorf("http outcome mismatch: got (ok=%v, code=%q) want (ok=%v, code=%q)", gotOK, code, wantOK, wantCode)
	}
	return code, nil
}

func runDSTHTTPConcurrentBurst(h http.Handler, sid string, baseID int64, varA, varB byte, approved map[string]string, denied *[]string) (string, error) {
	pathA, pathB := "/work/hburst-a.txt", "/work/hburst-b.txt"
	rawA, _ := dstMarshalFileWrite(baseID, pathA, "hba")
	rawB, _ := dstMarshalFileWrite(baseID+1, pathB, "hbb")
	rawRO, _ := dstMarshalReadOnlyNodes(baseID + 2)
	var out string
	err := conc.RunWait(context.Background(), func(_ context.Context, n *conc.Nursery) error {
		brA, elA, err := startDSTHTTPElicit(n, h, sid, rawA)
		if err != nil {
			return err
		}
		brB, err := startDSTHTTPSSEPost(n, h, sid, rawB)
		if err != nil {
			return err
		}
		if roRec := dstPostHTTPSync(h, sid, rawRO); roRec.Code != http.StatusOK {
			return fmt.Errorf("http burst RO expected 200, got %d", roRec.Code)
		}
		wantA, replyA := dstBurstDecision(varA, elA.ID, pathA, "hba", approved, denied)
		if _, err := sendDSTHTTPReplyAndExpect(h, sid, brA, replyA, wantA == "ok", wantA); err != nil {
			return err
		}
		wantB, err := finishDSTHTTPBurstB(h, sid, brB, varB, pathB, approved, denied)
		if err != nil {
			return err
		}
		out = "hburst:" + wantA + "+" + wantB
		return nil
	})
	return out, err
}

func finishDSTHTTPBurstB(h http.Handler, sid string, brB *bufio.Reader, varB byte, pathB string, approved map[string]string, denied *[]string) (string, error) {
	elB, ok, err := dstReadNextSSEFrame(brB)
	if err != nil || !ok || elB.Method != protocol.MethodElicitationCreate {
		return "", fmt.Errorf("http burst B expected elicitation/create: ok=%v f=%+v err=%w", ok, elB, err)
	}
	wantB, replyB := dstBurstDecision(varB, elB.ID, pathB, "hbb", approved, denied)
	if _, err := sendDSTHTTPReplyAndExpect(h, sid, brB, replyB, wantB == "ok", wantB); err != nil {
		return "", err
	}
	return wantB, nil
}

func runDSTHTTPSiblingHalt(env *dstMCPEnv, h http.Handler, sid string, reqID int64, denied *[]string) (string, error) {
	path := "/work/halt-http.txt"
	*denied = append(*denied, path)
	rawCall, _ := dstMarshalFileWrite(reqID, path, "halt")
	rawRO, _ := dstMarshalReadOnlyNodes(reqID + 1)
	err := conc.RunWait(context.Background(), func(_ context.Context, n *conc.Nursery) error {
		br, el, err := startDSTHTTPElicit(n, h, sid, rawCall)
		if err != nil {
			return err
		}
		return triggerAndVerifyDSTHTTPHalt(env, h, sid, rawRO, br, el.idString())
	})
	if err != nil {
		return "", err
	}
	return "gate_halted", nil
}

func triggerAndVerifyDSTHTTPHalt(env *dstMCPEnv, h http.Handler, sid string, rawRO []byte, br *bufio.Reader, wantElID string) error {
	env.auditSink.SetBoundaryHook(func(b sim.AuditBoundary, _ security.OperationID) {
		if b == sim.AuditBoundaryAfterAuthorized {
			env.auditClust.SetENOSPC(true)
		}
	})
	_ = dstPostHTTPSync(h, sid, rawRO)
	if !env.eng.IsHalted() {
		env.auditSink.SetBoundaryHook(nil)
		env.auditClust.SetENOSPC(false)
		return errors.New("http sibling ENOSPC did not halt Engine")
	}
	fCancel, ok1, e1 := dstReadNextSSEFrame(br)
	fHalt, ok2, e2 := dstReadNextSSEFrame(br)
	env.auditSink.SetBoundaryHook(nil)
	env.auditClust.SetENOSPC(false)
	if err := assertDSTHTTPCancelFrame(fCancel, ok1, e1, wantElID, "http halt"); err != nil {
		return err
	}
	if e2 != nil || !ok2 || fHalt.Error == nil || fHalt.Error.Code != protocol.CodeGateHalted {
		return fmt.Errorf("http halt expected -32001 gate_halted: ok=%v f=%+v err=%w", ok2, fHalt, e2)
	}
	return nil
}
