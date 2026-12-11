package engine_test

import (
	"bufio"
	"context"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"strconv"
	"time"

	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime/protocol"
	"github.com/wentf9/xops-cli/core/internal/sim"
)

func runDSTStdioScenario(env *dstMCPEnv, plan dstSeedPlan, approved map[string]string, denied *[]string) ([]string, error) {
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	var results []string
	err := conc.RunWait(context.Background(), func(_ context.Context, n *conc.Nursery) error {
		if gErr := n.Go(func(c context.Context) error {
			defer func() {
				_ = outW.Close()
				_ = inR.Close()
			}()
			return env.srv.ServeStdio(c, inR, outW)
		}); gErr != nil {
			return gErr
		}
		return n.Go(func(_ context.Context) error {
			defer func() {
				_ = inW.Close()
				_ = outR.Close()
			}()
			sc := bufio.NewScanner(outR)
			sc.Buffer(make([]byte, 0, 32*1024), 1<<20)
			var cErr error
			results, cErr = driveDSTStdioClient(env, plan, inW, sc, approved, denied)
			return cErr
		})
	})
	return results, err
}

func driveDSTStdioClient(env *dstMCPEnv, plan dstSeedPlan, inW io.Writer, sc *bufio.Scanner, approved map[string]string, denied *[]string) ([]string, error) {
	if err := dstStdioInit(inW, sc, plan.protoVer); err != nil {
		return nil, err
	}
	var results []string
	reqID := int64(10)
	for i, sp := range plan.steps {
		r, err := runDSTStdioStep(env, inW, sc, reqID, i, sp, approved, denied)
		if err != nil {
			return nil, err
		}
		results = append(results, r)
		reqID += 2
	}
	if plan.doBurst {
		r, err := runDSTStdioConcurrentBurst(inW, sc, reqID, plan.burstVarA, plan.burstVarB, approved, denied)
		if err != nil {
			return nil, err
		}
		results = append(results, r)
		reqID += 4
	}
	if plan.doSiblingHlt {
		r, err := runDSTStdioSiblingHalt(env, inW, sc, reqID, denied)
		if err != nil {
			return nil, err
		}
		results = append(results, r)
	}
	return results, nil
}

func dstStdioWrite(w io.Writer, obj any) error {
	raw, err := protocol.MarshalCanonical(obj)
	if err != nil {
		return err
	}
	_, err = w.Write(append(raw, '\n'))
	return err
}

func dstStdioRead(sc *bufio.Scanner) (engineSSEFrame, error) {
	if !sc.Scan() {
		if err := sc.Err(); err != nil {
			return engineSSEFrame{}, err
		}
		return engineSSEFrame{}, io.ErrUnexpectedEOF
	}
	var f engineSSEFrame
	if err := jsonv2.Unmarshal(sc.Bytes(), &f); err != nil {
		return engineSSEFrame{}, err
	}
	return f, nil
}

func dstStdioInit(inW io.Writer, sc *bufio.Scanner, ver string) error {
	if err := dstStdioWrite(inW, map[string]any{
		"jsonrpc": "2.0", "id": 1, "method": protocol.MethodInitialize,
		"params": map[string]any{
			"protocolVersion": ver,
			"capabilities":    map[string]any{"elicitation": map[string]any{"form": map[string]any{}}},
			"clientInfo":      map[string]any{"name": "dst-stdio", "version": "1.0"},
		},
	}); err != nil {
		return err
	}
	f, err := dstStdioRead(sc)
	if err != nil || f.Error != nil {
		return fmt.Errorf("stdio init failed: frame=%+v err=%w", f, err)
	}
	return nil
}

func runDSTStdioStep(env *dstMCPEnv, inW io.Writer, sc *bufio.Scanner, reqID int64, idx int, sp dstStepSpec, approved map[string]string, denied *[]string) (string, error) {
	path, content := fmt.Sprintf("/work/s-%d.txt", idx), fmt.Sprintf("stdio-val-%d", idx)
	if sp.kind == dstStepTOCTOU {
		path = "/work/link"
		if err := env.remoteFS.PutSymlink(env.linkPath, "/etc/app.conf"); err != nil {
			return "", err
		}
	}
	rawCall, err := dstMarshalFileWrite(reqID, path, content)
	if err != nil {
		return "", err
	}
	if _, err := inW.Write(append(rawCall, '\n')); err != nil {
		return "", err
	}
	el, err := dstStdioRead(sc)
	if err != nil || el.Method != protocol.MethodElicitationCreate {
		return "", fmt.Errorf("step %d expected elicitation/create, got frame=%+v err=%w", idx, el, err)
	}
	return resolveDSTStdioElicit(env, inW, sc, reqID, idx, sp, path, content, el, approved, denied)
}

func resolveDSTStdioElicit(
	env *dstMCPEnv,
	inW io.Writer,
	sc *bufio.Scanner,
	reqID int64,
	idx int,
	sp dstStepSpec,
	path, content string,
	el engineSSEFrame,
	approved map[string]string,
	denied *[]string,
) (string, error) {
	switch sp.kind {
	case dstStepApprove:
		approved[path] = content
		return sendDSTStdioReplyAndExpect(inW, sc, map[string]any{
			"jsonrpc": "2.0", "id": el.ID,
			"result": map[string]any{"action": "accept", "content": map[string]any{"confirm": true, "comment": fmt.Sprintf("ok-%d", idx)}},
		}, true, "ok")
	case dstStepDecline:
		*denied = append(*denied, path)
		return sendDSTStdioReplyAndExpect(inW, sc, map[string]any{"jsonrpc": "2.0", "id": el.ID, "result": map[string]any{"action": "decline"}}, false, "approval_rejected")
	case dstStepCancel:
		*denied = append(*denied, path)
		return sendDSTStdioReplyAndExpect(inW, sc, map[string]any{"jsonrpc": "2.0", "id": el.ID, "result": map[string]any{"action": "cancel"}}, false, "approval_canceled")
	case dstStepMalformed:
		*denied = append(*denied, path)
		reply, wantCode := dstBuildMaliciousReply(sp.variant, el.ID)
		return sendDSTStdioReplyAndExpect(inW, sc, reply, false, wantCode)
	case dstStepTTLExpiry:
		*denied = append(*denied, path)
		return finishDSTStdioTTL(env.clk, sc, el)
	case dstStepClientCancel:
		*denied = append(*denied, path)
		return finishDSTStdioClientCancel(env, inW, sc, reqID, el)
	case dstStepTOCTOU:
		if err := env.remoteFS.PutSymlink(env.linkPath, "/etc/shadow"); err != nil {
			return "", err
		}
		return sendDSTStdioReplyAndExpect(inW, sc, map[string]any{
			"jsonrpc": "2.0", "id": el.ID,
			"result": map[string]any{"action": "accept", "content": map[string]any{"confirm": true}},
		}, false, "scope_escalated")
	default:
		return "", fmt.Errorf("unexpected dstStep kind: %d", sp.kind)
	}
}

func sendDSTStdioReplyAndExpect(inW io.Writer, sc *bufio.Scanner, reply map[string]any, wantOK bool, wantCode string) (string, error) {
	if err := dstStdioWrite(inW, reply); err != nil {
		return "", err
	}
	return expectDSTStdioOutcome(sc, wantOK, wantCode)
}

func expectDSTStdioOutcome(sc *bufio.Scanner, wantOK bool, wantCode string) (string, error) {
	f, err := dstStdioRead(sc)
	if err != nil {
		return "", err
	}
	ok, code, err := dstDecodeCallOutcome(f)
	if err != nil {
		return "", err
	}
	if ok != wantOK || code != wantCode {
		return "", fmt.Errorf("stdio outcome mismatch: got (ok=%v, code=%q) want (ok=%v, code=%q)", ok, code, wantOK, wantCode)
	}
	return code, nil
}

func finishDSTStdioTTL(clk *sim.SimClock, sc *bufio.Scanner, el engineSSEFrame) (string, error) {
	if err := dstWaitTimers(clk, 2); err != nil {
		return "", err
	}
	clk.Advance(5 * time.Minute)
	cf, err := dstStdioRead(sc)
	if err != nil || cf.Method != protocol.MethodCancelledNote {
		return "", fmt.Errorf("stdio TTL expected notifications/cancelled, got %+v err=%w", cf, err)
	}
	cp, decErr := protocol.DecodeCancelledParams(cf.Params)
	if decErr != nil || cp.RequestID.String() != el.idString() {
		return "", fmt.Errorf("stdio TTL cancel requestId mismatch: got=%+v want=%q err=%w", cp, el.idString(), decErr)
	}
	return expectDSTStdioOutcome(sc, false, "approval_expired")
}

func finishDSTStdioClientCancel(env *dstMCPEnv, inW io.Writer, sc *bufio.Scanner, reqID int64, el engineSSEFrame) (string, error) {
	deniedCh := make(chan struct{}, 1)
	env.auditSink.SetBoundaryHook(func(b sim.AuditBoundary, _ security.OperationID) {
		if b == sim.AuditBoundaryAfterDenied {
			select {
			case deniedCh <- struct{}{}:
			default:
			}
		}
	})
	defer env.auditSink.SetBoundaryHook(nil)
	if err := dstStdioWrite(inW, map[string]any{
		"jsonrpc": "2.0", "method": protocol.MethodCancelledNote,
		"params": map[string]any{"requestId": reqID, "reason": "dst client cancel"},
	}); err != nil {
		return "", err
	}
	cf, err := dstStdioRead(sc)
	if err != nil || cf.Method != protocol.MethodCancelledNote {
		return "", fmt.Errorf("stdio client cancel expected server notifications/cancelled, got %+v err=%w", cf, err)
	}
	cp, decErr := protocol.DecodeCancelledParams(cf.Params)
	if decErr != nil || cp.RequestID.String() != el.idString() {
		return "", fmt.Errorf("stdio client cancel requestId mismatch: got=%+v want=%q err=%w", cp, el.idString(), decErr)
	}
	if err := waitDSTAuditSignal(deniedCh, "stdio client cancel AuditPhaseDenied"); err != nil {
		return "", err
	}
	pingID := reqID + 1
	if err := dstStdioWrite(inW, map[string]any{"jsonrpc": "2.0", "id": pingID, "method": protocol.MethodPing}); err != nil {
		return "", err
	}
	pf, err := dstStdioRead(sc)
	if err != nil || pf.Error != nil || pf.idString() != strconv.FormatInt(pingID, 10) {
		return "", fmt.Errorf("stdio post-cancel ping expected clean reply for %d, got %+v err=%w", pingID, pf, err)
	}
	return "client_cancelled", nil
}

func waitDSTAuditSignal(ch <-chan struct{}, label string) error {
	tm := time.NewTimer(5 * time.Second)
	defer tm.Stop()
	select {
	case <-ch:
		return nil
	case <-tm.C:
		return errors.New("timed out waiting for " + label)
	}
}

func runDSTStdioConcurrentBurst(inW io.Writer, sc *bufio.Scanner, baseID int64, varA, varB byte, approved map[string]string, denied *[]string) (string, error) {
	pathA, pathB := "/work/burst-a.txt", "/work/burst-b.txt"
	rawA, _ := dstMarshalFileWrite(baseID, pathA, "ba")
	rawB, _ := dstMarshalFileWrite(baseID+1, pathB, "bb")
	rawRO, _ := dstMarshalReadOnlyNodes(baseID + 2)
	elA, err := startDSTStdioElicit(inW, sc, rawA)
	if err != nil {
		return "", err
	}
	if err := writeStdioRawLines(inW, rawB, rawRO); err != nil {
		return "", err
	}
	if roF, rErr := dstStdioRead(sc); rErr != nil || roF.idString() != strconv.FormatInt(baseID+2, 10) {
		return "", fmt.Errorf("burst RO expected fast-path reply before approval, got %+v err=%w", roF, rErr)
	}
	wantA, replyA := dstBurstDecision(varA, elA.ID, pathA, "ba", approved, denied)
	if err := dstStdioWrite(inW, replyA); err != nil {
		return "", err
	}
	elB, err := waitDSTStdioResAAndElB(sc, baseID, wantA)
	if err != nil {
		return "", err
	}
	wantB, replyB := dstBurstDecision(varB, elB.ID, pathB, "bb", approved, denied)
	if _, err := sendDSTStdioReplyAndExpect(inW, sc, replyB, wantB == "ok", wantB); err != nil {
		return "", err
	}
	return "burst:" + wantA + "+" + wantB, nil
}

func startDSTStdioElicit(inW io.Writer, sc *bufio.Scanner, rawCall []byte) (engineSSEFrame, error) {
	if _, err := inW.Write(append(rawCall, '\n')); err != nil {
		return engineSSEFrame{}, err
	}
	el, err := dstStdioRead(sc)
	if err != nil || el.Method != protocol.MethodElicitationCreate {
		return engineSSEFrame{}, fmt.Errorf("expected elicitation/create, got %+v err=%w", el, err)
	}
	return el, nil
}

func writeStdioRawLines(inW io.Writer, frames ...[]byte) error {
	for _, raw := range frames {
		if _, err := inW.Write(append(raw, '\n')); err != nil {
			return err
		}
	}
	return nil
}

func waitDSTStdioResAAndElB(sc *bufio.Scanner, idA int64, wantA string) (engineSSEFrame, error) {
	var gotResA, gotElB bool
	var elB engineSSEFrame
	idAStr := strconv.FormatInt(idA, 10)
	for !gotResA || !gotElB {
		f, rErr := dstStdioRead(sc)
		if rErr != nil {
			return engineSSEFrame{}, rErr
		}
		if f.Method == protocol.MethodElicitationCreate {
			elB, gotElB = f, true
			continue
		}
		if f.idString() == idAStr {
			if _, code, dErr := dstDecodeCallOutcome(f); dErr != nil || code != wantA {
				return engineSSEFrame{}, fmt.Errorf("burst A outcome mismatch: got=%q want=%q err=%w", code, wantA, dErr)
			}
			gotResA = true
		}
	}
	return elB, nil
}

func runDSTStdioSiblingHalt(env *dstMCPEnv, inW io.Writer, sc *bufio.Scanner, reqID int64, denied *[]string) (string, error) {
	path := "/work/halt-stdio.txt"
	*denied = append(*denied, path)
	rawCall, _ := dstMarshalFileWrite(reqID, path, "halt")
	el, err := startDSTStdioElicit(inW, sc, rawCall)
	if err != nil {
		return "", err
	}
	env.auditSink.SetBoundaryHook(func(b sim.AuditBoundary, _ security.OperationID) {
		if b == sim.AuditBoundaryAfterAuthorized {
			env.auditClust.SetENOSPC(true)
		}
	})
	roID := reqID + 1
	rawRO, _ := dstMarshalReadOnlyNodes(roID)
	if _, err := inW.Write(append(rawRO, '\n')); err != nil {
		return "", err
	}
	waitErr := waitDSTStdioHaltFrames(sc, el.idString(), strconv.FormatInt(reqID, 10), strconv.FormatInt(roID, 10))
	env.auditSink.SetBoundaryHook(nil)
	env.auditClust.SetENOSPC(false)
	if waitErr != nil {
		return "", waitErr
	}
	if !env.eng.IsHalted() {
		return "", errors.New("stdio sibling ENOSPC did not halt Engine")
	}
	return "gate_halted", nil
}

func waitDSTStdioHaltFrames(sc *bufio.Scanner, elID, reqIDStr, roIDStr string) error {
	var sawCancel, sawReqHalt, sawROHalt bool
	for !sawCancel || !sawReqHalt || !sawROHalt {
		f, err := dstStdioRead(sc)
		if err != nil {
			return err
		}
		switch {
		case f.Method == protocol.MethodCancelledNote:
			if cp, dErr := protocol.DecodeCancelledParams(f.Params); dErr != nil || cp.RequestID.String() != elID {
				return fmt.Errorf("stdio halt cancel mismatch: %+v want=%q err=%w", cp, elID, dErr)
			}
			sawCancel = true
		case f.idString() == reqIDStr && f.Error != nil && f.Error.Code == protocol.CodeGateHalted:
			sawReqHalt = true
		case f.idString() == roIDStr && f.Error != nil && f.Error.Code == protocol.CodeGateHalted:
			sawROHalt = true
		default:
			return fmt.Errorf("stdio halt unexpected frame: %+v", f)
		}
	}
	return nil
}
