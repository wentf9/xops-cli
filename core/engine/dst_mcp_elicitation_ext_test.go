package engine_test

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"slices"
	"testing"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/internal/mcpruntime/protocol"
	"github.com/wentf9/xops-cli/core/internal/sim"
)

type dstStepKind uint8

const (
	dstStepApprove dstStepKind = iota
	dstStepDecline
	dstStepCancel
	dstStepMalformed
	dstStepTTLExpiry
	dstStepClientCancel
	dstStepTOCTOU
)

type dstMCPOutcome struct {
	results     []string
	auditDigest [sha256.Size]byte
}

type dstSeedPlan struct {
	useHTTP      bool
	protoVer     string
	steps        []dstStepSpec
	doBurst      bool
	burstVarA    byte
	burstVarB    byte
	doSiblingHlt bool
}

type dstStepSpec struct {
	kind    dstStepKind
	variant byte
}

func TestDST_MCPElicitationInvariants(t *testing.T) {
	defer goleak.VerifyNone(t)
	seeds := resolveEngineDSTSeeds(t, 202623000)
	runEngineSeedsParallel(t, seeds, func(seed uint64) error {
		_, err := runSingleMCPElicitationDST(seed, true)
		return err
	})
}

func TestDST_MCPElicitationDeterministicReplay(t *testing.T) {
	defer goleak.VerifyNone(t)
	seeds := resolveEngineDSTSeeds(t, 202623900)
	if len(seeds) > 128 {
		seeds = seeds[:128]
	}
	runEngineSeedsParallel(t, seeds, func(seed uint64) error {
		r1, err := runSingleMCPElicitationDST(seed, false)
		if err != nil {
			return fmt.Errorf("run#1: %w", err)
		}
		r2, err := runSingleMCPElicitationDST(seed, false)
		if err != nil {
			return fmt.Errorf("run#2: %w", err)
		}
		if !slices.Equal(r1.results, r2.results) {
			return fmt.Errorf("双跑结果序列不一致: run1=%v run2=%v", r1.results, r2.results)
		}
		if r1.auditDigest != r2.auditDigest {
			return fmt.Errorf("双跑审计序列摘要不一致: run1=%x run2=%x", r1.auditDigest, r2.auditDigest)
		}
		return nil
	})
}

func buildDSTSeedPlan(seed uint64, allowBurst bool) dstSeedPlan {
	rng := sim.NewSeededRand(seed ^ 0x9e3779b97f4a7c15)
	var buf [12]byte
	_, _ = rng.Read(buf[:])
	ver := protocol.LatestProtocolVersion
	if (buf[0]>>1)&1 == 1 {
		ver = protocol.ProtocolVersion20250618
	}
	steps := make([]dstStepSpec, 3)
	for i := range steps {
		steps[i] = dstStepSpec{
			kind:    dstStepKind(buf[1+i*2] % 7),
			variant: buf[2+i*2],
		}
	}
	return dstSeedPlan{
		useHTTP:      buf[0]&1 == 1,
		protoVer:     ver,
		steps:        steps,
		doBurst:      allowBurst && (buf[7]&1 == 1),
		burstVarA:    buf[8],
		burstVarB:    buf[9],
		doSiblingHlt: (buf[10] % 4) == 0,
	}
}

func runSingleMCPElicitationDST(seed uint64, allowBurst bool) (dstMCPOutcome, error) {
	plan := buildDSTSeedPlan(seed, allowBurst)
	env, err := newDSTMCPEnv(seed)
	if err != nil {
		return dstMCPOutcome{}, err
	}
	approved := make(map[string]string)
	var denied, results []string

	var runErr error
	if plan.useHTTP {
		results, runErr = runDSTHTTPScenario(env, plan, approved, &denied)
	} else {
		results, runErr = runDSTStdioScenario(env, plan, approved, &denied)
	}
	closeErr := env.close()
	if runErr != nil {
		return dstMCPOutcome{}, errors.Join(runErr, closeErr)
	}
	if closeErr != nil {
		return dstMCPOutcome{}, closeErr
	}
	dig, invErr := verifyDSTAuditAndFSInvariants(env, approved, denied, plan.doSiblingHlt)
	if invErr != nil {
		return dstMCPOutcome{}, invErr
	}
	if !plan.doSiblingHlt {
		rep, recErr := env.auditClust.ReconcileCrashedAudits(context.Background(), env.clk.Now())
		if recErr != nil || len(rep.AbortedOperations()) != 0 {
			return dstMCPOutcome{}, fmt.Errorf("非熔断种子期望 0 孤儿崩溃审计，实际 rep=%+v err=%w", rep, recErr)
		}
	}
	return dstMCPOutcome{results: results, auditDigest: dig}, nil
}

func dstBurstDecision(v byte, id any, path, content string, approved map[string]string, denied *[]string) (string, map[string]any) {
	switch v % 3 {
	case 0:
		approved[path] = content
		return "ok", map[string]any{"jsonrpc": "2.0", "id": id, "result": map[string]any{"action": "accept", "content": map[string]any{"confirm": true}}}
	case 1:
		*denied = append(*denied, path)
		return "approval_rejected", map[string]any{"jsonrpc": "2.0", "id": id, "result": map[string]any{"action": "decline"}}
	default:
		*denied = append(*denied, path)
		return "approval_canceled", map[string]any{"jsonrpc": "2.0", "id": id, "result": map[string]any{"action": "cancel"}}
	}
}
