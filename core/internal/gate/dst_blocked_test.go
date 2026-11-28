package gate_test

import (
	"context"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"strings"
	"testing"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/sim"
	"github.com/wentf9/xops-cli/core/ports"
)

// TestDST_GateBlockedCommandsAndPolicyDigestReplay 在全量确定性随机种子下验证：
//  1. 全部 PolicyProfile（含 DirectOperator）命中 UTF-8 Glob 黑名单或非法 UTF-8 均返回不可审批 ErrAuthorizationDenied；
//  2. BlockedCommands 策略收紧必改变 PolicyDigest 且旧 ApprovalEnvelope 重放必返回 ErrApprovalMismatch；
//  3. 两步审批 Step 2 夹带黑名单命令必被拒绝；
//  4. 审计流满足零孤儿不变量且绝不泄露任何 CommandTexts 原文，同时同一种子两次运行逐位确定。
func TestDST_GateBlockedCommandsAndPolicyDigestReplay(t *testing.T) {
	defer goleak.VerifyNone(t)
	seeds := resolveGateDSTSeeds(t, 0x30000)
	runSeedsParallel(t, seeds, func(seed uint64) error {
		d1, err := runBlockedCommandsDSTSeed(seed)
		if err != nil {
			return fmt.Errorf("run1: %w", err)
		}
		d2, err := runBlockedCommandsDSTSeed(seed)
		if err != nil {
			return fmt.Errorf("run2: %w", err)
		}
		if d1 != d2 {
			return fmt.Errorf("确定性审计摘要失配: %x != %x", d1, d2)
		}
		return nil
	})
}

func runBlockedCommandsDSTSeed(seed uint64) ([32]byte, error) {
	var zero [32]byte
	rng := sim.NewSeededRand(seed)
	clk := sim.NewSimClock(sim.DefaultBaseTime())
	cluster := sim.NewSimAuditCluster()
	ctx := context.Background()

	prof := pickDSTProfile(rng)
	polLoose, polTight, blockedCmd, err := buildDSTBlockedPolicies(rng, seed)
	if err != nil {
		return zero, err
	}
	if polLoose.Digest().Equal(polTight.Digest()) {
		return zero, errors.New("策略收紧后 PolicyDigest 未变化")
	}

	sinkLoose, err := cluster.NewSinkFromEntropy(rng)
	if err != nil {
		return zero, err
	}
	defer func() { _ = sinkLoose.Close() }()
	sinkTight, err := cluster.NewSinkFromEntropy(rng)
	if err != nil {
		return zero, err
	}
	defer func() { _ = sinkTight.Close() }()

	gLoose, err := gate.NewGate(gate.GateConfig{
		Profile: gate.PolicyProfileStrictAgent, Policy: polLoose, AuditSink: sinkLoose, Clock: clk, Entropy: rng,
	})
	if err != nil {
		return zero, err
	}
	gTight, err := gate.NewGate(gate.GateConfig{
		Profile: prof, Policy: polTight, AuditSink: sinkTight, Clock: clk, Entropy: rng,
	})
	if err != nil {
		return zero, err
	}

	bind, err := security.NewOperationBinding(security.OperationBindingSpec{
		Capability: security.CapabilityExecute, Tool: "terminal_exec", Action: "run", NodeID: "node-dst",
	})
	if err != nil {
		return zero, err
	}
	canaryPrefix := fmt.Sprintf("DST_CANARY_%d_", seed)

	if err := runDSTBlockedChecks(ctx, gLoose, gTight, bind, prof, blockedCmd, canaryPrefix, rng); err != nil {
		return zero, err
	}
	var noLiveOp security.OperationID
	entries := cluster.Entries()
	if err := verifyAuditInvariants(entries, noLiveOp, nil); err != nil {
		return zero, err
	}
	if err := verifyEntriesNoCanaryLeak(entries, canaryPrefix); err != nil {
		return zero, err
	}
	return cluster.Digest()
}

func pickDSTProfile(rng *sim.SeededRand) gate.PolicyProfileKind {
	switch rng.IntN(3) {
	case 0:
		return gate.PolicyProfileDirectOperator
	case 1:
		return gate.PolicyProfileStrictOperator
	default:
		return gate.PolicyProfileStrictAgent
	}
}

func buildDSTBlockedPolicies(rng *sim.SeededRand, seed uint64) (gate.GuardrailPolicy, gate.GuardrailPolicy, string, error) {
	var zero gate.GuardrailPolicy
	polLoose, err := gate.NewGuardrailPolicy(gate.GuardrailPolicySpec{
		ApprovalThreshold: security.RiskModerate,
		NoElicitFallback:  gate.NoElicitFallbackChallenge,
	})
	if err != nil {
		return zero, zero, "", err
	}
	patterns := []string{"*.sh", "curl*", "rm -rf *", "中文*危险"}
	// 确定性打乱模式并掺入重复项，验证排序去重稳定性。
	for i := len(patterns) - 1; i > 0; i-- {
		j := rng.IntN(i + 1)
		patterns[i], patterns[j] = patterns[j], patterns[i]
	}
	patterns = append(patterns, patterns[0])

	polTight, err := gate.NewGuardrailPolicy(gate.GuardrailPolicySpec{
		ApprovalThreshold: security.RiskModerate,
		NoElicitFallback:  gate.NoElicitFallbackChallenge,
		BlockedPatterns:   patterns,
	})
	if err != nil {
		return zero, zero, "", err
	}

	canary := fmt.Sprintf("DST_CANARY_%d_", seed)
	samples := []string{
		canary + "deploy.sh",
		"curl https://example.invalid/" + canary,
		"rm -rf /tmp/" + canary,
		"中文" + canary + "危险",
		canary + "bad\xffutf8",
	}
	return polLoose, polTight, samples[rng.IntN(len(samples))], nil
}

func runDSTBlockedChecks(
	ctx context.Context,
	gLoose, gTight *gate.Gate,
	bind security.OperationBinding,
	prof gate.PolicyProfileKind,
	blockedCmd, canaryPrefix string,
	rng *sim.SeededRand,
) error {
	// 1. 命中黑名单（或非法 UTF-8）：全部 Profile（含 DirectOperator）均返回不可审批 ErrAuthorizationDenied。
	denyReq, err := gate.NewGateRequest(gate.GateRequestSpec[security.CapExecute]{
		Binding:      bind,
		Risk:         security.RiskDangerous,
		CommandTexts: []string{"echo " + canaryPrefix + "benign", blockedCmd},
	})
	if err != nil {
		return err
	}
	ran := false
	denyErr := gate.WithAuthorized(ctx, gTight, denyReq, func(context.Context, gate.Authorized[security.CapExecute]) error {
		ran = true
		return nil
	})
	if ran || !errors.Is(denyErr, gate.ErrAuthorizationDenied) || errors.Is(denyErr, gate.ErrApprovalRequired) {
		return fmt.Errorf("profile=%s 黑名单命中期望不可审批 ErrAuthorizationDenied: ran=%v err=%w", prof, ran, denyErr)
	}
	if strings.Contains(denyErr.Error(), canaryPrefix) {
		return fmt.Errorf("拒绝错误泄露 CommandTexts: %q", denyErr.Error())
	}

	// 2. 跨策略重放：旧宽松策略签发的 ApprovalEnvelope 在收紧后的 Gate 上必须被拒绝。
	if err := runDSTCrossPolicyReplay(ctx, gLoose, gTight, bind, canaryPrefix, rng.Bool()); err != nil {
		return err
	}

	// 3. 非 DirectOperator 下验证 Step 1 良性签发挑战 -> Step 2 夹带黑名单命令必被拒绝。
	if prof != gate.PolicyProfileDirectOperator {
		if err := runDSTStep2CommandSmuggling(ctx, gTight, bind, blockedCmd, canaryPrefix); err != nil {
			return err
		}
	}

	// 4. 良性命令执行（低危直通）验证审计闭合与零泄露。
	allowReq, err := gate.NewGateRequest(gate.GateRequestSpec[security.CapExecute]{
		Binding:      bind,
		Risk:         security.RiskSafe,
		CommandTexts: []string{"cur -v " + canaryPrefix + "ok"},
	})
	if err != nil {
		return err
	}
	if err := gate.WithAuthorized(ctx, gTight, allowReq, func(context.Context, gate.Authorized[security.CapExecute]) error {
		return nil
	}); err != nil {
		return fmt.Errorf("良性命令应放行: %w", err)
	}
	return nil
}

func runDSTStep2CommandSmuggling(
	ctx context.Context,
	gTight *gate.Gate,
	bind security.OperationBinding,
	blockedCmd, canaryPrefix string,
) error {
	req1, err := gate.NewGateRequest(gate.GateRequestSpec[security.CapExecute]{
		Binding:      bind,
		Risk:         security.RiskModerate,
		CommandTexts: []string{"echo " + canaryPrefix + "benign_step1"},
	})
	if err != nil {
		return err
	}
	err1 := gate.WithAuthorized(ctx, gTight, req1, func(context.Context, gate.Authorized[security.CapExecute]) error {
		return errors.New("未审批不得执行")
	})
	ch, ok := errors.AsType[*gate.ApprovalChallengeError](err1)
	if !ok {
		return fmt.Errorf("良性中危命令应签发审批挑战: err=%w", err1)
	}
	resp, err := ports.NewApprovalDecisionResponse(security.VerdictAllow, ch.EnvelopeDigest(), "dst approve step1")
	if err != nil {
		return err
	}
	sub, err := gate.NewApprovalSubmission(gate.ApprovalSubmissionSpec{
		Envelope: algebraic.Some(ch.Envelope()),
		Response: resp,
	})
	if err != nil {
		return err
	}
	smuggleReq, err := gate.NewGateRequest(gate.GateRequestSpec[security.CapExecute]{
		OperationID:  algebraic.Some(ch.Envelope().OperationID()),
		Binding:      bind,
		Risk:         security.RiskModerate,
		CommandTexts: []string{blockedCmd},
		Approval:     algebraic.Some(sub),
	})
	if err != nil {
		return err
	}
	ran := false
	sErr := gate.WithAuthorized(ctx, gTight, smuggleReq, func(context.Context, gate.Authorized[security.CapExecute]) error {
		ran = true
		return nil
	})
	if ran || !errors.Is(sErr, gate.ErrAuthorizationDenied) {
		return fmt.Errorf("Step 2 夹带黑名单命令必须返回 ErrAuthorizationDenied: ran=%v err=%w", ran, sErr)
	}
	return nil
}

func runDSTCrossPolicyReplay(
	ctx context.Context,
	gLoose, gTight *gate.Gate,
	bind security.OperationBinding,
	canaryPrefix string,
	withEnvelope bool,
) error {
	req1, err := gate.NewGateRequest(gate.GateRequestSpec[security.CapExecute]{
		Binding:      bind,
		Risk:         security.RiskModerate,
		CommandTexts: []string{"echo " + canaryPrefix + "step1"},
	})
	if err != nil {
		return err
	}
	err1 := gate.WithAuthorized(ctx, gLoose, req1, func(context.Context, gate.Authorized[security.CapExecute]) error {
		return errors.New("未审批不得执行")
	})
	ch, ok := errors.AsType[*gate.ApprovalChallengeError](err1)
	if !ok {
		return fmt.Errorf("旧策略应签发审批挑战: err=%w", err1)
	}
	resp, err := ports.NewApprovalDecisionResponse(security.VerdictAllow, ch.EnvelopeDigest(), "dst approve")
	if err != nil {
		return err
	}
	subSpec := gate.ApprovalSubmissionSpec{Response: resp}
	if withEnvelope {
		subSpec.Envelope = algebraic.Some(ch.Envelope())
	}
	sub, err := gate.NewApprovalSubmission(subSpec)
	if err != nil {
		return err
	}
	replayReq, err := gate.NewGateRequest(gate.GateRequestSpec[security.CapExecute]{
		OperationID:  algebraic.Some(ch.Envelope().OperationID()),
		Binding:      bind,
		Risk:         security.RiskModerate,
		CommandTexts: []string{"echo " + canaryPrefix + "replay"},
		Approval:     algebraic.Some(sub),
	})
	if err != nil {
		return err
	}
	ran := false
	rErr := gate.WithAuthorized(ctx, gTight, replayReq, func(context.Context, gate.Authorized[security.CapExecute]) error {
		ran = true
		return nil
	})
	if ran || !errors.Is(rErr, gate.ErrApprovalMismatch) {
		return fmt.Errorf("跨策略旧信封重放必须返回 ErrApprovalMismatch: ran=%v err=%w", ran, rErr)
	}
	return nil
}

func verifyEntriesNoCanaryLeak(entries []ports.AuditEntry, canaryPrefix string) error {
	for _, entry := range entries {
		if strings.Contains(entry.Reason(), canaryPrefix) || strings.Contains(entry.ErrorCode(), canaryPrefix) {
			return fmt.Errorf("审计字段泄露 CommandTexts 金丝雀 %q", canaryPrefix)
		}
		raw, err := jsonv2.Marshal(entry)
		if err != nil {
			return err
		}
		if strings.Contains(string(raw), canaryPrefix) {
			return fmt.Errorf("审计 JSON 泄露 CommandTexts 金丝雀 %q", canaryPrefix)
		}
	}
	return nil
}
