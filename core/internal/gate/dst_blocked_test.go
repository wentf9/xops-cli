package gate_test

import (
	"context"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"strings"
	"testing"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/sim"
	"github.com/wentf9/xops-cli/core/ports"
)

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
	})
	if err != nil {
		return zero, zero, "", err
	}
	patterns := []string{"*.sh", "curl*", "rm -rf *", "中文*危险"}
	for i := len(patterns) - 1; i > 0; i-- {
		j := rng.IntN(i + 1)
		patterns[i], patterns[j] = patterns[j], patterns[i]
	}
	patterns = append(patterns, patterns[0])

	polTight, err := gate.NewGuardrailPolicy(gate.GuardrailPolicySpec{
		ApprovalThreshold: security.RiskModerate,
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

	if err := runDSTApprovalChannelAndDigestCheck(ctx, gLoose, gTight, bind, canaryPrefix, rng.Bool()); err != nil {
		return err
	}

	if prof != gate.PolicyProfileDirectOperator {
		if err := runDSTSyncApprovalCheck(ctx, gTight, bind, canaryPrefix, rng.Bool()); err != nil {
			return err
		}
	}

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

func runDSTSyncApprovalCheck(
	ctx context.Context,
	gTight *gate.Gate,
	bind security.OperationBinding,
	canaryPrefix string,
	approve bool,
) error {
	ap := sim.NewSimApprovalPort(true, ports.ApprovalChannelMCPElicitation)
	if approve {
		ap.SetDecision(ports.ApprovalDecisionApproved)
	} else {
		ap.SetDecision(ports.ApprovalDecisionCanceled)
	}
	req, err := gate.NewGateRequest(gate.GateRequestSpec[security.CapExecute]{
		Binding:      bind,
		Risk:         security.RiskModerate,
		CommandTexts: []string{"echo " + canaryPrefix + "sync_approval"},
		Approver:     ap,
	})
	if err != nil {
		return err
	}
	ran := false
	err = gate.WithAuthorized(ctx, gTight, req, func(context.Context, gate.Authorized[security.CapExecute]) error {
		ran = true
		return nil
	})
	if approve {
		if err != nil || !ran {
			return fmt.Errorf("同步审批同意应放行: ran=%v err=%w", ran, err)
		}
		return nil
	}
	if ran || !errors.Is(err, gate.ErrApprovalCanceled) || !errors.Is(err, gate.ErrApprovalRejected) {
		return fmt.Errorf("同步审批取消必须返回 ErrApprovalCanceled+ErrApprovalRejected: ran=%v err=%w", ran, err)
	}
	return nil
}

func runDSTApprovalChannelAndDigestCheck(
	ctx context.Context,
	gLoose, gTight *gate.Gate,
	bind security.OperationBinding,
	canaryPrefix string,
	useDeniedPort bool,
) error {
	var approver ports.ApprovalPort
	if useDeniedPort {
		approver = ports.DeniedApprovalPort()
	}
	noChanReq, err := gate.NewGateRequest(gate.GateRequestSpec[security.CapExecute]{
		Binding:      bind,
		Risk:         security.RiskModerate,
		CommandTexts: []string{"echo " + canaryPrefix + "no_channel"},
		Approver:     approver,
	})
	if err != nil {
		return err
	}
	err1 := gate.WithAuthorized(ctx, gLoose, noChanReq, func(context.Context, gate.Authorized[security.CapExecute]) error {
		return errors.New("无通道不得执行")
	})
	if !errors.Is(err1, gate.ErrApprovalRequired) || !errors.Is(err1, ports.ErrApprovalChannelUnavailable) {
		return fmt.Errorf("无审批通道必须返回 ErrApprovalRequired+ErrApprovalChannelUnavailable: err=%w", err1)
	}
	ap := sim.NewSimApprovalPort(true, ports.ApprovalChannelTTY)
	ap.SetDecision(ports.ApprovalDecisionDenied)
	checkReq, err := gate.NewGateRequest(gate.GateRequestSpec[security.CapExecute]{
		Binding:      bind,
		Risk:         security.RiskModerate,
		CommandTexts: []string{"echo " + canaryPrefix + "digest_bind"},
		Approver:     ap,
	})
	if err != nil {
		return err
	}
	_ = gate.WithAuthorized(ctx, gLoose, checkReq, func(context.Context, gate.Authorized[security.CapExecute]) error { return nil })
	lastReq := ap.LastRequest()
	pd, hasPD := lastReq.Envelope().PolicyDigest().Get()
	if !hasPD || !pd.Equal(gLoose.Policy().Digest()) || pd.Equal(gTight.Policy().Digest()) {
		return errors.New("审批信封 PolicyDigest 锚定失配")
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
