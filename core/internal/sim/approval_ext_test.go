package sim_test

import (
	"context"
	"errors"
	"testing"

	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/core/internal/sim"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/core/ports/tck"
)

func TestSimApprovalPortAndDeniedPortTCK(t *testing.T) {
	defer tck.VerifyNoLeaks(t)

	t.Run("SimApprovalPort_MCPElicitation", func(t *testing.T) {
		tck.RunApprovalPortTCK(t, tck.ApprovalPortFactory{
			NewApprove: func(*testing.T) ports.ApprovalPort {
				p := sim.NewSimApprovalPort(true, ports.ApprovalChannelMCPElicitation)
				p.SetPolicy(ports.ApprovalDecisionApproved, "", nil, false)
				return p
			},
			NewApproveWithComment: func(_ *testing.T, comment string) ports.ApprovalPort {
				p := sim.NewSimApprovalPort(true, ports.ApprovalChannelMCPElicitation)
				p.SetPolicy(ports.ApprovalDecisionApproved, comment, nil, false)
				return p
			},
			NewDeny: func(*testing.T) ports.ApprovalPort {
				p := sim.NewSimApprovalPort(true, ports.ApprovalChannelMCPElicitation)
				p.SetPolicy(ports.ApprovalDecisionDenied, "operator declined", nil, false)
				return p
			},
			NewCancel: func(*testing.T) ports.ApprovalPort {
				p := sim.NewSimApprovalPort(true, ports.ApprovalChannelMCPElicitation)
				p.SetDecision(ports.ApprovalDecisionCanceled)
				return p
			},
			NewUnavailable: func(*testing.T) ports.ApprovalPort {
				return sim.NewSimApprovalPort(false, ports.ApprovalChannelMCPElicitation)
			},
			ExpectedChannel: ports.ApprovalChannelMCPElicitation,
		})
	})

	t.Run("DeniedApprovalPort", func(t *testing.T) {
		tck.RunApprovalPortTCK(t, tck.ApprovalPortFactory{
			NewUnavailable: func(*testing.T) ports.ApprovalPort {
				return ports.DeniedApprovalPort()
			},
		})
	})
}

func TestSimApprovalPortZeroTamperFaultAndHooks(t *testing.T) {
	defer tck.VerifyNoLeaks(t)
	ctx := context.Background()
	req := tck.MustApprovalPromptRequest(t, tck.NewDeterministicEntropy(111))

	assertSimApprovalZeroAndBadChannel(t, ctx, req)
	p := assertSimApprovalPolicyAndFaults(t, ctx, req)
	assertSimApprovalOnPromptHooks(t, ctx, p, req)
}

func assertSimApprovalZeroAndBadChannel(t *testing.T, ctx context.Context, req ports.ApprovalPromptRequest) {
	t.Helper()
	var zeroPort sim.SimApprovalPort
	var nilPort *sim.SimApprovalPort
	for _, p := range []*sim.SimApprovalPort{&zeroPort, nilPort} {
		p.SetAvailable(true)
		p.SetDecision(ports.ApprovalDecisionApproved)
		if p.CanApprove() || p.Channel() != ports.ApprovalChannelInvalid || p.PromptCount() != 0 || p.LastRequest().IsValid() || p.Faults() != nil {
			t.Fatal("零值或 nil SimApprovalPort 必须严格失败关闭")
		}
		if resp, err := p.PromptApproval(ctx, req); !errors.Is(err, sim.ErrSimNotInitialized) || resp.Approved() {
			t.Fatalf("未初始化 SimApprovalPort.PromptApproval = (%+v, %v), 期望 ErrSimNotInitialized", resp, err)
		}
	}

	badCh := sim.NewSimApprovalPort(true, ports.ApprovalChannelInvalid)
	if badCh.CanApprove() || badCh.Channel() != ports.ApprovalChannelInvalid {
		t.Fatal("channel=Invalid 的 SimApprovalPort 必须失败关闭")
	}
	if _, err := badCh.PromptApproval(ctx, req); !errors.Is(err, ports.ErrApprovalChannelUnavailable) {
		t.Fatalf("channel=Invalid PromptApproval = %v, 期望 ErrApprovalChannelUnavailable", err)
	}
}

func assertSimApprovalPolicyAndFaults(t *testing.T, ctx context.Context, req ports.ApprovalPromptRequest) *sim.SimApprovalPort {
	t.Helper()
	p := sim.NewSimApprovalPort(true, ports.ApprovalChannelTTY)
	defResp, err := p.PromptApproval(ctx, req)
	if err != nil || !defResp.Denied() || defResp.Approved() || p.PromptCount() != 1 || !p.LastRequest().Equal(req) {
		t.Fatalf("默认决策应为 Denied 并记录 PromptCount/LastRequest: resp=%+v err=%v count=%d", defResp, err, p.PromptCount())
	}
	p.SetPolicy(ports.ApprovalDecisionApproved, "tampered", nil, true)
	tampResp, err := p.PromptApproval(ctx, req)
	if err != nil || !tampResp.IsValid() || tampResp.EnvelopeDigest().Equal(req.EnvelopeDigest()) {
		t.Fatalf("tamperDigest=true 须产出与请求摘要不同的摘要: resp=%+v err=%v", tampResp, err)
	}

	p.SetTamperDigest(false)
	p.SetError(ports.ErrClosed)
	if _, err := p.PromptApproval(ctx, req); !errors.Is(err, ports.ErrClosed) {
		t.Fatalf("SetError 未生效: %v", err)
	}
	p.SetError(nil)
	p.Faults().InjectOnce("approval.prompt", sim.ErrFaultInjected)
	if _, err := p.PromptApproval(ctx, req); !errors.Is(err, sim.ErrFaultInjected) {
		t.Fatalf("FaultInjector 未生效: %v", err)
	}
	return p
}

func assertSimApprovalOnPromptHooks(t *testing.T, ctx context.Context, p *sim.SimApprovalPort, req ports.ApprovalPromptRequest) {
	t.Helper()
	p.SetDecision(ports.ApprovalDecisionDenied)
	p.SetOnPrompt(func(_ context.Context, gotReq ports.ApprovalPromptRequest) {
		if gotReq.Equal(req) {
			p.SetDecision(ports.ApprovalDecisionApproved)
			p.SetComment("approved-by-hook")
		}
	})
	hookResp, err := p.PromptApproval(ctx, req)
	if err != nil || !hookResp.Approved() || hookResp.Comment() != "approved-by-hook" {
		t.Fatalf("onPrompt 动态切换决策失败: resp=%+v err=%v", hookResp, err)
	}

	entered := make(chan struct{})
	p.SetOnPrompt(func(hCtx context.Context, _ ports.ApprovalPromptRequest) {
		close(entered)
		<-hCtx.Done()
	})
	waitCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	var promptErr error
	runErr := conc.RunWait(ctx, func(_ context.Context, n *conc.Nursery) error {
		if gErr := n.Go(func(context.Context) error {
			_, promptErr = p.PromptApproval(waitCtx, req)
			return nil
		}); gErr != nil {
			return gErr
		}
		return n.Go(func(c context.Context) error {
			select {
			case <-entered:
				cancel()
				return nil
			case <-c.Done():
				return c.Err()
			}
		})
	})
	if runErr != nil || !errors.Is(promptErr, context.Canceled) {
		t.Fatalf("阻塞 onPrompt 取消唤醒异常: runErr=%v promptErr=%v", runErr, promptErr)
	}
}

func TestSimApprovalPortConcurrentRace(t *testing.T) {
	defer tck.VerifyNoLeaks(t)
	ctx := context.Background()
	req := tck.MustApprovalPromptRequest(t, tck.NewDeterministicEntropy(119))
	p := sim.NewSimApprovalPort(true, ports.ApprovalChannelMCPElicitation)
	p.SetDecision(ports.ApprovalDecisionApproved)

	err := conc.RunWait(ctx, func(_ context.Context, n *conc.Nursery) error {
		for range 4 {
			if gErr := n.Go(func(c context.Context) error {
				return runConcurrentApprovalPrompts(c, p, req)
			}); gErr != nil {
				return gErr
			}
		}
		return n.Go(func(context.Context) error {
			runConcurrentApprovalMutations(p)
			return nil
		})
	})
	if err != nil {
		t.Fatalf("并发 PromptApproval + Set* 回归失败: %v", err)
	}
}

func runConcurrentApprovalPrompts(ctx context.Context, p *sim.SimApprovalPort, req ports.ApprovalPromptRequest) error {
	for range 30 {
		_ = p.CanApprove()
		_ = p.Channel()
		_ = p.PromptCount()
		_ = p.LastRequest()
		resp, err := p.PromptApproval(ctx, req)
		if err != nil {
			if !errors.Is(err, ports.ErrApprovalChannelUnavailable) || resp.Approved() {
				return err
			}
			continue
		}
		if !resp.IsValid() || !resp.Channel().IsValid() {
			return ports.ErrInvalidArgument
		}
	}
	return nil
}

func runConcurrentApprovalMutations(p *sim.SimApprovalPort) {
	decisions := []ports.ApprovalDecisionKind{
		ports.ApprovalDecisionApproved,
		ports.ApprovalDecisionDenied,
		ports.ApprovalDecisionCanceled,
	}
	channels := []ports.ApprovalChannel{
		ports.ApprovalChannelMCPElicitation,
		ports.ApprovalChannelTTY,
		ports.ApprovalChannelCustom,
	}
	for i := range 60 {
		p.SetAvailable(i%3 != 0)
		p.SetChannel(channels[i%len(channels)])
		p.SetDecision(decisions[i%len(decisions)])
		p.SetComment("race-comment")
		p.SetTamperDigest(i%5 == 0)
	}
}
