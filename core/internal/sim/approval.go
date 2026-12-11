package sim

import (
	"context"

	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/ports"
)

//xops:opaque
//xops:failclosed
type SimApprovalPort struct {
	simBase
	available    bool
	channel      ports.ApprovalChannel
	decision     ports.ApprovalDecisionKind
	comment      string
	promptErr    error
	tamperDigest bool
	onPrompt     func(context.Context, ports.ApprovalPromptRequest)
	promptCount  uint64
	lastReq      ports.ApprovalPromptRequest
}

var _ ports.ApprovalPort = (*SimApprovalPort)(nil)

func NewSimApprovalPort(available bool, channel ports.ApprovalChannel) *SimApprovalPort {
	return &SimApprovalPort{
		simBase:   newSimBase(nil),
		available: available,
		channel:   channel,
		decision:  ports.ApprovalDecisionDenied,
	}
}

func (a *SimApprovalPort) base() *simBase {
	if a == nil {
		return nil
	}
	return &a.simBase
}

func (a *SimApprovalPort) Faults() *FaultInjector { return a.base().Faults() }

func (a *SimApprovalPort) SetAvailable(available bool) {
	a.base().withLock(func() { a.available = available })
}
func (a *SimApprovalPort) SetChannel(channel ports.ApprovalChannel) {
	a.base().withLock(func() { a.channel = channel })
}
func (a *SimApprovalPort) SetDecision(decision ports.ApprovalDecisionKind) {
	a.base().withLock(func() { a.decision = decision })
}
func (a *SimApprovalPort) SetComment(comment string) {
	a.base().withLock(func() { a.comment = comment })
}
func (a *SimApprovalPort) SetError(err error) {
	a.base().withLock(func() { a.promptErr = err })
}
func (a *SimApprovalPort) SetTamperDigest(tamper bool) {
	a.base().withLock(func() { a.tamperDigest = tamper })
}
func (a *SimApprovalPort) SetOnPrompt(fn func(context.Context, ports.ApprovalPromptRequest)) {
	a.base().withLock(func() { a.onPrompt = fn })
}
func (a *SimApprovalPort) SetPolicy(decision ports.ApprovalDecisionKind, comment string, err error, tamper bool) {
	a.base().withLock(func() {
		a.decision, a.comment, a.promptErr, a.tamperDigest = decision, comment, err, tamper
	})
}

func (a *SimApprovalPort) PromptCount() uint64 {
	return withLockRet(a.base(), 0, func() uint64 { return a.promptCount })
}

func (a *SimApprovalPort) LastRequest() ports.ApprovalPromptRequest {
	var zero ports.ApprovalPromptRequest
	return withLockRet(a.base(), zero, func() ports.ApprovalPromptRequest { return a.lastReq })
}

func (a *SimApprovalPort) CanApprove() bool {
	return withLockRet(a.base(), false, func() bool { return a.available && a.channel.IsValid() })
}

func (a *SimApprovalPort) Channel() ports.ApprovalChannel {
	return withLockRet(a.base(), ports.ApprovalChannelInvalid, func() ports.ApprovalChannel {
		if !a.channel.IsValid() {
			return ports.ApprovalChannelInvalid
		}
		return a.channel
	})
}

func (a *SimApprovalPort) PromptApproval(ctx context.Context, req ports.ApprovalPromptRequest) (out ports.ApprovalDecisionResponse, err error) {
	if err = a.base().check(ctx, "approval.prompt", req.IsValid()); err != nil {
		return out, err
	}
	onPrompt, ok := a.beginPrompt(req)
	if !ok {
		return out, ports.ErrApprovalChannelUnavailable
	}
	if onPrompt != nil {
		onPrompt(ctx, req)
	}
	if err = ctx.Err(); err != nil {
		return out, err
	}
	cfg := a.snapshotPromptConfig()
	if !cfg.available || !cfg.channel.IsValid() {
		return out, ports.ErrApprovalChannelUnavailable
	}
	if cfg.promptErr != nil {
		return out, cfg.promptErr
	}
	dig, err := resolveApprovalDigest(req.EnvelopeDigest(), cfg.tamperDigest)
	if err != nil {
		return out, err
	}
	return ports.NewApprovalDecisionResponse(cfg.decision, dig, cfg.channel, cfg.comment)
}

type simApprovalSnapshot struct {
	available    bool
	channel      ports.ApprovalChannel
	decision     ports.ApprovalDecisionKind
	comment      string
	promptErr    error
	tamperDigest bool
}

func (a *SimApprovalPort) beginPrompt(req ports.ApprovalPromptRequest) (func(context.Context, ports.ApprovalPromptRequest), bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if !a.available || !a.channel.IsValid() {
		return nil, false
	}
	a.promptCount++
	a.lastReq = req
	return a.onPrompt, true
}

func (a *SimApprovalPort) snapshotPromptConfig() simApprovalSnapshot {
	a.mu.Lock()
	defer a.mu.Unlock()
	return simApprovalSnapshot{
		available:    a.available,
		channel:      a.channel,
		decision:     a.decision,
		comment:      a.comment,
		promptErr:    a.promptErr,
		tamperDigest: a.tamperDigest,
	}
}

func resolveApprovalDigest(dig security.Digest, tamper bool) (security.Digest, error) {
	if !tamper {
		return dig, nil
	}
	raw, ok := dig.Bytes()
	if !ok {
		var zero security.Digest
		return zero, ports.ErrInvalidArgument
	}
	raw[0] ^= 0xff
	return security.DigestFromSHA256(raw), nil
}
