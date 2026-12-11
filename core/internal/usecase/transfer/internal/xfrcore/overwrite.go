package xfrcore

import (
	"context"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/ports"
)

//xops:opaque
//xops:failclosed
type OverwritePolicy uint8

const (
	OverwriteUnset OverwritePolicy = iota
	OverwriteAsk
	OverwriteForce
	OverwriteNoClobber
	OverwriteSkip
)

func (p OverwritePolicy) IsValid() bool {
	return p <= OverwriteSkip
}

func (p OverwritePolicy) String() string {
	switch p {
	case OverwriteUnset:
		return "unset"
	case OverwriteAsk:
		return "ask"
	case OverwriteForce:
		return "force"
	case OverwriteNoClobber:
		return "no_clobber"
	case OverwriteSkip:
		return "skip"
	default:
		return "invalid"
	}
}

func ResolveOverwritePolicy(policy OverwritePolicy, noClobber bool) (OverwritePolicy, error) {
	if !policy.IsValid() {
		return OverwriteNoClobber, domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "OverwritePolicy"))
	}
	if noClobber && (policy == OverwriteForce || policy == OverwriteAsk || policy == OverwriteSkip) {
		return OverwriteNoClobber, domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonMutuallyExclusive, domi18n.Str("first", policy.String()), domi18n.Str("second", "NoClobber"))
	}
	if policy == OverwriteUnset && noClobber {
		return OverwriteNoClobber, nil
	}
	return policy, nil
}

func EffectiveNoClobber(policy OverwritePolicy, noClobber bool) bool {
	return noClobber || policy == OverwriteNoClobber
}

func (p OverwritePolicy) NeedsOverwriteCheck() bool {
	return p == OverwriteAsk || p == OverwriteNoClobber || p == OverwriteSkip
}

//xops:failclosed
type OverwriteDecision uint8

const (
	OverwriteDecisionInvalid OverwriteDecision = iota
	OverwriteDecisionOverwrite
	OverwriteDecisionSkip
	OverwriteDecisionOverwriteAll
	OverwriteDecisionSkipAll
	OverwriteDecisionAbort
)

type OverwritePromptFunc func(ctx context.Context, target string, multi bool) (OverwriteDecision, error)

func ParseOverwriteAnswer(raw string, multi bool) OverwriteDecision {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "y", "yes":
		return OverwriteDecisionOverwrite
	case "q", "quit":
		return OverwriteDecisionAbort
	case "a", "all":
		if multi {
			return OverwriteDecisionOverwriteAll
		}
		return OverwriteDecisionSkip
	case "s", "skip", "skip-all":
		if multi {
			return OverwriteDecisionSkipAll
		}
		return OverwriteDecisionSkip
	default:
		return OverwriteDecisionSkip
	}
}

type OverwriteDecider struct {
	policy       OverwritePolicy
	interaction  ports.InteractionPort
	promptFn     OverwritePromptFunc
	multi        bool
	overwriteAll bool
	skipAll      bool
}

func NewOverwriteDecider(policy OverwritePolicy, interaction ports.InteractionPort, promptFn OverwritePromptFunc, multi bool) *OverwriteDecider {
	return &OverwriteDecider{
		policy:      policy,
		interaction: interaction,
		promptFn:    promptFn,
		multi:       multi,
	}
}

func (d *OverwriteDecider) Decide(ctx context.Context, target string) (bool, error) {
	switch d.policy {
	case OverwriteUnset, OverwriteForce:
		return true, nil
	case OverwriteSkip:
		return false, nil
	case OverwriteNoClobber:
		return false, alreadyExistsErr(target)
	case OverwriteAsk:
		return d.decideAsk(ctx, target)
	default:
		return false, alreadyExistsErr(target)
	}
}

func (d *OverwriteDecider) decideAsk(ctx context.Context, target string) (bool, error) {
	if d.overwriteAll {
		return true, nil
	}
	if d.skipAll {
		return false, nil
	}
	dec, err := d.promptUser(ctx, target)
	if err != nil {
		return false, err
	}
	switch dec {
	case OverwriteDecisionOverwrite:
		return true, nil
	case OverwriteDecisionOverwriteAll:
		d.overwriteAll = true
		return true, nil
	case OverwriteDecisionSkip:
		return false, nil
	case OverwriteDecisionSkipAll:
		d.skipAll = true
		return false, nil
	default:
		return false, domi18n.EF(context.Canceled, domi18n.KeyUCTransferOverwriteAborted, domi18n.BoundStr("path", target))
	}
}

func (d *OverwriteDecider) promptUser(ctx context.Context, target string) (OverwriteDecision, error) {
	if d.promptFn != nil {
		return d.promptFn(ctx, target, d.multi)
	}
	if d.interaction == nil || !d.interaction.CanInteract() {
		return OverwriteDecisionInvalid, alreadyExistsErr(target)
	}
	bodyKey := domi18n.KeyUCTransferOverwriteSinglePrompt
	if d.multi {
		bodyKey = domi18n.KeyUCTransferOverwriteMultiPrompt
	}
	titleMsg := domi18n.NewMessage(domi18n.KeyUCTransferOverwriteTitle)
	bodyMsg := domi18n.NewMessage(bodyKey, domi18n.BoundStr("path", target))
	req, err := ports.NewTextPromptRequest(ports.TextPromptRequestSpec{
		Title:        titleMsg.Canonical(),
		Prompt:       bodyMsg.Canonical(),
		Subject:      target,
		AllowEmpty:   true,
		TitleMessage: algebraic.Some(titleMsg),
		BodyMessage:  algebraic.Some(bodyMsg),
	})
	if err != nil {
		return OverwriteDecisionInvalid, err
	}
	ans, err := d.interaction.PromptText(ctx, req)
	if err != nil {
		return OverwriteDecisionInvalid, err
	}
	return ParseOverwriteAnswer(ans, d.multi), nil
}

func alreadyExistsErr(target string) error {
	return domi18n.EF(ports.ErrAlreadyExists, domi18n.KeyCommonPathForbidden, domi18n.BoundStr("path", target), domi18n.Msg("reason", domi18n.NewMessage(domi18n.KeyUCTransferReasonNoClobber)))
}
