package dial

import (
	"context"
	"strings"
	"unicode/utf8"

	"golang.org/x/crypto/ssh"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/ports"
)

const maxInteractivePromptBytes = 512

type kiQuestionAction uint8

const (
	kiActionLiteral kiQuestionAction = iota
	kiActionVaultSecret
	kiActionPromptSecret
)

type kiQuestionPlan struct {
	action    kiQuestionAction
	answer    string
	secretRef secret.Ref
	promptReq ports.SecretPromptRequest
}

func (d *Dialer) buildKeyboardInteractiveAuth(
	ctx context.Context,
	hop plan.HopSpec,
	ki *inventory.AuthKeyboardInteractive,
	loginPassRef algebraic.Option[secret.Ref],
	pauseDeadline func() func(),
	stager *hopSecretStager,
) ssh.AuthMethod {
	rules := ki.Rules()
	rounds := 0
	questionRounds := 0
	var pendingBanner string
	promptAttempts := make(map[string]int)
	pause := normalizePauseDeadline(pauseDeadline)
	return ssh.KeyboardInteractive(func(name string, instruction string, questions []string, echos []bool) ([]string, error) {
		rounds++
		if err := checkKIRoundLimit(ctx, rounds, len(questions)); err != nil {
			return nil, err
		}
		effectiveInstr, hasQuestions := advanceKIRoundState(joinKIBanner(name, instruction), questions, &pendingBanner, &questionRounds, stager)
		if !hasQuestions {
			return nil, nil
		}
		answers := make([]string, len(questions))
		for i, q := range questions {
			promptKey := strings.TrimSpace(q)
			promptAttempts[promptKey]++
			qp, err := d.planKIQuestion(ctx, hop, rules, loginPassRef, effectiveInstr, q, echoAt(echos, i), promptAttempts[promptKey], pause)
			if err != nil {
				return nil, err
			}
			var fillErr error
			switch qp.action {
			case kiActionLiteral:
				answers[i] = qp.answer
			case kiActionVaultSecret:
				fillErr = d.vault.WithSecret(ctx, qp.secretRef, func(box *secret.SecretBox) error {
					return box.Use(func(plain []byte) error {
						answers[i] = string(plain)
						return nil
					})
				})
			case kiActionPromptSecret:
				resume := pause()
				canStage := isEligibleStaticKIPassword(questionRounds, len(questions), effectiveInstr, q)
				fillErr = d.interaction.PromptSecret(ctx, qp.promptReq, func(box *secret.SecretBox) error {
					stageKIPasswordIfEligible(stager, canStage, box)
					return box.Use(func(plain []byte) error {
						answers[i] = string(plain)
						return nil
					})
				})
				resume()
			}
			if fillErr != nil {
				return nil, fillErr
			}
		}
		return answers, nil
	})
}

func advanceKIRoundState(roundBanner string, questions []string, pendingBanner *string, questionRounds *int, stager *hopSecretStager) (string, bool) {
	if len(questions) == 0 {
		*pendingBanner = appendBoundedBanner(*pendingBanner, roundBanner)
		return "", false
	}
	*questionRounds++
	if *questionRounds > 1 || len(questions) != 1 {
		stager.disqualifyCurrentKI()
	}
	effectiveInstr := joinKIBanner(*pendingBanner, roundBanner)
	*pendingBanner = ""
	return effectiveInstr, true
}

func isEligibleStaticKIPassword(questionRounds, questionCount int, effectiveInstr, prompt string) bool {
	return questionRounds == 1 && questionCount == 1 && isStaticKIPasswordPrompt(effectiveInstr, prompt)
}

func stageKIPasswordIfEligible(
	stager *hopSecretStager,
	eligible bool,
	//xops:borrowed
	box *secret.SecretBox,
) {
	if eligible {
		stager.stageKIPassword(box)
	}
}

func normalizePauseDeadline(fn func() func()) func() func() {
	noop := func() {}
	if fn == nil {
		return func() func() { return noop }
	}
	return func() func() {
		if resume := fn(); resume != nil {
			return resume
		}
		return noop
	}
}

func joinKIBanner(a, b string) string {
	ta := strings.TrimSpace(a)
	tb := strings.TrimSpace(b)
	switch {
	case ta == "":
		return tb
	case tb == "" || tb == ta:
		return ta
	default:
		return ta + "\n" + tb
	}
}

func appendBoundedBanner(prev, next string) string {
	combined := joinKIBanner(prev, next)
	if len(combined) > maxKIBannerBytes {
		return combined[:maxKIBannerBytes]
	}
	return combined
}

func checkKIRoundLimit(ctx context.Context, rounds, questionCount int) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if rounds > maxKIChallengeRounds || questionCount > maxKIQuestionsPerRound {
		return domi18n.EF(ports.ErrAuthFailed, domi18n.KeyCommonLimitExceeded)
	}
	return nil
}

func echoAt(echos []bool, idx int) bool {
	return idx >= 0 && idx < len(echos) && echos[idx]
}

func (d *Dialer) planKIQuestion(
	ctx context.Context,
	hop plan.HopSpec,
	rules []inventory.ChallengeRule,
	loginPassRef algebraic.Option[secret.Ref],
	instruction, prompt string,
	echo bool,
	attempt int,
	pauseDeadline func() func(),
) (kiQuestionPlan, error) {
	if attempt > 1 {
		return d.planInteractiveKIQuestion(ctx, hop, instruction, prompt, echo, pauseDeadline)
	}
	rule, matched := matchChallengeRule(rules, instruction, prompt)
	if !matched {
		return d.planInteractiveKIQuestion(ctx, hop, instruction, prompt, echo, pauseDeadline)
	}
	return d.planMatchedRuleKIQuestion(ctx, rule, loginPassRef)
}

func (d *Dialer) planInteractiveKIQuestion(ctx context.Context, hop plan.HopSpec, instruction, prompt string, echo bool, pauseDeadline func() func()) (kiQuestionPlan, error) {
	if hop.Transport().BatchMode() || d.interaction == nil {
		return kiQuestionPlan{}, domi18n.EF(ports.ErrAuthFailed, domi18n.KeyDialChallengeUnmatched, domi18n.BoundStr("prompt", prompt))
	}
	if !echo {
		if !ports.CanPromptSecret(d.interaction) {
			return kiQuestionPlan{}, domi18n.EF(ports.ErrAuthFailed, domi18n.KeyDialChallengeUnmatched, domi18n.BoundStr("prompt", prompt))
		}
		req, err := newChallengeSecretPrompt(formatHopPromptSubject(hop), instruction, prompt)
		if err != nil {
			return kiQuestionPlan{}, err
		}
		return kiQuestionPlan{action: kiActionPromptSecret, promptReq: req}, nil
	}
	if !d.interaction.CanInteract() {
		return kiQuestionPlan{}, domi18n.EF(ports.ErrAuthFailed, domi18n.KeyDialChallengeUnmatched, domi18n.BoundStr("prompt", prompt))
	}
	if pauseDeadline != nil {
		if resume := pauseDeadline(); resume != nil {
			defer resume()
		}
	}
	reply, err := d.promptInteractiveText(ctx, formatHopPromptSubject(hop), instruction, prompt)
	if err != nil {
		return kiQuestionPlan{}, err
	}
	return kiQuestionPlan{action: kiActionLiteral, answer: reply}, nil
}

func buildEmptyPromptChallengeBody(cleanInstr string) domi18n.Message {
	if cleanInstr == "" {
		return domi18n.NewMessage(domi18n.KeyInteractChallengeResponse)
	}
	budget := maxInteractivePromptBytes - len(domi18n.KeyInteractChallengeBannerResponse) - len(domi18n.CanonicalFallback(domi18n.KeyInteractChallengeBannerResponse))
	banner := strings.TrimSpace(truncateUTF8Bytes(cleanInstr, budget))
	if banner == "" {
		return domi18n.NewMessage(domi18n.KeyInteractChallengeResponse)
	}
	return domi18n.NewMessage(domi18n.KeyInteractChallengeBannerResponse, domi18n.BoundStr("banner", banner))
}

func formatNonEmptyKIPrompt(cleanInstr, cleanPrompt string) string {
	cleanPrompt = strings.TrimSpace(truncateUTF8Bytes(cleanPrompt, maxInteractivePromptBytes))
	if cleanInstr == "" {
		return cleanPrompt
	}
	const sep = " | "
	budget := maxInteractivePromptBytes - len(cleanPrompt) - len(sep)
	if budget <= 0 {
		return cleanPrompt
	}
	cleanInstr = strings.TrimSpace(truncateUTF8Bytes(cleanInstr, budget))
	if cleanInstr == "" {
		return cleanPrompt
	}
	return cleanInstr + sep + cleanPrompt
}

func truncateUTF8Bytes(s string, maxBytes int) string {
	if len(s) <= maxBytes {
		return s
	}
	if maxBytes <= 0 {
		return ""
	}
	cut := maxBytes
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut]
}

func (d *Dialer) planMatchedRuleKIQuestion(ctx context.Context, rule inventory.ChallengeRule, loginPassRef algebraic.Option[secret.Ref]) (kiQuestionPlan, error) {
	switch r := rule.(type) {
	case *inventory.RuleTOTP:
		code, err := d.computeTOTPFromVault(ctx, r.TOTPSecretRef())
		if err != nil {
			return kiQuestionPlan{}, err
		}
		return kiQuestionPlan{action: kiActionLiteral, answer: code}, nil
	case *inventory.RuleSecretRef:
		if d.vault == nil {
			return kiQuestionPlan{}, domi18n.EF(ports.ErrAuthFailed, domi18n.KeyCommonMissingDep, domi18n.Str("component", "SecretVault"))
		}
		return kiQuestionPlan{action: kiActionVaultSecret, secretRef: r.SecretRef()}, nil
	case *inventory.RuleLoginPassword:
		ref, hasRef := loginPassRef.Get()
		if !hasRef || d.vault == nil {
			return kiQuestionPlan{}, domi18n.EF(ports.ErrAuthFailed, domi18n.KeyDialLoginPasswordUnavail)
		}
		return kiQuestionPlan{action: kiActionVaultSecret, secretRef: ref}, nil
	case *inventory.RuleCommand:
		ans, err := d.runChallengeCommand(ctx, r)
		if err != nil {
			return kiQuestionPlan{}, err
		}
		return kiQuestionPlan{action: kiActionLiteral, answer: ans}, nil
	default:
		return kiQuestionPlan{}, domi18n.EF(ports.ErrAuthFailed, domi18n.KeyCommonUnsupportedVariant, domi18n.Str("type", "ChallengeRule"))
	}
}

func buildChallengePromptParts(instruction, prompt string) (string, domi18n.Message, string, algebraic.Option[domi18n.Message]) {
	titleMsg := domi18n.NewMessage(domi18n.KeyInteractSSHChallengeTitle)
	cleanPrompt := strings.TrimSpace(security.SanitizePromptText(prompt))
	cleanInstr := strings.TrimSpace(security.SanitizePromptText(instruction))
	if cleanPrompt == "" {
		bodyMsg := buildEmptyPromptChallengeBody(cleanInstr)
		return titleMsg.Canonical(), titleMsg, bodyMsg.Canonical(), algebraic.Some(bodyMsg)
	}
	return titleMsg.Canonical(), titleMsg, formatNonEmptyKIPrompt(cleanInstr, cleanPrompt), algebraic.None[domi18n.Message]()
}

func newChallengeSecretPrompt(subject, instruction, prompt string) (ports.SecretPromptRequest, error) {
	title, titleMsg, body, bodyMsg := buildChallengePromptParts(instruction, prompt)
	return ports.NewSecretPromptRequest(ports.SecretPromptRequestSpec{
		Title:        title,
		Prompt:       body,
		Subject:      subject,
		AllowEmpty:   true,
		AllowAskpass: true,
		TitleMessage: algebraic.Some(titleMsg),
		BodyMessage:  bodyMsg,
	})
}

func (d *Dialer) promptInteractiveText(ctx context.Context, subject, instruction, prompt string) (string, error) {
	title, titleMsg, body, bodyMsg := buildChallengePromptParts(instruction, prompt)
	req, err := ports.NewTextPromptRequest(ports.TextPromptRequestSpec{
		Title:        title,
		Prompt:       body,
		Subject:      subject,
		AllowEmpty:   true,
		TitleMessage: algebraic.Some(titleMsg),
		BodyMessage:  bodyMsg,
	})
	if err != nil {
		return "", err
	}
	return d.interaction.PromptText(ctx, req)
}

func (d *Dialer) runChallengeCommand(ctx context.Context, rule *inventory.RuleCommand) (string, error) {
	if d.process == nil {
		return "", domi18n.EF(ports.ErrAuthFailed, domi18n.KeyCommonMissingDep, domi18n.Str("component", "ProcessPort"))
	}
	spec, err := ports.NewProcessSpec(ports.ProcessSpecInput{
		Command: rule.Command(),
		Args:    rule.Args(),
		Timeout: rule.Timeout(),
	})
	if err != nil {
		return "", err
	}
	res, err := d.process.Run(ctx, spec, nil)
	if err != nil {
		return "", domi18n.WrapS(ports.ErrAuthFailed, err, domi18n.KeyDialChallengeCmdFailed)
	}
	if !res.Succeeded() {
		return "", domi18n.EF(ports.ErrAuthFailed, domi18n.KeyDialChallengeCmdFailed)
	}
	if res.Truncated() {
		return "", domi18n.EF(ports.ErrAuthFailed, domi18n.KeyDialChallengeCmdFailed)
	}
	return strings.TrimRight(string(res.Stdout()), "\r\n"), nil
}

func matchChallengeRule(rules []inventory.ChallengeRule, instruction, prompt string) (inventory.ChallengeRule, bool) {
	for _, r := range rules {
		if r != nil && r.IsValid() && r.Matches(instruction, prompt) {
			return r, true
		}
	}
	return nil, false
}

func findLoginPasswordRef(m inventory.AuthMethod) algebraic.Option[secret.Ref] {
	return inventory.ExtractLoginPasswordRef(m)
}
