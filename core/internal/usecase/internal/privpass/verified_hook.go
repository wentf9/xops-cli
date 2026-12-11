package privpass

import (
	"context"
	"crypto/rand"
	"io"
	"sync"

	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/ports"
)

//xops:syncclosure
//xops:borrowed
type VerifiedSecretCallback func(
	ctx context.Context,
	method ports.PrivilegeMethod,
	//xops:borrowed
	box *secret.SecretBox,
) error

func resolvePromptEntropy(ent ports.Entropy) io.Reader {
	if ent != nil {
		return ent
	}
	return rand.Reader
}

func BindOnReady(in AttemptInput, method ports.PrivilegeMethod) func(secretSubmitted bool) {
	if in.OnPrivReady == nil {
		return nil
	}
	return func(secretSubmitted bool) {
		in.OnPrivReady(method, secretSubmitted)
	}
}

//xops:syncclosure
func runPromptedSealedAttempt[T any](
	ctx context.Context,
	spec Spec,
	label string,
	unlock func(),
	attempt func(passBox *secret.SecretBox, in AttemptInput) AttemptResult[T],
) ExecuteResult[T] {
	var (
		entered       bool
		res           AttemptResult[T]
		verifiedReady bool
		readyMethod   ports.PrivilegeMethod
	)
	promptTarget := FormatHopTarget(spec.Sources.TargetHop, spec.NodeID)
	promptErr := PromptSecret(ctx, spec.Interaction, label, promptTarget, func(box *secret.SecretBox) error {
		unlock()
		sealed, sErr := secret.SealEphemeral(resolvePromptEntropy(spec.Entropy), box)
		box.Wipe()
		if sErr != nil {
			return sErr
		}
		defer sealed.Wipe()
		openErr := sealed.OpenWithWiper(func(attemptBox *secret.SecretBox, wipeAttempt func()) error {
			if spec.OnVerifiedSecret == nil {
				sealed.Wipe()
			}
			onPrivReady := makeOnPrivReady(wipeAttempt, sealed.Wipe, &verifiedReady, &readyMethod)
			entered = true
			res = attempt(attemptBox, AttemptInput{OnPrivReady: onPrivReady})
			return res.Err
		})
		if verifiedReady && spec.OnVerifiedSecret != nil && ctx.Err() == nil {
			method := resolveVerifiedMethod(readyMethod, res.ProbedMethod, label)
			_ = sealed.Open(func(verifiedBox *secret.SecretBox) error {
				return spec.OnVerifiedSecret(ctx, method, verifiedBox)
			})
		}
		sealed.Wipe()
		return openErr
	})
	return finishScopedAttempt(label, entered, res, promptErr)
}

func makeOnPrivReady(
	wipeAttempt, wipeSealed func(),
	verifiedReady *bool,
	readyMethod *ports.PrivilegeMethod,
) func(ports.PrivilegeMethod, bool) {
	var readyOnce sync.Once
	return func(m ports.PrivilegeMethod, secretSubmitted bool) {
		readyOnce.Do(func() {
			wipeAttempt()
			if !secretSubmitted {
				wipeSealed()
				return
			}
			*verifiedReady = true
			if m.IsValid() {
				*readyMethod = m
			}
		})
	}
}

func resolveVerifiedMethod(readyMethod, probedMethod ports.PrivilegeMethod, label string) ports.PrivilegeMethod {
	if readyMethod.IsValid() {
		return readyMethod
	}
	if probedMethod.IsValid() {
		return probedMethod
	}
	if parsed, err := ports.ParsePrivilegeMethod(label); err == nil && parsed.IsValid() {
		return parsed
	}
	return ports.PrivilegeMethodInvalid
}
