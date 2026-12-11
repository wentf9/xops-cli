package privpass

import (
	"context"
	"strconv"
	"strings"
	"unicode/utf8"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/ports"
)

const (
	maxBatchPromptTargets = 3
	maxPromptSubjectBytes = 128
	maxBatchMethodBytes   = 64
	batchFallbackTarget   = "batch"
)

func FormatHopTarget(hop plan.HopSpec, fallback string) string {
	cleanFallback := strings.TrimSpace(security.SanitizePromptText(fallback))
	if !hop.IsValid() {
		return domi18n.BoundDisplayText(cleanFallback, maxPromptSubjectBytes)
	}
	user := strings.TrimSpace(security.SanitizePromptText(hop.Username().String()))
	ep := strings.TrimSpace(security.SanitizePromptText(hop.Endpoint().String()))
	if user != "" && ep != "" {
		return boundUserEndpoint(user, ep, maxPromptSubjectBytes)
	}
	if ep != "" {
		return domi18n.BoundDisplayText(ep, maxPromptSubjectBytes)
	}
	if user != "" {
		return domi18n.BoundDisplayText(user, maxPromptSubjectBytes)
	}
	return domi18n.BoundDisplayText(cleanFallback, maxPromptSubjectBytes)
}

func boundUserEndpoint(user, ep string, maxBytes int) string {
	raw := user + "@" + ep
	if len(raw) <= maxBytes {
		return raw
	}
	prefix := user + "@..."
	if rem := maxBytes - len(prefix); rem > 0 {
		start := len(ep) - rem
		for start < len(ep) && !utf8.RuneStart(ep[start]) {
			start++
		}
		if start < len(ep) {
			return prefix + ep[start:]
		}
	}
	return domi18n.BoundDisplayText(raw, maxBytes)
}

func FormatBatchNodes(targets []string) string {
	unique := collectUniquePromptTokens(targets)
	if len(unique) == 0 {
		return batchFallbackTarget
	}
	if len(unique) == 1 {
		return domi18n.BoundDisplayText(unique[0], maxPromptSubjectBytes)
	}
	for k := min(len(unique), maxBatchPromptTargets); k >= 1; k-- {
		prefix := strings.Join(unique[:k], ", ")
		suffix := ""
		if rem := len(unique) - k; rem > 0 {
			suffix = " +" + strconv.Itoa(rem)
		}
		if len(prefix)+len(suffix) <= maxPromptSubjectBytes {
			return prefix + suffix
		}
	}
	suffix := " +" + strconv.Itoa(len(unique)-1)
	const ellipsis = "..."
	if budget := maxPromptSubjectBytes - len(ellipsis) - len(suffix); budget > 0 {
		if head := strings.TrimSpace(domi18n.BoundDisplayText(unique[0], budget)); head != "" {
			return head + ellipsis + suffix
		}
	}
	return domi18n.BoundDisplayText(strings.TrimSpace(suffix), maxPromptSubjectBytes)
}

func FormatBatchMethodLabels(labels []string) string {
	unique := collectUniquePromptTokens(labels)
	if len(unique) == 0 {
		return ""
	}
	return domi18n.BoundDisplayText(strings.Join(unique, "/"), maxBatchMethodBytes)
}

//xops:syncclosure
//xops:borrowed
func PromptSecretBatch(
	ctx context.Context,
	inter ports.InteractionPort,
	methodLabels, targets []string,
	fn func(box *secret.SecretBox) error,
) error {
	if fn == nil {
		return domi18n.EF(ports.ErrNilCallback, domi18n.KeyCommonNilCallback)
	}
	return PromptSecret(ctx, inter, FormatBatchMethodLabels(methodLabels), FormatBatchNodes(targets), func(box *secret.SecretBox) error {
		return fn(box)
	})
}

func collectUniquePromptTokens(raw []string) []string {
	if len(raw) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(raw))
	out := make([]string, 0, len(raw))
	for _, item := range raw {
		clean := strings.TrimSpace(security.SanitizePromptText(item))
		if clean == "" {
			continue
		}
		if _, dup := seen[clean]; dup {
			continue
		}
		seen[clean] = struct{}{}
		out = append(out, clean)
	}
	return out
}
