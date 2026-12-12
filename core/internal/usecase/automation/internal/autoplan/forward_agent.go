package autoplan

import (
	"context"
	"slices"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/foundation/trace"
	"github.com/wentf9/xops-cli/core/ports"
)

func PlanHasForwardAgent(connPlan plan.SealedConnectionPlan) bool {
	if !connPlan.IsValid() {
		return false
	}
	for _, hop := range connPlan.Hops().Slice() {
		if hop.Transport().ForwardAgent() {
			return true
		}
	}
	return false
}

func RejectExplicitForwardAgent(cliOpts option.OptionLayer) error {
	if fa, ok := cliOpts.ForwardAgentSpec().Get(); ok && fa.IsEnabled() {
		return domi18n.WrapS(ErrInvalidRequest, ports.ErrUnsupported, domi18n.KeyUCAutoForwardAgentDisallowed)
	}
	return nil
}

func ClipInheritedForwardAgentOption(cliOpts option.OptionLayer) option.OptionLayer {
	return cliOpts.Compose(option.UnsetOptionLayer().WithForwardAgentSpec(option.DisabledForwardAgent()))
}

func EmitForwardAgentClippedDiag(ctx context.Context, sink ports.DiagnosticSink, hostLabel, scopeAction string) {
	if sink == nil {
		return
	}
	if ctx == nil {
		ctx = context.Background()
	}
	var tid algebraic.Option[security.TraceID]
	if id, ok := trace.TraceIDFromContext(ctx); ok && id.IsValid() {
		tid = algebraic.Some(id)
	}
	msg := "inherited ForwardAgent clipped to disabled"
	if scopeAction != "" {
		msg = "inherited ForwardAgent clipped to disabled for " + scopeAction
	}
	if rec, err := ports.NewDiagnosticRecord(ports.DiagnosticRecordSpec{
		Level:     1,
		Scope:     "automation",
		TraceID:   tid,
		HostLabel: hostLabel,
		Message:   msg,
	}); err == nil {
		sink.Emit(ctx, rec)
	}
}

type SandboxResolutionPolicy struct {
	DisallowForwardAgent bool
	DisallowForwardX11   bool
	DisallowDNSResolve   bool
	DisallowAdHocRules   bool
}

func NewSandboxResolutionPolicy(disallowFA, disallowX11 bool) SandboxResolutionPolicy {
	return SandboxResolutionPolicy{
		DisallowForwardAgent: disallowFA,
		DisallowForwardX11:   disallowX11,
		DisallowDNSResolve:   disallowFA,
		DisallowAdHocRules:   disallowFA,
	}
}

func (p SandboxResolutionPolicy) ClampResolveFlags(allowDNS, allowAdHocRules *bool) {
	if p.DisallowDNSResolve {
		*allowDNS = false
	}
	if p.DisallowAdHocRules {
		*allowAdHocRules = false
	}
}

func CollectTargetSecretStores(metas []TargetMeta, extraRefs ...algebraic.Option[secret.Ref]) []string {
	seen := make(map[string]struct{})
	hasNonBatch := false
	for _, m := range metas {
		if !m.Plan.IsValid() || m.Plan.HasBatchMode() {
			continue
		}
		hasNonBatch = true
		addTargetMetaSecretStores(seen, m)
	}
	if hasNonBatch {
		for _, opt := range extraRefs {
			addOptRefStore(seen, opt)
		}
	}
	return sortedStoreSet(seen)
}

func addTargetMetaSecretStores(seen map[string]struct{}, m TargetMeta) {
	for _, store := range m.Plan.ReferencedSecretStores() {
		seen[store] = struct{}{}
	}
	addOptRefStore(seen, m.PrivilegePasswordRef)
}

func addOptRefStore(seen map[string]struct{}, opt algebraic.Option[secret.Ref]) {
	if ref, ok := opt.Get(); ok && ref.IsValid() {
		if store := strings.TrimSpace(ref.Store()); store != "" {
			seen[store] = struct{}{}
		}
	}
}

func sortedStoreSet(seen map[string]struct{}) []string {
	if len(seen) == 0 {
		return nil
	}
	out := make([]string, 0, len(seen))
	for s := range seen {
		out = append(out, s)
	}
	slices.Sort(out)
	return out
}
