package plan

import (
	"testing"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/option"
)

func TestTransportPolicySendEnvOrderAffectsCanonicalDigestAndStrictHKFailClosed(t *testing.T) {
	auth, err := inventory.NewAuthAgent(algebraic.None[inventory.AgentSpec]())
	if err != nil {
		t.Fatalf("NewAuthAgent: %v", err)
	}
	efSubAfter, err := option.ParseEnvFilter("LC_* -LC_CTYPE")
	if err != nil {
		t.Fatalf("ParseEnvFilter(after): %v", err)
	}
	efSubBefore, err := option.ParseEnvFilter("-LC_CTYPE LC_*")
	if err != nil {
		t.Fatalf("ParseEnvFilter(before): %v", err)
	}
	hopAfter := mustHop(t, 0, "app-01", "192.0.2.10:22", "deploy", auth, option.UnsetOptionLayer().WithSendEnv(efSubAfter))
	hopBefore := mustHop(t, 0, "app-01", "192.0.2.10:22", "deploy", auth, option.UnsetOptionLayer().WithSendEnv(efSubBefore))
	planAfter := mustSealPlan(t, hopAfter)
	planBefore := mustSealPlan(t, hopBefore)
	if planAfter.PlanDigest().Equal(planBefore.PlanDigest()) {
		t.Fatal("opposite-order SendEnv (LC_* -LC_CTYPE vs -LC_CTYPE LC_*) must produce distinct PlanDigests")
	}

	craftedInvalid := TransportPolicySpec{
		strictHostKeyChecking: option.StrictHostKeyCheckingNo,
		valid:                 false,
	}
	if craftedInvalid.StrictHostKeyChecking() != option.StrictHostKeyCheckingUnset {
		t.Fatalf("invalid TransportPolicySpec.StrictHostKeyChecking() = %v, want Unset", craftedInvalid.StrictHostKeyChecking())
	}
}
