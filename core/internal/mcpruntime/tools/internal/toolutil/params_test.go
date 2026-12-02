package toolutil_test

import (
	"testing"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime/tools/internal/toolutil"
)

// TestSynthesizeTargetNodeID_PersistedOriginsPreserveRealNodeID 验证 OriginManaged 与 OriginOpenSSHDerived
// 在非默认端口（如 2222）下均严格保留真实 NodeID，绝不退化为 adhoc-* 绕过护栏与排除规则。
func TestSynthesizeTargetNodeID_PersistedOriginsPreserveRealNodeID(t *testing.T) {
	ep, err := netaddr.ParseEndpoint("10.88.0.1:2222")
	if err != nil {
		t.Fatalf("ParseEndpoint: %v", err)
	}
	user, err := option.ParseUsername("ops")
	if err != nil {
		t.Fatalf("ParseUsername: %v", err)
	}
	auth, err := inventory.NewAuthAgent(algebraic.None[inventory.AgentSpec]())
	if err != nil {
		t.Fatalf("NewAuthAgent: %v", err)
	}
	unset := option.UnsetOptionLayer()
	pol, err := option.ResolveEffectivePolicy(option.OriginAdHoc, ep, unset, unset, unset, unset)
	if err != nil {
		t.Fatalf("ResolveEffectivePolicy: %v", err)
	}
	hop, err := plan.NewHopSpecFromAuth(0, "10.88.0.1:2222", user, auth, pol)
	if err != nil {
		t.Fatalf("NewHopSpecFromAuth: %v", err)
	}
	connPlan, err := plan.NewSealedConnectionPlan(algebraic.NewNonEmpty(hop))
	if err != nil {
		t.Fatalf("NewSealedConnectionPlan: %v", err)
	}

	gotDerived, err := toolutil.SynthesizeTargetNodeID("prod-derived-2222", option.OriginOpenSSHDerived, connPlan)
	if err != nil || gotDerived.String() != "prod-derived-2222" {
		t.Fatalf("OriginOpenSSHDerived(port 2222) 应保留真实 NodeID: got=%q err=%v", gotDerived, err)
	}
	gotManaged, err := toolutil.SynthesizeTargetNodeID("prod-managed-2222", option.OriginManaged, connPlan)
	if err != nil || gotManaged.String() != "prod-managed-2222" {
		t.Fatalf("OriginManaged(port 2222) 应保留真实 NodeID: got=%q err=%v", gotManaged, err)
	}
	gotAdHoc, err := toolutil.SynthesizeTargetNodeID("10.88.0.1:2222", option.OriginAdHoc, connPlan)
	if err != nil || gotAdHoc.String() != "adhoc-10.88.0.1-2222" {
		t.Fatalf("OriginAdHoc(port 2222) 应合成规范 adhoc 标识: got=%q err=%v", gotAdHoc, err)
	}
}
