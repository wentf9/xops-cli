package plan

import (
	jsonv2 "encoding/json/v2"
	"errors"
	"testing"
	"time"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/option"
)

func mustPlanTestAuth(t *testing.T) inventory.AuthMethod {
	t.Helper()
	auth, err := inventory.NewAuthAgent(algebraic.None[inventory.AgentSpec]())
	if err != nil {
		t.Fatalf("NewAuthAgent: %v", err)
	}
	return auth
}

func mustSealPlanHelper(t *testing.T, hops ...HopSpec) SealedConnectionPlan {
	t.Helper()
	p, err := SealConnectionPlan(hops...)
	if err != nil {
		t.Fatalf("SealConnectionPlan: %v", err)
	}
	return p
}

func assertPlanJSONRoundTrip(t *testing.T, p SealedConnectionPlan) {
	t.Helper()
	raw, err := p.CanonicalJSON()
	if err != nil {
		t.Fatalf("CanonicalJSON: %v", err)
	}
	var decoded SealedConnectionPlan
	if err := jsonv2.Unmarshal(raw, &decoded); err != nil || !decoded.Equal(p) {
		t.Fatalf("JSON 防篡改往返校验失败: err=%v", err)
	}
}

func mustControlPathHelper(t *testing.T, raw string) option.ControlPathSpec {
	t.Helper()
	cp, err := option.ParseControlPath(raw)
	if err != nil {
		t.Fatalf("ParseControlPath(%q): %v", raw, err)
	}
	return cp
}

// TestSealedConnectionPlan_WithoutLeafControlPolicy 验证 S3-Q2 末跳 ControlPolicy 剥离：
//   - 中间跳 0..n-2 的 ControlPolicy 与 Merkle HopDigest 保持比特级不变；
//   - 末跳 ControlPolicy 归一为默认禁用态，且与原生无 ControlPolicy 计划产出完全相同的末跳 HopDigest 与 PlanDigest；
//   - 产物通过 JSON/v2 防篡改往返校验，具备幂等性，零值计划严格返回 ErrInvalidConnectionPlan。
func TestSealedConnectionPlan_WithoutLeafControlPolicy(t *testing.T) {
	auth := mustPlanTestAuth(t)
	persist, err := option.TimeoutControlPersist(algebraic.FromStdDuration(60 * time.Second))
	if err != nil {
		t.Fatalf("TimeoutControlPersist: %v", err)
	}
	jumpLayer := option.UnsetOptionLayer().WithControlPolicy(
		option.UnsetControlPolicy().WithMaster(option.ControlMasterAuto).WithPath(mustControlPathHelper(t, "/tmp/xops-jump-%C.sock")).WithPersist(persist),
	)
	leafMuxLayer := option.UnsetOptionLayer().
		WithForwardAgent(true).
		WithControlPolicy(option.UnsetControlPolicy().WithMaster(option.ControlMasterAuto).WithPath(mustControlPathHelper(t, "/tmp/xops-leaf-%C.sock")).WithPersist(persist))

	hop0 := mustHop(t, 0, "bastion-01", "192.0.2.1:22", "bastion", auth, jumpLayer)
	muxPlan := mustSealPlanHelper(t, hop0, mustHop(t, 1, "app-01", "192.0.2.10:22", "app", auth, leafMuxLayer))
	directPlan := mustSealPlanHelper(t, hop0, mustHop(t, 1, "app-01", "192.0.2.10:22", "app", auth, option.UnsetOptionLayer().WithForwardAgent(true)))

	stripped, err := muxPlan.WithoutLeafControlPolicy()
	if err != nil {
		t.Fatalf("WithoutLeafControlPolicy: %v", err)
	}
	assertStrippedLeafControl(t, muxPlan, directPlan, stripped)
	assertPlanJSONRoundTrip(t, stripped)

	var zero SealedConnectionPlan
	if _, err := zero.WithoutLeafControlPolicy(); !errors.Is(err, ErrInvalidConnectionPlan) {
		t.Fatalf("零值 WithoutLeafControlPolicy 应返回 ErrInvalidConnectionPlan，实际=%v", err)
	}
}

func assertStrippedLeafControl(t *testing.T, muxPlan, directPlan, stripped SealedConnectionPlan) {
	t.Helper()
	origH0, _ := muxPlan.HopAt(0)
	gotH0, _ := stripped.HopAt(0)
	origD0, _ := muxPlan.HopDigestAt(0)
	gotD0, _ := stripped.HopDigestAt(0)
	if !gotH0.Equal(origH0) || !gotD0.Equal(origD0) || !gotH0.Transport().ControlPolicy().IsEnabled() {
		t.Fatalf("中间跳规格或 HopDigest 发生漂移: gotH0=%v gotD0=%v", gotH0, gotD0)
	}
	leaf, _ := stripped.Target()
	if leaf.Transport().ControlPolicy().IsEnabled() || leaf.Transport().ControlPolicy().Master() != option.ControlMasterNo {
		t.Fatalf("末跳 ControlPolicy 应已剥离为默认禁用态，实际=%+v", leaf.Transport().ControlPolicy())
	}
	if !leaf.Transport().ForwardAgent() {
		t.Fatal("WithoutLeafControlPolicy 不得误剥离末跳 ForwardAgent")
	}
	if !stripped.Equal(directPlan) || !stripped.PlanDigest().Equal(directPlan.PlanDigest()) || stripped.PlanDigest().Equal(muxPlan.PlanDigest()) {
		t.Fatal("WithoutLeafControlPolicy 产物摘要与直连计划不匹配")
	}
	if again, err := stripped.WithoutLeafControlPolicy(); err != nil || !again.Equal(stripped) {
		t.Fatalf("WithoutLeafControlPolicy 应幂等: err=%v", err)
	}
}

// TestSealedConnectionPlan_WithoutForwardAgent 验证 Playbook/MCP 预解析计划的 ForwardAgent 全跳剥离：
//   - 全部跳板 ForwardAgent 归零为 false，IdentityAgent 与其余策略保持不变；
//   - 中间跳前缀 HopDigest 比特级不变，末跳 HopDigest 与 PlanDigest 与无 ForwardAgent 计划严格等价。
func TestSealedConnectionPlan_WithoutForwardAgent(t *testing.T) {
	auth := mustPlanTestAuth(t)
	idAgent, err := option.ParseIdentityAgent("/run/auth-only.sock")
	if err != nil {
		t.Fatalf("ParseIdentityAgent: %v", err)
	}
	hop0 := mustHop(t, 0, "bastion-01", "192.0.2.1:22", "bastion", auth, option.UnsetOptionLayer().WithForwardAgent(true))
	faPlan := mustSealPlanHelper(t, hop0, mustHop(t, 1, "app-01", "192.0.2.10:22", "app", auth, option.UnsetOptionLayer().WithForwardAgent(true).WithIdentityAgent(idAgent)))
	noFAPlan := mustSealPlanHelper(t, hop0, mustHop(t, 1, "app-01", "192.0.2.10:22", "app", auth, option.UnsetOptionLayer().WithForwardAgent(false).WithIdentityAgent(idAgent)))

	clipped, err := faPlan.WithoutForwardAgent()
	if err != nil {
		t.Fatalf("WithoutForwardAgent: %v", err)
	}
	assertStrippedForwardAgent(t, faPlan, noFAPlan, clipped, idAgent)
	assertPlanJSONRoundTrip(t, clipped)

	var zero SealedConnectionPlan
	if _, err := zero.WithoutForwardAgent(); !errors.Is(err, ErrInvalidConnectionPlan) {
		t.Fatalf("零值 WithoutForwardAgent 应返回 ErrInvalidConnectionPlan，实际=%v", err)
	}
}

func assertStrippedForwardAgent(t *testing.T, faPlan, noFAPlan, clipped SealedConnectionPlan, idAgent option.IdentityAgentSpec) {
	t.Helper()
	origD0, _ := faPlan.HopDigestAt(0)
	gotD0, _ := clipped.HopDigestAt(0)
	if !gotD0.Equal(origD0) {
		t.Fatal("WithoutForwardAgent 不应改变中间跳 HopDigest")
	}
	for i, h := range clipped.HopSlice() {
		if h.Transport().ForwardAgent() {
			t.Fatalf("跳板 %d ForwardAgent 必须为 false", i)
		}
	}
	leaf, _ := clipped.Target()
	if gotIA, hasIA := leaf.Transport().IdentityAgent().Get(); !hasIA || !gotIA.Equal(idAgent) {
		t.Fatalf("WithoutForwardAgent 必须保留 IdentityAgent，实际=%v", leaf.Transport().IdentityAgent())
	}
	if !clipped.Equal(noFAPlan) || !clipped.PlanDigest().Equal(noFAPlan.PlanDigest()) || clipped.PlanDigest().Equal(faPlan.PlanDigest()) {
		t.Fatal("WithoutForwardAgent 产物摘要与无 ForwardAgent 计划不匹配")
	}
}
