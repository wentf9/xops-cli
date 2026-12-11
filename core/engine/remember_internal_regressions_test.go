package engine

import (
	"context"
	"testing"
	"time"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/engine/internal/assembly"
	"github.com/wentf9/xops-cli/core/internal/sim"
	"github.com/wentf9/xops-cli/core/ports"
)

type whiteboxAlwaysInteract struct{}

func (whiteboxAlwaysInteract) CanInteract() bool { return true }
func (whiteboxAlwaysInteract) Confirm(context.Context, ports.ConfirmRequest) (security.Verdict, error) {
	return security.VerdictAllow, nil
}
func (whiteboxAlwaysInteract) PromptText(context.Context, ports.TextPromptRequest) (string, error) {
	return "y", nil
}

//xops:syncclosure
//xops:borrowed
func (whiteboxAlwaysInteract) PromptSecret(context.Context, ports.SecretPromptRequest, func(*secret.SecretBox) error) error {
	return ports.ErrInteractionCanceled
}

func buildWhiteboxRememberEngine(t *testing.T, ctx context.Context, nodeIDs ...string) (*Engine, *sim.SimVault, *sim.SimInventoryStore) {
	t.Helper()
	clk := sim.NewSimClock(time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC))
	rng := sim.NewSeededRand(99)
	cluster := sim.NewSimAuditCluster()
	auditSink, err := cluster.NewSinkFromEntropy(rng)
	if err != nil {
		t.Fatalf("NewSinkFromEntropy: %v", err)
	}
	localID, err := ports.NewLocalIdentityInfo(ports.LocalIdentityInfoSpec{
		LocalHost: "wb-host", LocalUser: "operator", LocalUID: "1000", HomeDir: "/home/test",
	})
	if err != nil {
		t.Fatalf("NewLocalIdentityInfo: %v", err)
	}
	vault := sim.NewSimVault(rng.Fork())
	invStore, err := sim.NewSimInventoryStore(inventory.EmptyGraph())
	if err != nil {
		t.Fatalf("NewSimInventoryStore: %v", err)
	}
	approver := sim.NewSimApprovalPort(true, ports.ApprovalChannelTTY)
	approver.SetDecision(ports.ApprovalDecisionApproved)

	eng, err := New(Config{
		Security: SecurityConfig{
			Profile:    PolicyProfileDirectOperator,
			Guardrail:  DefaultGuardrailConfig(),
			AuditSink:  auditSink,
			Reconciler: cluster,
			Approver:   approver,
		},
		Runtime: RuntimeConfig{
			Clock:          clk,
			Entropy:        rng.Fork(),
			ScopedFS:       sim.NewSimScopedRootFS(clk),
			OperatorReadFS: sim.NewSimOperatorReadFS(),
			Env:            sim.NewSimEnvPort(map[string]string{"HOME": "/home/test"}, localID),
			Interaction:    whiteboxAlwaysInteract{},
		},
		Vault: VaultConfig{
			Vault:        vault,
			Control:      vault,
			DefaultStore: "vault",
			KnownStores:  []string{"vault"},
		},
		Storage: StorageConfig{
			InventoryStore:   invStore,
			RememberPrompted: inventory.RememberAlways,
		},
	})
	if err != nil {
		t.Fatalf("engine.New: %v", err)
	}

	for idx, nidStr := range nodeIDs {
		ep, _ := netaddr.ParseEndpoint("10.88.0.10:22")
		if idx > 0 {
			ep, _ = netaddr.ParseEndpoint("10.88.0.10:22")
		}
		hid, _ := inventory.ParseHostID("host-" + nidStr)
		host, _ := inventory.NewHost(inventory.HostSpec{ID: hid, Endpoint: ep})
		if _, err := eng.Inventory().CreateHost(ctx, HostMutationRequest{Host: host}); err != nil {
			t.Fatalf("CreateHost(%s): %v", nidStr, err)
		}
		iid, _ := inventory.ParseIdentityID("id-" + nidStr)
		user, _ := option.ParseUsername("ops")
		ag, _ := inventory.NewAuthAgent(algebraic.None[inventory.AgentSpec]())
		ident, _ := inventory.NewIdentity(inventory.IdentitySpec{ID: iid, User: user, Auth: ag})
		if _, err := eng.Inventory().CreateIdentity(ctx, IdentityMutationRequest{Identity: ident}); err != nil {
			t.Fatalf("CreateIdentity(%s): %v", nidStr, err)
		}
		nid, _ := inventory.ParseNodeID(nidStr)
		node, _ := inventory.NewNode(inventory.NodeSpec{
			ID: nid, HostRef: hid, IdentityRef: algebraic.Some(iid), Origin: inventory.NewOriginManaged(),
		})
		if _, err := eng.Inventory().CreateNode(ctx, NodeMutationRequest{Node: node}); err != nil {
			t.Fatalf("CreateNode(%s): %v", nidStr, err)
		}
	}
	return eng, vault, invStore
}

func TestRememberOrchestrator_C3_M1_M2_WhiteboxRegressions(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	eng, _, _ := buildWhiteboxRememberEngine(t, ctx, "node-a", "node-b")
	defer func() {
		if cErr := eng.Close(context.Background()); cErr != nil {
			t.Errorf("Engine.Close: %v", cErr)
		}
	}()

	resA, err := eng.Session().ResolveTarget(ctx, ResolveTargetRequest{Target: "node-a"})
	if err != nil {
		t.Fatalf("ResolveTarget(node-a): %v", err)
	}
	opCtx, finish, err := eng.remember.BeginOp(ctx, assembly.RememberOpSpec{Resolved: resA})
	if err != nil {
		t.Fatalf("BeginOp(node-a): %v", err)
	}
	defer finish(false)

	assertWhiteboxC3CrossNodeMismatch(t, ctx, opCtx, eng)
	assertWhiteboxM1ManagedExactMatchAndBatchMode(t, ctx, opCtx, eng)
	assertWhiteboxM2SuTargetUserGuard(t, ctx, opCtx, eng)
}

func assertWhiteboxC3CrossNodeMismatch(t *testing.T, ctx, opCtx context.Context, eng *Engine) {
	t.Helper()
	for _, foreignID := range []string{"node-b", "unknown-node", ""} {
		if err := secret.WithBytes([]byte("foreign-sudo-pw"), func(box *secret.SecretBox) error {
			return eng.remember.OnVerifiedPrivilegeSecret(opCtx, foreignID, ports.PrivilegeMethodSudo, algebraic.None[option.Username](), box)
		}); err != nil {
			t.Fatalf("OnVerifiedPrivilegeSecret(%q): %v", foreignID, err)
		}
	}
	nodeA, _, err := eng.Inventory().LookupNode(ctx, "node-a", InventoryQueryRequest{})
	if err != nil {
		t.Fatalf("LookupNode(node-a): %v", err)
	}
	if nodeA.PrivilegePasswordRef().IsSome() {
		t.Fatalf("C3 回归：不匹配 nodeID 绝不能将提权口令误绑至 node-a，实际=%v", nodeA.PrivilegePasswordRef())
	}
}

func assertWhiteboxM1ManagedExactMatchAndBatchMode(t *testing.T, ctx, opCtx context.Context, eng *Engine) {
	t.Helper()
	ep, _ := netaddr.ParseEndpoint("10.88.0.10:22")
	user, _ := option.ParseUsername("ops")
	for _, meta := range []ports.VerifiedConnectionMeta{
		{NodeID: "node-b", Endpoint: ep, User: user, AuthKind: ports.VerifiedAuthPassword, HasSavedNode: true, HostKeyVerified: true},
		{NodeID: "node-a", Endpoint: ep, User: user, AuthKind: ports.VerifiedAuthPassword, HasSavedNode: true, HostKeyVerified: true, BatchMode: true},
	} {
		if err := secret.WithBytes([]byte("m1-pw"), func(box *secret.SecretBox) error {
			return eng.remember.OnVerifiedConnection(opCtx, meta, box)
		}); err != nil {
			t.Fatalf("OnVerifiedConnection(M1): %v", err)
		}
	}
	nodeA, _, _ := eng.Inventory().LookupNode(ctx, "node-a", InventoryQueryRequest{})
	idA, _, err := eng.Inventory().GetIdentity(ctx, nodeA.IdentityRef().OrElse(algebraic.Zero[inventory.IdentityID]()), InventoryQueryRequest{})
	if err != nil {
		t.Fatalf("GetIdentity(node-a): %v", err)
	}
	if _, isAgent := idA.Auth().(*inventory.AuthAgent); !isAgent {
		t.Fatalf("M1 回归：NodeID 失配或逐跳 BatchMode=true 不得改写 node-a 身份，实际=%T", idA.Auth())
	}
}

func assertWhiteboxM2SuTargetUserGuard(t *testing.T, ctx, opCtx context.Context, eng *Engine) {
	t.Helper()
	uPostgres, _ := option.ParseUsername("postgres")
	if err := secret.WithBytes([]byte("postgres-su-pw"), func(box *secret.SecretBox) error {
		return eng.remember.OnVerifiedPrivilegeSecret(opCtx, "node-a", ports.PrivilegeMethodSu, algebraic.Some(uPostgres), box)
	}); err != nil {
		t.Fatalf("OnVerifiedPrivilegeSecret(su postgres): %v", err)
	}
	if nodeA, _, _ := eng.Inventory().LookupNode(ctx, "node-a", InventoryQueryRequest{}); nodeA.PrivilegePasswordRef().IsSome() {
		t.Fatalf("M2 回归：su 非 root 目标用户绝不能覆盖节点默认 PrivilegePasswordRef，实际=%v", nodeA.PrivilegePasswordRef())
	}

	uRoot, _ := option.ParseUsername("root")
	if err := secret.WithBytes([]byte("root-su-pw"), func(box *secret.SecretBox) error {
		return eng.remember.OnVerifiedPrivilegeSecret(opCtx, "node-a", ports.PrivilegeMethodSu, algebraic.Some(uRoot), box)
	}); err != nil {
		t.Fatalf("OnVerifiedPrivilegeSecret(su root): %v", err)
	}
	if nodeA, _, _ := eng.Inventory().LookupNode(ctx, "node-a", InventoryQueryRequest{}); !nodeA.PrivilegePasswordRef().IsSome() {
		t.Fatal("M2 回归：su root 必须正常保存节点默认 PrivilegePasswordRef")
	}

	resB, _ := eng.Session().ResolveTarget(ctx, ResolveTargetRequest{Target: "node-b"})
	opCtxB, finishB, err := eng.remember.BeginOp(ctx, assembly.RememberOpSpec{Resolved: resB})
	if err != nil {
		t.Fatalf("BeginOp(node-b): %v", err)
	}
	defer finishB(false)
	if err := secret.WithBytes([]byte("sudo-user-pw"), func(box *secret.SecretBox) error {
		return eng.remember.OnVerifiedPrivilegeSecret(opCtxB, "node-b", ports.PrivilegeMethodSudo, algebraic.Some(uPostgres), box)
	}); err != nil {
		t.Fatalf("OnVerifiedPrivilegeSecret(sudo postgres): %v", err)
	}
	if nodeB, _, _ := eng.Inventory().LookupNode(ctx, "node-b", InventoryQueryRequest{}); !nodeB.PrivilegePasswordRef().IsSome() {
		t.Fatal("M2 回归：sudo -u postgres 应正常保存节点默认 PrivilegePasswordRef")
	}
}
