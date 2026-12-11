package inventory_test

import (
	"context"
	"errors"
	"testing"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/secret"
	ucinv "github.com/wentf9/xops-cli/core/internal/usecase/inventory"
)

func TestUpsertManagedNodeBundle_H4_CreateOnlyGuardsCollisionAndPreservesSecrets(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	h := newInvHarness(t, nil)

	privRef := mustTestRef(t, "existing-node-sudo")
	putTestSecret(t, h.vault, privRef, "keep-this-sudo-pass")
	agentAuth, _ := inventory.NewAuthAgent(algebraic.None[inventory.AgentSpec]())

	host1 := mustTestHost(t, "h-exist", "198.51.100.10", 22)
	id1 := mustTestIdentity(t, "id-exist", "ops", agentAuth)
	node1 := mustTestNode(t, "web-01", "h-exist", "id-exist", []string{"web-alias"}, nil, algebraic.Some(privRef), nil)

	if _, err := h.svc.UpsertManagedNodeBundle(ctx, ucinv.UpsertManagedNodeBundleRequest{
		Host: host1, Identity: algebraic.Some(id1), Node: node1, CreateOnly: true,
	}); err != nil {
		t.Fatalf("首次 CreateOnly 新建节点失败: %v", err)
	}

	bareHost := mustTestHost(t, "bare-host", "198.51.100.20", 22)
	if _, err := h.svc.CreateHost(ctx, ucinv.HostMutationRequest{Host: bareHost}); err != nil {
		t.Fatalf("CreateHost(bare): %v", err)
	}
	idNew := mustTestIdentity(t, "id-new-bind", "root", agentAuth)

	collidingByID := mustTestNode(t, "web-01", "bare-host", "id-new-bind", nil, nil, algebraic.None[secret.Ref](), nil)
	if _, err := h.svc.UpsertManagedNodeBundle(ctx, ucinv.UpsertManagedNodeBundleRequest{
		Host: bareHost, Identity: algebraic.Some(idNew), Node: collidingByID,
		CreateOnly: true, GCUnreferencedOldSecrets: true,
	}); !errors.Is(err, ucinv.ErrAssetAlreadyExists) {
		t.Fatalf("CreateOnly 同名 NodeID 碰撞期望 ErrAssetAlreadyExists，实际=%v", err)
	}

	collidingByAlias := mustTestNode(t, "web-alias", "bare-host", "id-new-bind", nil, nil, algebraic.None[secret.Ref](), nil)
	if _, err := h.svc.UpsertManagedNodeBundle(ctx, ucinv.UpsertManagedNodeBundleRequest{
		Host: bareHost, Identity: algebraic.Some(idNew), Node: collidingByAlias, CreateOnly: true,
	}); !errors.Is(err, ucinv.ErrAssetAlreadyExists) {
		t.Fatalf("CreateOnly 命中既有节点别名期望 ErrAssetAlreadyExists，实际=%v", err)
	}

	collidingNewAlias := mustTestNode(t, "fresh-node", "bare-host", "id-new-bind", []string{"web-01"}, nil, algebraic.None[secret.Ref](), nil)
	if _, err := h.svc.UpsertManagedNodeBundle(ctx, ucinv.UpsertManagedNodeBundleRequest{
		Host: bareHost, Identity: algebraic.Some(idNew), Node: collidingNewAlias, CreateOnly: true,
	}); !errors.Is(err, ucinv.ErrAssetAlreadyExists) {
		t.Fatalf("CreateOnly 新节点别名碰撞期望 ErrAssetAlreadyExists，实际=%v", err)
	}

	if _, err := h.svc.UpsertManagedNodeBundle(ctx, ucinv.UpsertManagedNodeBundleRequest{
		Host: bareHost, Identity: algebraic.Some(idNew), Node: collidingByID,
		CreateOnly: true, RenameFrom: algebraic.Some(node1.ID()),
	}); !errors.Is(err, ucinv.ErrInvalidRequest) {
		t.Fatalf("CreateOnly + RenameFrom 期望 ErrInvalidRequest，实际=%v", err)
	}

	gotNode, _, err := h.svc.GetNode(ctx, node1.ID(), ucinv.QueryRequest{})
	if err != nil {
		t.Fatalf("GetNode(web-01): %v", err)
	}
	if !gotNode.HostRef().Equal(host1.ID()) {
		t.Fatalf("既有节点 HostRef 被篡改: got=%s want=%s", gotNode.HostRef(), host1.ID())
	}
	if gotPriv, ok := gotNode.PrivilegePasswordRef().Get(); !ok || !gotPriv.Equal(privRef) {
		t.Fatalf("既有节点 PrivilegePasswordRef 被清除或篡改: ok=%v got=%s", ok, gotPriv)
	}
	if _, exists := h.vault.CiphertextFor(privRef); !exists {
		t.Fatal("既有节点的提权凭据密文绝不得被 CreateOnly 碰撞触发 GC 删除")
	}
}

func TestUpsertManagedNodeBundle_C1_CreateOnlyFullGraphHostAndIdentityGuard(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	h := newInvHarness(t, nil)

	pwRef := mustTestRef(t, "c1-existing-ident-pw")
	putTestSecret(t, h.vault, pwRef, "keep-existing-ident-secret")
	pwAuth, err := inventory.NewAuthPassword(pwRef)
	if err != nil {
		t.Fatalf("NewAuthPassword: %v", err)
	}
	agentAuth, _ := inventory.NewAuthAgent(algebraic.None[inventory.AgentSpec]())

	boundHost := mustTestHost(t, "host-bound", "198.51.100.31", 22)
	existingIdent := mustTestIdentity(t, "id-existing", "ops", pwAuth)
	existingNode := mustTestNode(t, "node-existing", "host-bound", "id-existing", nil, nil, algebraic.None[secret.Ref](), nil)
	if _, err := h.svc.UpsertManagedNodeBundle(ctx, ucinv.UpsertManagedNodeBundleRequest{
		Host: boundHost, Identity: algebraic.Some(existingIdent), Node: existingNode, CreateOnly: true,
	}); err != nil {
		t.Fatalf("预置既有节点失败: %v", err)
	}

	standaloneHost := mustTestHost(t, "host-standalone", "198.51.100.32", 22)
	if _, err := h.svc.CreateHost(ctx, ucinv.HostMutationRequest{Host: standaloneHost}); err != nil {
		t.Fatalf("CreateHost(standalone): %v", err)
	}

	freshHost := mustTestHost(t, "host-fresh-1", "198.51.100.33", 22)
	freshIdent := mustTestIdentity(t, "id-fresh-1", "root", agentAuth)
	overwriteIdent := mustTestIdentity(t, "id-existing", "attacker", agentAuth)

	nodeCollideIdent := mustTestNode(t, "brand-new-1", "host-fresh-1", "id-existing", nil, nil, algebraic.None[secret.Ref](), nil)
	if _, err := h.svc.UpsertManagedNodeBundle(ctx, ucinv.UpsertManagedNodeBundleRequest{
		Host: freshHost, Identity: algebraic.Some(overwriteIdent), Node: nodeCollideIdent,
		CreateOnly: true, GCUnreferencedOldSecrets: true,
	}); !errors.Is(err, ucinv.ErrAssetAlreadyExists) {
		t.Fatalf("C1 回归：CreateOnly 覆写既有 Identity 期望 ErrAssetAlreadyExists，实际=%v", err)
	}
	gotIdent, _, err := h.svc.GetIdentity(ctx, existingIdent.ID(), ucinv.QueryRequest{})
	if err != nil || gotIdent.User().String() != "ops" {
		t.Fatalf("C1 回归：既有 Identity 被破坏: err=%v user=%s", err, gotIdent.User())
	}
	if _, exists := h.vault.CiphertextFor(pwRef); !exists {
		t.Fatal("C1 回归：既有 Identity 的 Vault 密文绝不得被 CreateOnly 触发 GC 删除")
	}

	nodeBindStandalone := mustTestNode(t, "brand-new-2", "host-standalone", "id-fresh-1", nil, nil, algebraic.None[secret.Ref](), nil)
	if _, err := h.svc.UpsertManagedNodeBundle(ctx, ucinv.UpsertManagedNodeBundleRequest{
		Host: standaloneHost, Identity: algebraic.Some(freshIdent), Node: nodeBindStandalone, CreateOnly: true,
	}); !errors.Is(err, ucinv.ErrAssetAlreadyExists) {
		t.Fatalf("C1 回归：CreateOnly 未置 AllowBindExistingHost 覆写独立 Host 期望 ErrAssetAlreadyExists，实际=%v", err)
	}

	nodeBindAlreadyBound := mustTestNode(t, "brand-new-3", "host-bound", "id-fresh-1", nil, nil, algebraic.None[secret.Ref](), nil)
	if _, err := h.svc.UpsertManagedNodeBundle(ctx, ucinv.UpsertManagedNodeBundleRequest{
		Host: boundHost, Identity: algebraic.Some(freshIdent), Node: nodeBindAlreadyBound,
		CreateOnly: true, AllowBindExistingHost: true,
	}); !errors.Is(err, ucinv.ErrAssetAlreadyExists) {
		t.Fatalf("C1 回归：AllowBindExistingHost 绑定已有节点引用的 Host 期望 ErrAssetAlreadyExists，实际=%v", err)
	}

	if _, err := h.svc.UpsertManagedNodeBundle(ctx, ucinv.UpsertManagedNodeBundleRequest{
		Host: standaloneHost, Identity: algebraic.Some(freshIdent), Node: nodeBindStandalone,
		CreateOnly: false, AllowBindExistingHost: true,
	}); !errors.Is(err, ucinv.ErrInvalidRequest) {
		t.Fatalf("C1 回归：AllowBindExistingHost 脱离 CreateOnly 期望 ErrInvalidRequest，实际=%v", err)
	}

	if _, err := h.svc.UpsertManagedNodeBundle(ctx, ucinv.UpsertManagedNodeBundleRequest{
		Host: standaloneHost, Identity: algebraic.Some(freshIdent), Node: nodeBindStandalone,
		CreateOnly: true, AllowBindExistingHost: true,
	}); err != nil {
		t.Fatalf("C1 回归：AllowBindExistingHost 绑定零引用独立 Host 应成功，实际=%v", err)
	}
}
