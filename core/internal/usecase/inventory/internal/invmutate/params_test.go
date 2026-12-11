package invmutate_test

import (
	"testing"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/internal/usecase/inventory/internal/invmutate"
	"github.com/wentf9/xops-cli/core/internal/usecase/inventory/internal/invresolve"
)

func TestRememberGateParams_CoversPrivilegeAndPasswordRefDigest(t *testing.T) {
	defer goleak.VerifyNone(t)

	ep, err := netaddr.ParseEndpoint("10.0.9.10:22")
	if err != nil {
		t.Fatalf("ParseEndpoint: %v", err)
	}
	user, _ := option.ParseUsername("ops")
	auth, _ := inventory.NewAuthAgent(algebraic.None[inventory.AgentSpec]())
	origin, err := inventory.NewOriginAdHoc(algebraic.None[inventory.NodeID]())
	if err != nil {
		t.Fatalf("NewOriginAdHoc: %v", err)
	}

	baseReq := invresolve.RememberTargetRequest{
		ExplicitCLI:     true,
		HostKeyVerified: true,
		Origin:          origin,
		Endpoint:        ep,
		User:            user,
		Auth:            auth,
		Options:         option.UnsetOptionLayer(),
	}
	pBase, err := invmutate.RememberGateParams(baseReq)
	if err != nil {
		t.Fatalf("RememberGateParams(base): %v", err)
	}

	sudoPol, err := inventory.NewPrivilegePolicy(inventory.PrivilegePolicySpec{Method: inventory.PrivilegePolicySudo})
	if err != nil {
		t.Fatalf("NewPrivilegePolicy: %v", err)
	}
	reqWithPriv := baseReq
	reqWithPriv.Privilege = algebraic.Some(sudoPol)
	pPriv, err := invmutate.RememberGateParams(reqWithPriv)
	if err != nil {
		t.Fatalf("RememberGateParams(withPriv): %v", err)
	}
	if pPriv["payload_digest"] == pBase["payload_digest"] {
		t.Fatal("Privilege 变更必须反映至 RememberGateParams payload_digest（INV-E4）")
	}

	privRef1, _ := secret.ParseRef("offline/sudo-1")
	privRef2, _ := secret.ParseRef("offline/sudo-2")
	reqRef1 := reqWithPriv
	reqRef1.PrivilegePasswordRef = algebraic.Some(privRef1)
	pRef1, err := invmutate.RememberGateParams(reqRef1)
	if err != nil {
		t.Fatalf("RememberGateParams(ref1): %v", err)
	}
	reqRef2 := reqWithPriv
	reqRef2.PrivilegePasswordRef = algebraic.Some(privRef2)
	pRef2, err := invmutate.RememberGateParams(reqRef2)
	if err != nil {
		t.Fatalf("RememberGateParams(ref2): %v", err)
	}
	if pRef1["payload_digest"] == pPriv["payload_digest"] || pRef1["payload_digest"] == pRef2["payload_digest"] {
		t.Fatal("PrivilegePasswordRef 变更必须反映至 RememberGateParams payload_digest（INV-E4）")
	}
}

func TestBundleGateParams_BindsAllowBindExistingHost(t *testing.T) {
	defer goleak.VerifyNone(t)
	hID, _ := inventory.ParseHostID("host-gp-1")
	ep, _ := netaddr.ParseEndpoint("10.0.9.20:22")
	h, _ := inventory.NewHost(inventory.HostSpec{ID: hID, Endpoint: ep})
	nID, _ := inventory.ParseNodeID("node-gp-1")
	n, _ := inventory.NewNode(inventory.NodeSpec{ID: nID, HostRef: hID, Origin: inventory.NewOriginManaged()})

	pFalse, err := invmutate.BundleGateParams(invresolve.UpsertManagedNodeBundleRequest{
		Host: h, Node: n, CreateOnly: true, AllowBindExistingHost: false,
	})
	if err != nil || pFalse["create_only"] != "true" || pFalse["allow_bind_existing_host"] != "false" {
		t.Fatalf("BundleGateParams(false) 失配: err=%v params=%v", err, pFalse)
	}
	pTrue, err := invmutate.BundleGateParams(invresolve.UpsertManagedNodeBundleRequest{
		Host: h, Node: n, CreateOnly: true, AllowBindExistingHost: true,
	})
	if err != nil || pTrue["allow_bind_existing_host"] != "true" {
		t.Fatalf("BundleGateParams(true) 失配: err=%v params=%v", err, pTrue)
	}
}
