package engine_test

import (
	"context"
	"slices"
	"testing"
	"time"

	"go.uber.org/goleak"
	"golang.org/x/crypto/ssh"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/core/ports"
)

func mustNodeIdentityID(t *testing.T, node inventory.Node) inventory.IdentityID {
	t.Helper()
	iid, ok := node.IdentityRef().Get()
	if !ok {
		t.Fatalf("节点 %s 缺少显式 IdentityRef", node.ID())
	}
	return iid
}

func mustPasswordRef(t *testing.T, pw *inventory.AuthPassword) secret.Ref {
	t.Helper()
	ref, ok := pw.PasswordRef().Get()
	if !ok {
		t.Fatal("AuthPassword 缺少 PasswordRef")
	}
	return ref
}

func storeTestSecret(t *testing.T, ctx context.Context, rig *rememberRig, keyName, plain string) secret.Ref {
	t.Helper()
	ref, err := secret.ParseRef("vault/" + keyName)
	if err != nil {
		t.Fatalf("ParseRef(%s): %v", keyName, err)
	}
	if err := secret.WithBytes([]byte(plain), func(box *secret.SecretBox) error {
		return rig.vault.PutAndVerify(ctx, ref, box)
	}); err != nil {
		t.Fatalf("vault.PutAndVerify: %v", err)
	}
	return ref
}

func TestEngine_AutoRemember_C1_CLIOverrideNeverMutatesManagedNode(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	srv := newRememberSSHStub(t, "override-new-pw", "override-sudo-pw")
	rig := newRememberRig(t, srv, rememberRigOpt{rememberMode: engine.RememberAsk})
	defer rig.close(t)

	oldRef := storeTestSecret(t, ctx, rig, "c1-orig-pw", "original-prod-pw")
	oldPwAuth, _ := inventory.NewAuthPassword(oldRef)
	mustCreateManagedNodeForRemember(t, ctx, rig.eng, "prod-c1", "127.0.0.1:22951", "deploy", oldPwAuth)

	otherUser, _ := option.ParseUsername("otheruser")
	otherHost, _ := option.ParseHostNameSpec("127.0.0.2")
	cases := []struct {
		name string
		opts option.OptionLayer
	}{
		{"cli_user_override", acceptNewCLIOpts().WithUser(otherUser)},
		{"cli_port_override", acceptNewCLIOpts().WithPort(22952)},
		{"cli_hostname_override", acceptNewCLIOpts().WithHostName(otherHost)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rig.resetNotices()
			rig.ui.resetRecordings()
			rig.ui.pushSecret("override-new-pw")
			out, err := rig.eng.Session().Exec(ctx, engine.ExecRequest{
				TargetSpec: "prod-c1", CLIOptions: tc.opts, Command: "whoami",
				RememberMode: algebraic.Some(engine.RememberAsk),
			})
			assertExecOK(t, out, err, tc.name)
			if texts, _ := rig.ui.recordedCounts(); texts != 0 {
				t.Fatalf("C1 范围覆写跳过前不得弹出 [y/N] 确认框，实际弹窗=%d", texts)
			}
			if !slices.Contains(rig.noticeKeys(), domi18n.KeyCommonStateForbidden) {
				t.Fatalf("C1 期望发送范围不匹配诊断通知 KeyCommonStateForbidden，实际=%v", rig.noticeKeys())
			}
			assertC1IdentityPreserved(t, ctx, rig, oldRef)
		})
	}

	assertC1PrivilegeOverrideSkipped(t, ctx, rig, otherUser)
}

func assertC1IdentityPreserved(t *testing.T, ctx context.Context, rig *rememberRig, oldRef secret.Ref) {
	t.Helper()
	identID, _ := inventory.ParseIdentityID("id-prod-c1")
	ident, _, err := rig.eng.Inventory().GetIdentity(ctx, identID, engine.InventoryQueryRequest{})
	if err != nil {
		t.Fatalf("GetIdentity: %v", err)
	}
	pwAuth, ok := ident.Auth().(*inventory.AuthPassword)
	if !ok || !mustPasswordRef(t, pwAuth).Equal(oldRef) || ident.User().String() != "deploy" {
		t.Fatalf("C1 回归：原受管节点身份被篡改: user=%s auth=%#v", ident.User(), ident.Auth())
	}
	assertVaultSecretEquals(t, ctx, rig.vault, oldRef, "original-prod-pw")
}

func assertC1PrivilegeOverrideSkipped(t *testing.T, ctx context.Context, rig *rememberRig, otherUser option.Username) {
	t.Helper()
	rig.resetNotices()
	rig.ui.resetRecordings()
	rig.ui.pushSecret("override-sudo-pw")
	out, err := rig.eng.Session().ExecPrivileged(ctx, engine.PrivilegeExecRequest{
		RemoteCall: engine.RemoteCall{
			TargetInput: engine.TargetInput{
				TargetSpec: "prod-c1",
				CLIOptions: acceptNewCLIOpts().WithUser(otherUser),
			},
			CallOptions: engine.CallOptions{RememberMode: algebraic.Some(engine.RememberAlways)},
		},
		Privilege:  mustRememberSudoReq(t, "id"),
		PromptMode: ports.PrivilegePromptForce,
	})
	assertExecOK(t, out, err, "C1 priv override")
	node, _, _ := rig.eng.Inventory().LookupNode(ctx, "prod-c1", engine.InventoryQueryRequest{})
	if node.PrivilegePasswordRef().IsSome() {
		t.Fatalf("C1 回归：CLI 范围覆写下的提权口令不得写入受管节点，实际=%v", node.PrivilegePasswordRef())
	}
	if !slices.Contains(rig.noticeKeys(), domi18n.KeyCommonStateForbidden) {
		t.Fatalf("C1 提权范围覆写期望诊断通知，实际=%v", rig.noticeKeys())
	}
}

func TestEngine_AutoRemember_C2_SharedExplicitIdentityForkedAndPreserved(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	srv := newRememberSSHStub(t, "rotated-node-pw", "sudo-unused")
	rig := newRememberRig(t, srv, rememberRigOpt{rememberMode: engine.RememberAlways})
	defer rig.close(t)

	uOps, _ := option.ParseUsername("ops")

	sharedNodeRef := storeTestSecret(t, ctx, rig, "c2-shared-a", "shared-old-pw-a")
	sharedNodePw, _ := inventory.NewAuthPassword(sharedNodeRef)
	sharedNodeAuth, _ := inventory.NewAuthComposite(algebraic.NewNonEmpty[inventory.AuthMethod](sharedNodePw, inventory.NewAuthPasswordPrompt()))
	sharedNodeIID, _ := inventory.ParseIdentityID("id-shared-nodes")
	sharedNodeIdent, _ := inventory.NewIdentity(inventory.IdentitySpec{ID: sharedNodeIID, User: uOps, Auth: sharedNodeAuth})
	if _, err := rig.eng.Inventory().CreateIdentity(ctx, engine.IdentityMutationRequest{Identity: sharedNodeIdent}); err != nil {
		t.Fatalf("CreateIdentity(shared-nodes): %v", err)
	}
	for _, spec := range []struct{ nid, ep string }{{"node-a", "127.0.0.1:22953"}, {"node-b", "127.0.0.1:22954"}} {
		ep, _ := netaddr.ParseEndpoint(spec.ep)
		hid, _ := inventory.ParseHostID("host-" + spec.nid)
		h, _ := inventory.NewHost(inventory.HostSpec{ID: hid, Endpoint: ep})
		_, _ = rig.eng.Inventory().CreateHost(ctx, engine.HostMutationRequest{Host: h})
		nid, _ := inventory.ParseNodeID(spec.nid)
		n, _ := inventory.NewNode(inventory.NodeSpec{ID: nid, HostRef: hid, IdentityRef: algebraic.Some(sharedNodeIID), Origin: inventory.NewOriginManaged()})
		if _, err := rig.eng.Inventory().CreateNode(ctx, engine.NodeMutationRequest{Node: n}); err != nil {
			t.Fatalf("CreateNode(%s): %v", spec.nid, err)
		}
	}

	sharedProfRef := storeTestSecret(t, ctx, rig, "c2-shared-b", "shared-old-pw-b")
	sharedProfPw, _ := inventory.NewAuthPassword(sharedProfRef)
	sharedProfAuth, _ := inventory.NewAuthComposite(algebraic.NewNonEmpty[inventory.AuthMethod](sharedProfPw, inventory.NewAuthPasswordPrompt()))
	sharedProfIID, _ := inventory.ParseIdentityID("id-shared-prof")
	sharedProfIdent, _ := inventory.NewIdentity(inventory.IdentitySpec{ID: sharedProfIID, User: uOps, Auth: sharedProfAuth})
	_, _ = rig.eng.Inventory().CreateIdentity(ctx, engine.IdentityMutationRequest{Identity: sharedProfIdent})
	pid, _ := inventory.ParseProfileID("prof-shared")
	prof, _ := inventory.NewProfile(inventory.ProfileSpec{ID: pid, IdentityRef: algebraic.Some(sharedProfIID)})
	if _, err := rig.eng.Inventory().CreateProfile(ctx, engine.ProfileMutationRequest{Profile: prof}); err != nil {
		t.Fatalf("CreateProfile: %v", err)
	}
	epP, _ := netaddr.ParseEndpoint("127.0.0.1:22955")
	hidP, _ := inventory.ParseHostID("host-node-p")
	hP, _ := inventory.NewHost(inventory.HostSpec{ID: hidP, Endpoint: epP})
	_, _ = rig.eng.Inventory().CreateHost(ctx, engine.HostMutationRequest{Host: hP})
	nidP, _ := inventory.ParseNodeID("node-p")
	nP, _ := inventory.NewNode(inventory.NodeSpec{ID: nidP, HostRef: hidP, IdentityRef: algebraic.Some(sharedProfIID), Origin: inventory.NewOriginManaged()})
	_, _ = rig.eng.Inventory().CreateNode(ctx, engine.NodeMutationRequest{Node: nP})

	sharedDefRef := storeTestSecret(t, ctx, rig, "c2-shared-c", "shared-old-pw-c")
	sharedDefPw, _ := inventory.NewAuthPassword(sharedDefRef)
	sharedDefAuth, _ := inventory.NewAuthComposite(algebraic.NewNonEmpty[inventory.AuthMethod](sharedDefPw, inventory.NewAuthPasswordPrompt()))
	sharedDefIID, _ := inventory.ParseIdentityID("id-shared-def")
	sharedDefIdent, _ := inventory.NewIdentity(inventory.IdentitySpec{ID: sharedDefIID, User: uOps, Auth: sharedDefAuth})
	_, _ = rig.eng.Inventory().CreateIdentity(ctx, engine.IdentityMutationRequest{Identity: sharedDefIdent})
	if _, err := rig.eng.Inventory().SetDefaultIdentity(ctx, engine.SetDefaultIdentityRequest{IdentityID: algebraic.Some(sharedDefIID)}); err != nil {
		t.Fatalf("SetDefaultIdentity: %v", err)
	}
	epD, _ := netaddr.ParseEndpoint("127.0.0.1:22956")
	hidD, _ := inventory.ParseHostID("host-node-d")
	hD, _ := inventory.NewHost(inventory.HostSpec{ID: hidD, Endpoint: epD})
	_, _ = rig.eng.Inventory().CreateHost(ctx, engine.HostMutationRequest{Host: hD})
	nidD, _ := inventory.ParseNodeID("node-d")
	nD, _ := inventory.NewNode(inventory.NodeSpec{ID: nidD, HostRef: hidD, IdentityRef: algebraic.Some(sharedDefIID), Origin: inventory.NewOriginManaged()})
	_, _ = rig.eng.Inventory().CreateNode(ctx, engine.NodeMutationRequest{Node: nD})

	for _, tc := range []c2SharedCase{
		{"node-a", sharedNodeIID, sharedNodeRef, "shared-old-pw-a"},
		{"node-p", sharedProfIID, sharedProfRef, "shared-old-pw-b"},
		{"node-d", sharedDefIID, sharedDefRef, "shared-old-pw-c"},
	} {
		assertC2ForkedPreservingShared(t, ctx, rig, tc)
	}

	nodeB, _, _ := rig.eng.Inventory().LookupNode(ctx, "node-b", engine.InventoryQueryRequest{})
	if !mustNodeIdentityID(t, nodeB).Equal(sharedNodeIID) {
		t.Fatalf("node-b 应继续指向共享身份，实际=%v", nodeB.IdentityRef())
	}
}

type c2SharedCase struct {
	nodeID    string
	sharedIID inventory.IdentityID
	sharedRef secret.Ref
	oldPlain  string
}

func assertC2ForkedPreservingShared(t *testing.T, ctx context.Context, rig *rememberRig, tc c2SharedCase) {
	t.Helper()
	rig.ui.pushSecret("rotated-node-pw")
	out, err := rig.eng.Session().Exec(ctx, engine.ExecRequest{
		TargetSpec: tc.nodeID, CLIOptions: acceptNewCLIOpts(), Command: "id",
	})
	assertExecOK(t, out, err, "C2-"+tc.nodeID)

	updatedNode, _, err := rig.eng.Inventory().LookupNode(ctx, tc.nodeID, engine.InventoryQueryRequest{})
	if err != nil {
		t.Fatalf("LookupNode(%s): %v", tc.nodeID, err)
	}
	forkedIID := mustNodeIdentityID(t, updatedNode)
	if forkedIID.Equal(tc.sharedIID) {
		t.Fatalf("C2 回归(%s)：共享身份必须派生独立 Identity，实际=%v", tc.nodeID, updatedNode.IdentityRef())
	}
	forkedIdent, _, _ := rig.eng.Inventory().GetIdentity(ctx, forkedIID, engine.InventoryQueryRequest{})
	forkedPw := findPasswordInComposite(t, forkedIdent.Auth())
	assertVaultSecretEquals(t, ctx, rig.vault, mustPasswordRef(t, forkedPw), "rotated-node-pw")

	origIdent, _, _ := rig.eng.Inventory().GetIdentity(ctx, tc.sharedIID, engine.InventoryQueryRequest{})
	origPw := findPasswordInComposite(t, origIdent.Auth())
	if !mustPasswordRef(t, origPw).Equal(tc.sharedRef) {
		t.Fatalf("C2 回归(%s)：共享原身份密码引用被篡改: %#v", tc.nodeID, origIdent.Auth())
	}
	assertVaultSecretEquals(t, ctx, rig.vault, tc.sharedRef, tc.oldPlain)
}

func findPasswordInComposite(t *testing.T, auth inventory.AuthMethod) *inventory.AuthPassword {
	t.Helper()
	comp, ok := auth.(*inventory.AuthComposite)
	if !ok {
		t.Fatalf("期望保留 AuthComposite，实际=%T", auth)
	}
	for _, sub := range comp.Methods() {
		if pw, isPW := sub.(*inventory.AuthPassword); isPW {
			return pw
		}
	}
	t.Fatalf("AuthComposite 缺失 AuthPassword: %#v", comp.Methods())
	return nil
}

func TestEngine_AutoRemember_H1_UntrustedHostKeyNeverPersists(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	keyRig := newRememberRig(t, newRememberSSHStub(t, "h1-pw", "h1-sudo"), rememberRigOpt{rememberMode: engine.RememberAlways})
	defer keyRig.close(t)
	pub, keyPath, _ := writeUnencryptedTestKeyInRoot(t, keyRig.base.rootFS, keyRig.base.homeDir, "id_h1_plain")
	keyRig.srv.authorizedPubs = []ssh.PublicKey{pub}

	noCheckOpts := option.UnsetOptionLayer().WithStrictHostKeyChecking(option.StrictHostKeyCheckingNo)

	keyRig.ui.pushSecret("h1-pw")
	out, err := keyRig.eng.Session().Exec(ctx, engine.ExecRequest{
		TargetSpec: "deploy@127.0.0.1:22957", CLIOptions: noCheckOpts, Command: "id", RememberAlias: "never-save-pw",
	})
	assertExecOK(t, out, err, "H1 adhoc pw no-check")

	out, err = keyRig.eng.Session().Exec(ctx, engine.ExecRequest{
		TargetSpec: "deploy@127.0.0.1:22958",
		CLIOptions: noCheckOpts.WithIdentityFiles(mustIdentityPathList(t, keyPath)).WithIdentitiesOnly(true),
		Command:    "id", RememberAlias: "never-save-key",
	})
	assertExecOK(t, out, err, "H1 adhoc key no-check")

	nodes, _, _ := keyRig.eng.Inventory().ListNodes(ctx, engine.InventoryQueryRequest{})
	if len(nodes) != 0 {
		t.Fatalf("H1 回归：StrictHostKeyChecking=no 下绝不能持久化临时节点，实际=%d", len(nodes))
	}

	mustCreateManagedNodeForRemember(t, ctx, keyRig.eng, "managed-h1", "127.0.0.1:22959", "deploy", inventory.NewAuthPasswordPrompt())
	keyRig.ui.pushSecret("h1-pw")
	out, err = keyRig.eng.Session().Exec(ctx, engine.ExecRequest{
		TargetSpec: "managed-h1", CLIOptions: noCheckOpts, Command: "id",
	})
	assertExecOK(t, out, err, "H1 managed pw no-check")
	keyRig.ui.pushSecret("h1-sudo")
	out, err = keyRig.eng.Session().ExecPrivileged(ctx, engine.PrivilegeExecRequest{
		RemoteCall: engine.RemoteCall{
			TargetInput: engine.TargetInput{TargetSpec: "managed-h1", CLIOptions: noCheckOpts},
		},
		Privilege:  mustRememberSudoReq(t, "id"),
		PromptMode: ports.PrivilegePromptForce,
	})
	assertExecOK(t, out, err, "H1 managed priv no-check")

	mNode, _, _ := keyRig.eng.Inventory().LookupNode(ctx, "managed-h1", engine.InventoryQueryRequest{})
	mIdent, _, _ := keyRig.eng.Inventory().GetIdentity(ctx, mustNodeIdentityID(t, mNode), engine.InventoryQueryRequest{})
	if pw, ok := mIdent.Auth().(*inventory.AuthPassword); !ok || pw.PasswordRef().IsSome() || mNode.PrivilegePasswordRef().IsSome() {
		t.Fatalf("H1 回归：StrictHostKeyChecking=no 下不得保存受管凭据或提权口令: auth=%#v priv=%v", mIdent.Auth(), mNode.PrivilegePasswordRef())
	}
}

func TestEngine_AutoRemember_H2_CLIDifferentKeyPassphrasePreservesSavedKey(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	srv := newRememberSSHStub(t, "", "sudo-unused")
	rig := newRememberRig(t, srv, rememberRigOpt{rememberMode: engine.RememberAlways})
	defer rig.close(t)

	_, keyAPath, fpAStr := writeEncryptedTestKeyInRoot(t, rig.base.rootFS, rig.base.homeDir, "id_key_a", "pass-key-A")
	pubB, keyBPath, fpBStr := writeEncryptedTestKeyInRoot(t, rig.base.rootFS, rig.base.homeDir, "id_key_b", "pass-key-B")
	srv.authorizedPubs = []ssh.PublicKey{pubB}

	refA := storeTestSecret(t, ctx, rig, "h2-key-a", "pass-key-A")
	kpA, _ := inventory.ParseKeyPathSpec(keyAPath)
	fpA, _ := inventory.ParseKeyFingerprint(fpAStr)
	pbA, _ := inventory.NewKeyPassphraseBinding(refA, fpA)
	authA, _ := inventory.NewAuthPrivateKey(algebraic.NewNonEmpty(kpA), algebraic.Some(pbA), nil)
	mustCreateManagedNodeForRemember(t, ctx, rig.eng, "node-h2", "127.0.0.1:22960", "deploy", authA)

	rig.ui.pushSecret("pass-key-B")
	out, err := rig.eng.Session().Exec(ctx, engine.ExecRequest{
		TargetSpec: "node-h2",
		CLIOptions: keyCLIOpts(t, keyBPath),
		Command:    "id",
	})
	assertExecOK(t, out, err, "H2 -i keyB")

	node, _, _ := rig.eng.Inventory().LookupNode(ctx, "node-h2", engine.InventoryQueryRequest{})
	ident, _, _ := rig.eng.Inventory().GetIdentity(ctx, mustNodeIdentityID(t, node), engine.InventoryQueryRequest{})
	comp, ok := ident.Auth().(*inventory.AuthComposite)
	if !ok {
		t.Fatalf("H2 回归：期望升级为 AuthComposite 保留 /keyA 并追加 /keyB，实际=%T", ident.Auth())
	}
	var sawA, sawB bool
	for _, sub := range comp.Methods() {
		pk, isPK := sub.(*inventory.AuthPrivateKey)
		if !isPK {
			continue
		}
		pb, hasPB := pk.Passphrase().Get()
		if !hasPB {
			continue
		}
		kpHead, _ := pk.KeyPaths().Head()
		p := kpHead.String()
		if p == keyAPath && pb.PassphraseRef().Equal(refA) && pb.KeyFingerprint().String() == fpAStr {
			sawA = true
		}
		if p == keyBPath && !pb.PassphraseRef().Equal(refA) && pb.KeyFingerprint().String() == fpBStr {
			sawB = true
			assertVaultSecretEquals(t, ctx, rig.vault, pb.PassphraseRef(), "pass-key-B")
		}
	}
	if !sawA || !sawB {
		t.Fatalf("H2 回归：AuthComposite 缺失原 keyA 或新 keyB 绑定: sawA=%v sawB=%v methods=%#v", sawA, sawB, comp.Methods())
	}
	assertVaultSecretEquals(t, ctx, rig.vault, refA, "pass-key-A")
}

func writeUnencryptedTestKeyInRoot(
	t *testing.T,
	rootFS ports.ScopedRootFS,
	dir pathalg.LocalDir,
	name string,
) (ssh.PublicKey, string, string) {
	t.Helper()
	return writeUnencryptedEd25519KeyInRoot(t, rootFS, dir, name)
}
