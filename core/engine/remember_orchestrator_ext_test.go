package engine_test

import (
	"bytes"
	"context"
	"slices"
	"testing"
	"time"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/engine"
)

func acceptNewCLIOpts() option.OptionLayer {
	return option.UnsetOptionLayer().WithStrictHostKeyChecking(option.StrictHostKeyCheckingAcceptNew)
}

func keyCLIOpts(t *testing.T, keyPath string) option.OptionLayer {
	t.Helper()
	return acceptNewCLIOpts().WithIdentityFiles(mustIdentityPathList(t, keyPath)).WithIdentitiesOnly(true)
}

func assertExecOK(t *testing.T, out execution.ExecutionOutcome, err error, label string) {
	t.Helper()
	if err != nil {
		t.Fatalf("%s 期望成功，实际 err=%v", label, err)
	}
	comp, ok := out.(*execution.OutcomeCompleted)
	if !ok || !comp.Succeeded() {
		t.Fatalf("%s 期望 OutcomeCompleted(exit=0)，实际=%#v", label, out)
	}
}

func TestEngine_AutoRemember_AdHocScenarios(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	assertAdHocAskAcceptAndDecline(t, ctx)
	assertAdHocAlwaysKeyAndOverride(t, ctx)
}

func assertAdHocAskAcceptAndDecline(t *testing.T, ctx context.Context) {
	t.Helper()
	srv := newRememberSSHStub(t, "ssh-pass-ask", "sudo-unused")
	rig := newRememberRig(t, srv, rememberRigOpt{rememberMode: engine.RememberAsk})
	defer rig.close(t)

	rig.ui.pushSecret("ssh-pass-ask")
	rig.ui.pushText("")
	out, err := rig.eng.Session().Exec(ctx, engine.ExecRequest{
		TargetSpec: "deploy@127.0.0.1:22901", CLIOptions: acceptNewCLIOpts(), Command: "id",
	})
	assertExecOK(t, out, err, "AdHoc Ask 空回答")
	nodes, _, err := rig.eng.Inventory().ListNodes(ctx, engine.InventoryQueryRequest{})
	if err != nil || len(nodes) != 0 || len(rig.noticeKeys()) != 0 {
		t.Fatalf("Ask 拒绝后不应落盘或告警: nodes=%d notices=%v err=%v", len(nodes), rig.noticeKeys(), err)
	}

	rig.ui.resetRecordings()
	rig.ui.pushSecret("ssh-pass-ask")
	rig.ui.pushText("y")
	out, err = rig.eng.Session().Exec(ctx, engine.ExecRequest{
		TargetSpec: "deploy@127.0.0.1:22902", CLIOptions: acceptNewCLIOpts(),
		Command: "hostname", RememberAlias: "web-ask",
	})
	assertExecOK(t, out, err, "AdHoc Ask 同意保存")
	textReqs := rig.ui.recordedTextReqs()
	if len(textReqs) != 1 {
		t.Fatalf("期望弹出 1 次确认提示，实际=%d", len(textReqs))
	}
	if bodyMsg, ok := textReqs[0].BodyMessage().Get(); !ok || bodyMsg.ID() != domi18n.KeyUCEngineRememberNodeCredPrompt {
		t.Fatalf("期望弹出 KeyUCEngineRememberNodeCredPrompt，实际 ok=%v id=%v", ok, bodyMsg.ID())
	}
	if !slices.Equal(rig.noticeKeys(), []domi18n.MessageID{domi18n.KeyUCEngineRememberSavedNotice}) {
		t.Fatalf("期望收到 SavedNotice，实际=%v", rig.noticeKeys())
	}
	assertSavedNodePasswordAndZeroPromptReExec(t, ctx, rig, "web-ask", "ssh-pass-ask")
}

func assertSavedNodePasswordAndZeroPromptReExec(t *testing.T, ctx context.Context, rig *rememberRig, nodeID, wantPass string) {
	t.Helper()
	node, _, err := rig.eng.Inventory().LookupNode(ctx, nodeID, engine.InventoryQueryRequest{})
	if err != nil {
		t.Fatalf("LookupNode(%s): %v", nodeID, err)
	}
	identID, ok := node.IdentityRef().Get()
	if !ok {
		t.Fatalf("自动记忆节点 %s 缺少 IdentityRef", nodeID)
	}
	ident, _, err := rig.eng.Inventory().GetIdentity(ctx, identID, engine.InventoryQueryRequest{})
	if err != nil {
		t.Fatalf("GetIdentity(%s): %v", identID, err)
	}
	pwAuth, ok := ident.Auth().(*inventory.AuthPassword)
	if !ok {
		t.Fatalf("期望绑定有效 AuthPassword，实际=%T", ident.Auth())
	}
	pwRef, hasRef := pwAuth.PasswordRef().Get()
	if !hasRef || !pwRef.IsValid() {
		t.Fatalf("期望绑定有效 PasswordRef，实际=%v", pwAuth.PasswordRef())
	}
	assertVaultSecretEquals(t, ctx, rig.vault, pwRef, wantPass)

	dialsBefore := rig.srv.dialCount.Load()
	rig.ui.resetRecordings()
	out, err := rig.eng.Session().Exec(ctx, engine.ExecRequest{
		TargetSpec: nodeID, CLIOptions: acceptNewCLIOpts(), Command: "uptime",
	})
	assertExecOK(t, out, err, "已存受管节点二次直连")
	texts, secrets := rig.ui.recordedCounts()
	if texts != 0 || secrets != 0 || rig.srv.dialCount.Load() <= dialsBefore {
		t.Fatalf("期望新拨号且零交互复用已存密码: dials=%d->%d texts=%d secrets=%d", dialsBefore, rig.srv.dialCount.Load(), texts, secrets)
	}
}

func assertAdHocAlwaysKeyAndOverride(t *testing.T, ctx context.Context) {
	t.Helper()
	srv := newRememberSSHStub(t, "unused-pw", "unused-sudo")
	rig := newRememberRig(t, srv, rememberRigOpt{rememberMode: engine.RememberAlways})
	defer rig.close(t)
	encPub, encPath, wantFP := writeEncryptedTestKeyInRoot(t, rig.base.rootFS, rig.base.sshDir, "id_enc_rem", "enc-key-pass")
	plainPub, plainPath := writeTestKeyInRoot(t, rig.base.rootFS, rig.base.sshDir, "id_plain_rem")
	srv.authorizedPubs = append(srv.authorizedPubs, encPub, plainPub)

	rig.ui.pushSecret("enc-key-pass")
	out, err := rig.eng.Session().Exec(ctx, engine.ExecRequest{
		TargetSpec: "deploy@127.0.0.1:22903", CLIOptions: keyCLIOpts(t, encPath),
		Command: "whoami", RememberAlias: "enc-node",
	})
	assertExecOK(t, out, err, "AdHoc Always 加密私钥")
	assertSavedKeyPassphraseBinding(t, ctx, rig, "enc-node", wantFP, "enc-key-pass")

	rig.resetNotices()
	rig.ui.resetRecordings()
	out, err = rig.eng.Session().Exec(ctx, engine.ExecRequest{
		TargetSpec: "deploy@127.0.0.1:22904", CLIOptions: keyCLIOpts(t, plainPath),
		Command: "whoami", RememberAlias: "plain-node",
	})
	assertExecOK(t, out, err, "AdHoc Always 无密私钥")
	if _, _, err := rig.eng.Inventory().LookupNode(ctx, "plain-node", engine.InventoryQueryRequest{}); err != nil {
		t.Fatalf("无密私钥节点 plain-node 应已保存: %v", err)
	}
	if !slices.Equal(rig.noticeKeys(), []domi18n.MessageID{domi18n.KeyUCEngineRememberSavedNotice}) {
		t.Fatalf("无密私钥保存应触发 SavedNotice: got=%v", rig.noticeKeys())
	}

	rig.resetNotices()
	out, err = rig.eng.Session().Exec(ctx, engine.ExecRequest{
		TargetSpec: "deploy@127.0.0.1:22905", CLIOptions: keyCLIOpts(t, plainPath),
		Command: "whoami", RememberMode: algebraic.Some(engine.RememberNever), RememberAlias: "never-node",
	})
	assertExecOK(t, out, err, "单次 RememberNever 覆盖")
	if _, _, err := rig.eng.Inventory().LookupNode(ctx, "never-node", engine.InventoryQueryRequest{}); err == nil {
		t.Fatalf("RememberNever 覆盖下绝不应保存 never-node")
	}
	if len(rig.noticeKeys()) != 0 {
		t.Fatalf("RememberNever 覆盖下不应产生记忆通知: %v", rig.noticeKeys())
	}
}

func assertSavedKeyPassphraseBinding(t *testing.T, ctx context.Context, rig *rememberRig, nodeID, wantFP, wantPass string) {
	t.Helper()
	node, _, err := rig.eng.Inventory().LookupNode(ctx, nodeID, engine.InventoryQueryRequest{})
	if err != nil {
		t.Fatalf("LookupNode(%s): %v", nodeID, err)
	}
	identID, _ := node.IdentityRef().Get()
	ident, _, err := rig.eng.Inventory().GetIdentity(ctx, identID, engine.InventoryQueryRequest{})
	if err != nil {
		t.Fatalf("GetIdentity(%s): %v", identID, err)
	}
	pk, ok := ident.Auth().(*inventory.AuthPrivateKey)
	if !ok {
		t.Fatalf("期望 AuthPrivateKey，实际=%T", ident.Auth())
	}
	binding, ok := pk.Passphrase().Get()
	if !ok || binding.KeyFingerprint().String() != wantFP {
		t.Fatalf("期望绑定真实指纹 %q，实际=%v", wantFP, binding)
	}
	assertVaultSecretEquals(t, ctx, rig.vault, binding.PassphraseRef(), wantPass)

	rig.ui.resetRecordings()
	out, err := rig.eng.Session().Exec(ctx, engine.ExecRequest{TargetSpec: nodeID, CLIOptions: acceptNewCLIOpts(), Command: "date"})
	assertExecOK(t, out, err, "已存加密私钥节点二次直连")
	texts, secrets := rig.ui.recordedCounts()
	if texts != 0 || secrets != 0 {
		t.Fatalf("已存加密私钥二次直连不应再弹窗: texts=%d secrets=%d", texts, secrets)
	}
}

func TestEngine_AutoRemember_ManagedAndSameSessionPrivilege(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	assertManagedCredentialBackfill(t, ctx)
	assertManagedAndAdHocPrivilegeChain(t, ctx)
}

func assertManagedCredentialBackfill(t *testing.T, ctx context.Context) {
	t.Helper()
	srv := newRememberSSHStub(t, "managed-login-pw", "unused-sudo")
	rig := newRememberRig(t, srv, rememberRigOpt{rememberMode: engine.RememberAlways})
	defer rig.close(t)

	encPub, encPath, wantFP := writeEncryptedTestKeyInRoot(t, rig.base.rootFS, rig.base.sshDir, "id_mng_enc", "mng-key-pw")
	srv.authorizedPubs = append(srv.authorizedPubs, encPub)

	mustCreateManagedNodeForRemember(t, ctx, rig.eng, "mng-pw", "127.0.0.1:22911", "deploy", inventory.NewAuthPasswordPrompt())
	rig.ui.pushSecret("managed-login-pw")
	out, err := rig.eng.Session().Exec(ctx, engine.ExecRequest{TargetSpec: "mng-pw", CLIOptions: acceptNewCLIOpts(), Command: "id"})
	assertExecOK(t, out, err, "受管节点补绑登录密码")
	assertSavedNodePasswordAndZeroPromptReExec(t, ctx, rig, "mng-pw", "managed-login-pw")

	kp, err := inventory.ParseKeyPathSpec(encPath)
	if err != nil {
		t.Fatalf("ParseKeyPathSpec: %v", err)
	}
	pkAuth, err := inventory.NewAuthPrivateKey(algebraic.NewNonEmpty(kp), algebraic.None[inventory.KeyPassphraseBinding](), nil)
	if err != nil {
		t.Fatalf("NewAuthPrivateKey: %v", err)
	}
	mustCreateManagedNodeForRemember(t, ctx, rig.eng, "mng-key", "127.0.0.1:22912", "deploy", pkAuth)
	rig.ui.pushSecret("mng-key-pw")
	out, err = rig.eng.Session().Exec(ctx, engine.ExecRequest{TargetSpec: "mng-key", CLIOptions: acceptNewCLIOpts(), Command: "id"})
	assertExecOK(t, out, err, "受管节点补绑私钥口令")
	assertSavedKeyPassphraseBinding(t, ctx, rig, "mng-key", wantFP, "mng-key-pw")
}

func assertManagedAndAdHocPrivilegeChain(t *testing.T, ctx context.Context) {
	t.Helper()
	srv := newRememberSSHStub(t, "chain-login-pw", "chain-sudo-pw")
	srv.sudoExitCode.Store(7)
	rig := newRememberRig(t, srv, rememberRigOpt{rememberMode: engine.RememberAsk})
	defer rig.close(t)

	pub, keyPath := writeTestKeyInRoot(t, rig.base.rootFS, rig.base.sshDir, "id_mng_priv")
	srv.authorizedPubs = append(srv.authorizedPubs, pub)
	kp, _ := inventory.ParseKeyPathSpec(keyPath)
	pkAuth, _ := inventory.NewAuthPrivateKey(algebraic.NewNonEmpty(kp), algebraic.None[inventory.KeyPassphraseBinding](), nil)
	mustCreateManagedNodeForRemember(t, ctx, rig.eng, "mng-priv", "127.0.0.1:22913", "deploy", pkAuth)

	rig.ui.pushSecret("chain-sudo-pw")
	rig.ui.pushText("yes")
	var stdout bytes.Buffer
	out, err := rig.eng.Session().ExecPrivileged(ctx, engine.PrivilegeExecRequest{
		RemoteCall: engine.RemoteCall{TargetInput: engine.TargetInput{TargetSpec: "mng-priv", CLIOptions: acceptNewCLIOpts()}},
		Privilege:  mustRememberSudoReq(t, "false"),
		Stdout:     &stdout,
	})
	if err != nil {
		t.Fatalf("受管节点 ExecPrivileged(exit 7): %v", err)
	}
	if comp, ok := out.(*execution.OutcomeCompleted); !ok || comp.Succeeded() {
		t.Fatalf("期望非零退出码 OutcomeCompleted，实际=%#v", out)
	}
	assertNodeHasSavedSudo(t, ctx, rig, "mng-priv", "chain-sudo-pw")

	rig.ui.resetRecordings()
	rig.ui.pushSecret("chain-login-pw", "chain-sudo-pw")
	stdout.Reset()
	out, err = rig.eng.Session().ExecPrivileged(ctx, engine.PrivilegeExecRequest{
		RemoteCall: engine.RemoteCall{
			TargetInput: engine.TargetInput{TargetSpec: "deploy@127.0.0.1:22914", CLIOptions: acceptNewCLIOpts()},
			CallOptions: engine.CallOptions{RememberMode: algebraic.Some(engine.RememberAlways), RememberAlias: "chain-web"},
		},
		Privilege: mustRememberSudoReq(t, "id"),
		Stdout:    &stdout,
	})
	if err != nil {
		t.Fatalf("同会话串联 ExecPrivileged: %v", err)
	}
	if _, ok := out.(*execution.OutcomeCompleted); !ok {
		t.Fatalf("期望 OutcomeCompleted，实际=%#v", out)
	}
	assertNodeHasSavedSudo(t, ctx, rig, "chain-web", "chain-sudo-pw")

	srv.sudoExitCode.Store(0)
	rig.ui.resetRecordings()
	stdout.Reset()
	out, err = rig.eng.Session().ExecPrivileged(ctx, engine.PrivilegeExecRequest{
		RemoteCall:              engine.RemoteCall{TargetInput: engine.TargetInput{TargetSpec: "chain-web", CLIOptions: acceptNewCLIOpts()}},
		UseNodePrivilegeDefault: true,
		Command:                 algebraic.Some(mustRememberCmdPlan(t, "id")),
		Stdout:                  &stdout,
	})
	assertExecOK(t, out, err, "同会话串联后零交互复连提权")
	texts, secrets := rig.ui.recordedCounts()
	if texts != 0 || secrets != 0 || stdout.String() != "uid=0(root)\n" {
		t.Fatalf("复连提权期望零交互且输出 root: texts=%d secrets=%d stdout=%q", texts, secrets, stdout.String())
	}
}

func assertNodeHasSavedSudo(t *testing.T, ctx context.Context, rig *rememberRig, nodeID, wantSudoPass string) {
	t.Helper()
	node, _, err := rig.eng.Inventory().LookupNode(ctx, nodeID, engine.InventoryQueryRequest{})
	if err != nil {
		t.Fatalf("LookupNode(%s): %v", nodeID, err)
	}
	privPol, ok := node.Privilege().Get()
	if !ok || privPol.Method() != inventory.PrivilegePolicySudo {
		t.Fatalf("节点 %s 期望保存 PrivilegePolicySudo，实际=%v", nodeID, privPol)
	}
	ref, ok := node.PrivilegePasswordRef().Get()
	if !ok {
		t.Fatalf("节点 %s 期望保存 PrivilegePasswordRef", nodeID)
	}
	assertVaultSecretEquals(t, ctx, rig.vault, ref, wantSudoPass)
}
