package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"
	"go.uber.org/goleak"
	"golang.org/x/crypto/ssh"

	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/cli"
	"github.com/wentf9/xops-cli/internal/entry/tui"
)

type tuiAntiErasureObserver struct {
	*engine.Engine
	mu          sync.Mutex
	savedNodeID string
	loadedCh    chan struct{}
	savedCh     chan struct{}
}

func (o *tuiAntiErasureObserver) GetInventorySnapshot(ctx context.Context, req engine.InventoryQueryRequest) (engine.InventorySnapshot, error) {
	snap, err := o.Engine.GetInventorySnapshot(ctx, req)
	if err == nil {
		select {
		case o.loadedCh <- struct{}{}:
		default:
		}
	}
	return snap, err
}

func (o *tuiAntiErasureObserver) UpsertManagedNodeBundle(ctx context.Context, req engine.UpsertManagedNodeBundleRequest) (engine.MutationResult, error) {
	res, err := o.Engine.UpsertManagedNodeBundle(ctx, req)
	if err == nil {
		o.mu.Lock()
		o.savedNodeID = req.Node.ID().String()
		o.mu.Unlock()
		select {
		case o.savedCh <- struct{}{}:
		default:
		}
	}
	return res, err
}

func (o *tuiAntiErasureObserver) SavedNodeID() string {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.savedNodeID
}

// TestADR021_AntiErasure_RotateDoctorEnrollAndTUIE2E 覆盖 R-B6 全仓防静默擦除清单 #2/#3/#4/#5/#9：
//  1. #2 vault rotate 将 off_anti/rot_old 轮换至 off_anti/rot_new，验证全图 6 处凭据引用
//     （AuthPassword/AuthPrivateKey/RuleTOTP/RuleSecretRef/Node.PrivilegePasswordRef/Profile.PrivilegePasswordRef）
//     原子替换且 AdHocRules/Profiles/DefaultIdentity/SyncSource 零静默擦除；
//  2. #3 doctor --fix（key_fingerprint）回填带 SyncSource 加密私钥身份的 INV-F1 指纹并零擦除；
//  3. #4/#5 EnrollEncryptedPrivateKeyIdentityFromBytes / EnrollTOTPFromBytes / EnrollChallenge / WithPendingEnrollment 零擦除；
//  4. #9 真实 tui.Run 节点表单编辑归并（tuiform.MergeEditedNodeBundle + UpsertManagedNodeBundle）零擦除。
func TestADR021_AntiErasure_RotateDoctorEnrollAndTUIE2E(t *testing.T) {
	t.Cleanup(func() { goleak.VerifyNone(t) })
	ctx := context.Background()
	homeDir, xopsHome := setupIsolatedRootEnv(t)

	const (
		keyPass    = "EncKey!AntiErasure#2026"
		rotNewPass = "RotatedSecret!Value#2026"
	)
	pkPath, pkFP := writeEncryptedTestEd25519Key(t, homeDir, "id_anti_pk", rotNewPass)
	bfPath, wantFP := writeEncryptedTestEd25519Key(t, homeDir, "id_anti_bf", keyPass)
	kfPath := seedMultiItemKeyFileVault(t, ctx, homeDir, xopsHome, "vault_anti2", "off_anti", "anti2.key", map[string]string{
		"rot_old":       keyPass,
		"backfill_pass": keyPass,
	})
	writeConfigYAML(t, xopsHome, buildAntiErasurePart2ConfigYAML(kfPath, pkPath, pkFP, bfPath))

	exp := antiErasureExpectation{
		wantJumpHop:       "bastion-old",
		wantProfPrivRef:   "off_anti/rot_old",
		wantSyncHostID:    "h-sync",
		wantSyncIdentIDs:  []string{"id-backfill", "id-enroll", "id-pw"},
		wantSyncNodeID:    "node-sync",
		wantNodeProfiles:  []string{"prof-chain"},
		wantDefaultIdent:  "id-default",
		wantAdHocRuleCnt:  2,
		wantProfileNames:  []string{"prof-adhoc", "prof-chain"},
		wantSyncSourceKey: "/etc/ssh/root_config",
	}
	assertAntiErasureDiskInvariants(t, ctx, xopsHome, "part2_seed", exp)

	rt, err := wireRuntime(ctx, cli.EngineInitOptions{}, runtimeModeCLI, strings.NewReader(""), io.Discard)
	if err != nil {
		t.Fatalf("wireRuntime(CLI part2): %v", err)
	}
	defer func() { _ = rt.Close(ctx) }()

	// #2: vault rotate 6 位置全量原子轮换（含 Profile.PrivilegePasswordRef）。
	assertAntiErasureStep2Rotate6Sites(t, ctx, rt.engine, xopsHome, rotNewPass, &exp)
	// #3: doctor --fix key_fingerprint 指纹回填。
	assertAntiErasureStep3DoctorFixBackfill(t, ctx, rt.engine, xopsHome, wantFP, exp)
	// #4 & #5: key_enroll / challenge_enroll / pending_enroll_fsm。
	assertAntiErasureStep4And5Enrolls(t, ctx, rt.engine, xopsHome, bfPath, keyPass, wantFP, exp)
	// #9: TUI 真实节点表单编辑归并（tuiform.MergeEditedNodeBundle + UpsertManagedNodeBundle）。
	assertAntiErasureStep9TUINodeFormEdit(t, ctx, rt.engine, xopsHome, exp)

	if err := rt.Close(ctx); err != nil {
		t.Fatalf("rt.Close(part2): %v", err)
	}
	assertZeroRemainingLocks(t, xopsHome)
}

func writeEncryptedTestEd25519Key(t *testing.T, homeDir pathalg.LocalDir, name, passphrase string) (keyPath, fp string) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("ed25519.GenerateKey: %v", err)
	}
	sshPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatalf("ssh.NewPublicKey: %v", err)
	}
	pemBlock, err := ssh.MarshalPrivateKeyWithPassphrase(priv, "xops-anti-e2e", []byte(passphrase))
	if err != nil {
		t.Fatalf("MarshalPrivateKeyWithPassphrase: %v", err)
	}
	sshDir := filepath.Join(filepath.FromSlash(homeDir.String()), ".ssh")
	if err := os.MkdirAll(sshDir, 0o700); err != nil {
		t.Fatalf("MkdirAll(.ssh): %v", err)
	}
	keyPath = filepath.Join(sshDir, name)
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(pemBlock), 0o600); err != nil {
		t.Fatalf("WriteFile(%s): %v", keyPath, err)
	}
	return keyPath, ssh.FingerprintSHA256(sshPub)
}

func buildAntiErasurePart2ConfigYAML(kfPath, pkPath, pkFP, bfPath string) string {
	slashKF := filepath.ToSlash(kfPath)
	slashPK := filepath.ToSlash(pkPath)
	slashBF := filepath.ToSlash(bfPath)
	return fmt.Sprintf(`version: 2
revision: 1
vault:
  default_store: off_anti
  stores:
    off_anti:
      kind: offline_aead
      path: vault_anti2
      unlock: key_file
      key_file: %q
policy:
  cli_default: direct_operator
adhoc_rules:
  - name: rule-cidr
    cidrs: ["10.71.0.0/16"]
    profile: prof-adhoc
  - name: rule-domain
    domains: ["anti2.internal"]
    profile: prof-adhoc
inventory:
  default_identity: id-default
  known_stores: [off_anti]
  profiles:
    prof-adhoc:
      identity: id-default
      tags: [adhoc-keep]
    prof-chain:
      proxy:
        kind: jump
        hops: [bastion-old]
      privilege:
        method: sudo
      privilege_password_ref:
        store: off_anti
        item: rot_old
      tags: [chain-keep]
  hosts:
    h-bastion:
      address: 10.71.0.1
      port: 22
    h-sync:
      address: 10.71.1.10
      port: 22
      sync_source:
        format: openssh
        source_key: "/etc/ssh/root_config"
        external_id: h-sync
  identities:
    id-default:
      user: defops
      auth:
        kind: agent
    id-pw:
      user: pwops
      auth:
        kind: password
        password_ref:
          store: off_anti
          item: rot_old
      sync_source:
        format: openssh
        source_key: "/etc/ssh/root_config"
        external_id: id-pw
    id-pk:
      user: pkops
      auth:
        kind: private_key
        key_paths: [%q]
        passphrase_ref:
          store: off_anti
          item: rot_old
        key_fingerprint: %q
    id-kbd:
      user: kbdops
      auth:
        kind: keyboard_interactive
        rules:
          - kind: totp
            name: r-totp
            prompt_pattern: "(?i)otp"
            totp_secret_ref:
              store: off_anti
              item: rot_old
          - kind: secret_ref
            name: r-pin
            prompt_pattern: "(?i)pin"
            secret_ref:
              store: off_anti
              item: rot_old
    id-backfill:
      user: bfops
      auth:
        kind: private_key
        key_paths: [%q]
      sync_source:
        format: openssh
        source_key: "/etc/ssh/root_config"
        external_id: id-backfill
    id-enroll:
      user: enrollops
      auth:
        kind: agent
      sync_source:
        format: openssh
        source_key: "/etc/ssh/root_config"
        external_id: id-enroll
  nodes:
    bastion-old:
      host: h-bastion
      identity: id-default
    node-sync:
      host: h-sync
      identity: id-pw
      profiles: [prof-chain]
      privilege:
        method: sudo
      privilege_password_ref:
        store: off_anti
        item: rot_old
      sync_source:
        format: openssh
        source_key: "/etc/ssh/root_config"
        external_id: node-sync
`, slashKF, slashPK, pkFP, slashBF)
}

func assertAntiErasureStep2Rotate6Sites(t *testing.T, ctx context.Context, eng *engine.Engine, xopsHome pathalg.LocalDir, newSecret string, exp *antiErasureExpectation) {
	t.Helper()
	oldRef, _ := secret.ParseRef("off_anti/rot_old")
	newRef, _ := secret.ParseRef("off_anti/rot_new")
	err := secret.WithBytes([]byte(newSecret), func(box *secret.SecretBox) error {
		_, rErr := eng.RotateSecret(ctx, engine.RotateSecretRequest{
			OldRef: oldRef, NewRef: newRef, ScopeSummary: "anti-erasure rotate 6 sites",
		}, box)
		return rErr
	})
	if err != nil {
		t.Fatalf("RotateSecret(6 sites): %v", err)
	}
	exp.wantProfPrivRef = newRef.String()
	assertAntiErasureDiskInvariants(t, ctx, xopsHome, "step2_rotate_6sites", *exp)

	g := loadGraphFromDisk(t, ctx, xopsHome)
	if oldRefs := g.FindSecretReferences(oldRef); len(oldRefs) != 0 {
		t.Fatalf("轮换后旧引用 off_anti/rot_old 不得残留，实际=%+v", oldRefs)
	}
	newRefs := g.FindSecretReferences(newRef)
	if len(newRefs) != 6 {
		t.Fatalf("轮换后新引用 off_anti/rot_new 期望覆盖全部 6 处位置，实际=%d (%+v)", len(newRefs), newRefs)
	}
}

func assertAntiErasureStep3DoctorFixBackfill(t *testing.T, ctx context.Context, eng *engine.Engine, xopsHome pathalg.LocalDir, wantFP string, exp antiErasureExpectation) {
	t.Helper()
	bfID, _ := inventory.ParseIdentityID("id-backfill")
	bfRef, _ := secret.ParseRef("off_anti/backfill_pass")
	rep, err := eng.DoctorFix(ctx, engine.DoctorFixRequest{
		DryRun:  false,
		Classes: []engine.DoctorFixClass{engine.DoctorFixClassKeyFingerprint},
		KeyFingerprintBackfills: []engine.KeyFingerprintBackfillTarget{
			{IdentityID: bfID, PassphraseRef: bfRef},
		},
	})
	if err != nil || rep.AppliedCount < 1 || rep.FailedCount != 0 {
		t.Fatalf("DoctorFix(key_fingerprint) 失败: rep=%+v err=%v", rep, err)
	}
	assertAntiErasureDiskInvariants(t, ctx, xopsHome, "step3_doctor_fix_backfill", exp)

	g := loadGraphFromDisk(t, ctx, xopsHome)
	var gotFP string
	for _, id := range g.Identities() {
		if id.ID() == bfID {
			if pk, ok := id.Auth().(*inventory.AuthPrivateKey); ok {
				if pb, hasPB := pk.Passphrase().Get(); hasPB {
					gotFP = pb.KeyFingerprint().String()
				}
			}
		}
	}
	if gotFP != wantFP {
		t.Fatalf("DoctorFix 回填指纹失配: got=%q want=%q", gotFP, wantFP)
	}
}

func assertAntiErasureStep4And5Enrolls(
	t *testing.T,
	ctx context.Context,
	eng *engine.Engine,
	xopsHome pathalg.LocalDir,
	keyPath, keyPass, wantFP string,
	exp antiErasureExpectation,
) {
	t.Helper()
	// 1) key_enroll.go: EnrollEncryptedPrivateKeyIdentityFromBytes。
	ekID, _ := inventory.ParseIdentityID("id-enrolled-key")
	ekUser, _ := option.ParseUsername("ekops")
	ekSpec, _ := inventory.ParseKeyPathSpec(filepath.ToSlash(keyPath))
	if _, err := eng.EnrollEncryptedPrivateKeyIdentityFromBytes(ctx, engine.EnrollEncryptedPrivateKeyRequest{
		IdentityID: ekID, User: ekUser, KeyPath: ekSpec, TargetStore: "off_anti",
	}, []byte(keyPass)); err != nil {
		t.Fatalf("EnrollEncryptedPrivateKeyIdentityFromBytes: %v", err)
	}
	assertAntiErasureDiskInvariants(t, ctx, xopsHome, "step4_key_enroll", exp)

	// 2) challenge_enroll.go: EnrollTOTPFromBytes + EnrollChallenge（对带 SyncSource 的 id-enroll）。
	enID, _ := inventory.ParseIdentityID("id-enroll")
	if _, err := eng.EnrollTOTPFromBytes(ctx, engine.EnrollTOTPRequest{
		IdentityID: enID, TargetStore: "off_anti",
		OTPAuthSpec: secret.OTPAuthSpec{Issuer: "xops-anti", Account: "enrollops"},
	}, []byte("JBSWY3DPEHPK3PXP")); err != nil {
		t.Fatalf("EnrollTOTPFromBytes: %v", err)
	}
	assertAntiErasureDiskInvariants(t, ctx, xopsHome, "step5a_enroll_totp", exp)

	loginRule, err := inventory.NewRuleLoginPassword(inventory.ChallengeRuleMeta{
		Name: "login-pw", PromptPattern: "(?i)password",
	})
	if err != nil {
		t.Fatalf("NewRuleLoginPassword: %v", err)
	}
	if _, err := eng.EnrollChallenge(ctx, engine.EnrollChallengeRequest{IdentityID: enID, Rule: loginRule}); err != nil {
		t.Fatalf("EnrollChallenge: %v", err)
	}
	assertAntiErasureDiskInvariants(t, ctx, xopsHome, "step5b_enroll_challenge", exp)

	// 3) pending_enroll_fsm.go: WithPendingEnrollment Stage -> Probe -> Commit。
	pHostID, _ := inventory.ParseHostID("h-pending")
	pEP, _ := netaddr.ParseEndpoint("10.71.9.9:22")
	pHost, _ := inventory.NewHost(inventory.HostSpec{ID: pHostID, Endpoint: pEP})
	pNodeID, _ := inventory.ParseNodeID("node-pending")
	pNode, _ := inventory.NewNode(inventory.NodeSpec{
		ID: pNodeID, HostRef: pHostID, Origin: inventory.NewOriginManaged(),
	})
	fpVal, _ := inventory.ParseKeyFingerprint(wantFP)
	if _, err := eng.WithPendingEnrollment(ctx, engine.PendingEnrollmentRequest{
		Host: algebraic.Some(pHost), Node: pNode, ScopeSummary: "anti-erasure pending enroll",
	}, func(lCtx context.Context, lease *engine.PendingEnrollmentLease) error {
		if _, pErr := lease.Probe(lCtx, func(context.Context) (inventory.KeyFingerprint, error) {
			return fpVal, nil
		}); pErr != nil {
			return pErr
		}
		_, cErr := lease.Commit(lCtx)
		return cErr
	}); err != nil {
		t.Fatalf("WithPendingEnrollment: %v", err)
	}
	assertAntiErasureDiskInvariants(t, ctx, xopsHome, "step4_pending_enroll", exp)
}

func assertAntiErasureStep9TUINodeFormEdit(t *testing.T, ctx context.Context, eng *engine.Engine, xopsHome pathalg.LocalDir, exp antiErasureExpectation) {
	t.Helper()
	obs := &tuiAntiErasureObserver{
		Engine:   eng,
		loadedCh: make(chan struct{}, 8),
		savedCh:  make(chan struct{}, 4),
	}

	// 驱动真实 tui.Run 对列表中带 Profiles+SyncSource+PrivilegePasswordRef 的 node-sync 打开编辑表单并提交保存：
	// 节点列表按 NodeID 升序为 [bastion-old, node-pending, node-sync]，按两次 j 定位至 node-sync -> e 打开表单 -> Enter 提交。
	extMsgs := make(chan tea.Msg, 32)
	runErrCh := make(chan error, 1)

	err := conc.RunWait(ctx, func(_ context.Context, n *conc.Nursery) error {
		if gErr := n.Go(func(tCtx context.Context) error {
			runErrCh <- tui.Run(tCtx, tui.Config{
				Engine: obs, Output: io.Discard, DisableInput: true, DisableRenderer: true,
				DisableAltScreen: true, DisableSignalHandler: true, ExternalMsgs: extMsgs,
			})
			return nil
		}); gErr != nil {
			return gErr
		}
		driveTUIEditNodeSyncAndWait(t, obs, extMsgs)
		extMsgs <- tea.KeyPressMsg{Code: 'q', Text: "q"}
		close(extMsgs)
		return nil
	})
	if err != nil {
		t.Fatalf("TUI RunWait: %v", err)
	}
	if rErr := <-runErrCh; rErr != nil {
		t.Fatalf("tui.Run 返回错误: %v", rErr)
	}
	if gotID := obs.SavedNodeID(); gotID != "node-sync" {
		t.Fatalf("TUI 表单提交目标节点失配: got=%q want=node-sync", gotID)
	}
	assertAntiErasureDiskInvariants(t, ctx, xopsHome, "step9_tui_node_form_merge", exp)
}

func driveTUIEditNodeSyncAndWait(t *testing.T, obs *tuiAntiErasureObserver, extMsgs chan<- tea.Msg) {
	t.Helper()
	waitCh(t, obs.loadedCh, 5*time.Second, "TUI 首屏资产加载")
	// 同步投递定位、打开编辑表单与确认提交按键，经通道等待真实 UpsertManagedNodeBundle 落盘完成。
	extMsgs <- tea.KeyPressMsg{Code: 'j', Text: "j"}
	extMsgs <- tea.KeyPressMsg{Code: 'j', Text: "j"}
	extMsgs <- tea.KeyPressMsg{Code: 'e', Text: "e"}
	extMsgs <- tea.KeyPressMsg{Code: tea.KeyEnter}
	waitCh(t, obs.savedCh, 8*time.Second, "TUI 编辑表单 UpsertManagedNodeBundle 保存")
}

func waitCh(t *testing.T, ch <-chan struct{}, timeout time.Duration, label string) {
	t.Helper()
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-ch:
	case <-timer.C:
		t.Fatalf("等待 %s 超时", label)
	}
}
