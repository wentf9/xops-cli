package cmdasset_test

import (
	"bytes"
	"context"
	jsonv2 "encoding/json/v2"
	"strings"
	"sync"
	"testing"
	"time"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/entry/cli/cmdasset"
	"github.com/wentf9/xops-cli/internal/i18n"
)

type p3AssetStub struct {
	assetStub
	mu               sync.Mutex
	nodes            []inventory.Node
	probedTargets    []string
	probedPrivs      []string
	probeErrByTarget map[string]error
	updatedNodes     []engine.NodeMutationRequest

	lastBundleReq  engine.UpsertManagedNodeBundleRequest
	bundleCalled   bool
	pendingCalled  bool
	lastPendingReq engine.PendingEnrollmentRequest
	pendingErr     error

	lastInspectReq   engine.VaultInspectRequest
	inspectRep       engine.VaultInspectReport
	lastRewrapReq    engine.InteractiveVaultRewrapRequest
	rewrapRes        engine.VaultRewrapCallResult
	lastReencryptReq engine.InteractiveVaultReencryptRequest
	reencryptRep     engine.VaultReencryptReport
	lastCloneReq     engine.VaultCloneCallRequest
	cloneRep         engine.VaultCloneReport
	lastRestoreReq   engine.VaultRestoreCallRequest
	restoreRep       engine.VaultRestoreReport
	lastPruneReq     engine.VaultPruneCallRequest
	pruneRep         engine.VaultPruneReport

	promptedSecret   bool
	lastPromptReq    engine.SecretPromptRequest
	lastTOTPReq      engine.EnrollTOTPRequest
	totpSeedValid    bool
	lastChallengeReq engine.EnrollChallengeRequest
}

func (s *p3AssetStub) ListNodes(_ context.Context, _ engine.InventoryQueryRequest) ([]inventory.Node, engine.Revision, error) {
	rev, _ := engine.ParseRevision("rev-1")
	return s.nodes, rev, nil
}

func (s *p3AssetStub) GetNode(_ context.Context, id inventory.NodeID, _ engine.InventoryQueryRequest) (n inventory.Node, rev engine.Revision, err error) {
	rev, _ = engine.ParseRevision("rev-1")
	for _, item := range s.nodes {
		if item.ID() == id {
			return item, rev, nil
		}
	}
	return n, rev, engine.ErrNotFound
}

func (s *p3AssetStub) UpdateNode(_ context.Context, req engine.NodeMutationRequest) (res engine.MutationResult, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.updatedNodes = append(s.updatedNodes, req)
	return res, nil
}

func (s *p3AssetStub) ProbeShell(_ context.Context, req engine.ProbeShellRequest) (res engine.ShellProbeResult, err error) {
	s.mu.Lock()
	s.probedTargets = append(s.probedTargets, req.TargetSpec)
	err = s.probeErrByTarget[req.TargetSpec]
	s.mu.Unlock()
	return res, err
}

func (s *p3AssetStub) ProbePrivilegeMethod(_ context.Context, req engine.ProbeShellRequest) (engine.PrivilegeMethod, error) {
	s.mu.Lock()
	s.probedPrivs = append(s.probedPrivs, req.TargetSpec)
	s.mu.Unlock()
	return engine.PrivilegeMethodSudo, nil
}

func (s *p3AssetStub) UpsertManagedNodeBundle(_ context.Context, req engine.UpsertManagedNodeBundleRequest) (res engine.MutationResult, err error) {
	s.bundleCalled = true
	s.lastBundleReq = req
	return res, nil
}

//xops:syncclosure
//xops:borrowed
func (s *p3AssetStub) WithPendingEnrollment(
	_ context.Context,
	req engine.PendingEnrollmentRequest,
	_ func(ctx context.Context, lease *engine.PendingEnrollmentLease) error,
) (res engine.PendingEnrollmentResult, err error) {
	s.pendingCalled = true
	s.lastPendingReq = req
	return res, s.pendingErr
}

func (s *p3AssetStub) ProbePendingEnrollmentTarget(_ context.Context,
	//xops:borrowed
	_ *engine.PendingEnrollmentLease,
	_ engine.ProbePendingEnrollmentRequest,
) (fp inventory.KeyFingerprint, err error) {
	return fp, nil
}

//xops:syncclosure
//xops:borrowed
func (s *p3AssetStub) WithPromptedSecret(_ context.Context, prompt engine.SecretPromptRequest, fn func(box *secret.SecretBox) error) error {
	s.promptedSecret = true
	s.lastPromptReq = prompt
	return secret.WithBytes([]byte("JBSWY3DPEHPK3PXP"), func(box *secret.SecretBox) error {
		return fn(box)
	})
}

func (s *p3AssetStub) EnrollTOTP(_ context.Context, req engine.EnrollTOTPRequest,
	//xops:borrowed
	seed *secret.SecretBox,
) (res engine.EnrollTOTPResult, err error) {
	s.lastTOTPReq = req
	s.totpSeedValid = seed != nil && seed.IsValid()
	return res, nil
}

func (s *p3AssetStub) EnrollChallenge(_ context.Context, req engine.EnrollChallengeRequest) (res engine.EnrollChallengeResult, err error) {
	s.lastChallengeReq = req
	return res, nil
}

func (s *p3AssetStub) InspectVault(_ context.Context, req engine.VaultInspectRequest) (engine.VaultInspectReport, error) {
	s.lastInspectReq = req
	return s.inspectRep, nil
}

func (s *p3AssetStub) RewrapVaultInteractive(_ context.Context, req engine.InteractiveVaultRewrapRequest) (engine.VaultRewrapCallResult, error) {
	s.lastRewrapReq = req
	return s.rewrapRes, nil
}

func (s *p3AssetStub) ReencryptVaultInteractive(_ context.Context, req engine.InteractiveVaultReencryptRequest) (engine.VaultReencryptReport, error) {
	s.lastReencryptReq = req
	return s.reencryptRep, nil
}

func (s *p3AssetStub) CloneVault(_ context.Context, req engine.VaultCloneCallRequest) (engine.VaultCloneReport, error) {
	s.lastCloneReq = req
	return s.cloneRep, nil
}

func (s *p3AssetStub) RestoreVault(_ context.Context, req engine.VaultRestoreCallRequest) (engine.VaultRestoreReport, error) {
	s.lastRestoreReq = req
	return s.restoreRep, nil
}

func (s *p3AssetStub) PruneVault(_ context.Context, req engine.VaultPruneCallRequest) (engine.VaultPruneReport, error) {
	s.lastPruneReq = req
	return s.pruneRep, nil
}

func newP3AssetRuntime(t *testing.T, stub *p3AssetStub, locale domi18n.Locale) (*clikit.Runtime, *bytes.Buffer, *bytes.Buffer) {
	t.Helper()
	cat, err := i18n.LoadCatalog()
	if err != nil {
		t.Fatalf("LoadCatalog() 失败: %v", err)
	}
	var outBuf, errBuf bytes.Buffer
	rt := &clikit.Runtime{
		Stdin:           strings.NewReader(""),
		Stdout:          &outBuf,
		Stderr:          &errBuf,
		ShutdownTimeout: time.Second,
		Catalog:         cat,
		Localizer:       cat.For(locale),
		Hooks: clikit.SubEntryHooks{
			ResolveWorkDir: func() (pathalg.LocalDir, error) {
				return pathalg.ParseLocalDir("/tmp/xops-wd")
			},
		},
		EngineFactory: func(_ context.Context, _ clikit.EngineInitOptions) (clikit.EngineHandle, error) {
			return assetHandle(stub), nil
		},
	}
	return rt, &outBuf, &errBuf
}

func mustUnmarshalJSON[T any](t *testing.T, raw string) T {
	t.Helper()
	var out T
	if err := jsonv2.Unmarshal([]byte(raw), &out); err != nil {
		t.Fatalf("jsonv2.Unmarshal 失败: %v", err)
	}
	return out
}

func mustManagedNode(t *testing.T, id string, tags ...string) inventory.Node {
	t.Helper()
	nid, _ := inventory.ParseNodeID(id)
	hid, _ := inventory.ParseHostID("host-" + id)
	iid, _ := inventory.ParseIdentityID("id-" + id)
	var parsedTags []inventory.Tag
	for _, raw := range tags {
		tg, _ := inventory.ParseTag(raw)
		parsedTags = append(parsedTags, tg)
	}
	n, err := inventory.NewNode(inventory.NodeSpec{
		ID: nid, HostRef: hid, IdentityRef: algebraic.Some(iid), Tags: parsedTags, Origin: inventory.NewOriginManaged(),
	})
	if err != nil {
		t.Fatalf("NewNode 失败: %v", err)
	}
	return n
}

type unifiedProbeStub struct {
	*p3AssetStub
	lastSelReq engine.SelectionRequest
	selCalls   int
}

func (s *unifiedProbeStub) ResolveAssetRef(context.Context, engine.AssetKind, string, engine.InventoryQueryRequest) (res engine.ResolvedAsset, rev engine.Revision, err error) {
	return res, rev, nil
}

func (s *unifiedProbeStub) ResolveSelection(_ context.Context, req engine.SelectionRequest) (res engine.SelectionResult, err error) {
	s.selCalls++
	s.lastSelReq = req
	return res, nil
}

func TestHostsProbeBatchAndValidation(t *testing.T) {
	defer goleak.VerifyNone(t)
	stub := &p3AssetStub{
		nodes: []inventory.Node{
			mustManagedNode(t, "web1", "prod"),
			mustManagedNode(t, "web2", "prod"),
			mustManagedNode(t, "db1", "staging"),
		},
	}
	rtPos, outPos, _ := newP3AssetRuntime(t, stub, domi18n.LocaleEn)
	code := cmdasset.RunHosts(context.Background(), rtPos, []string{
		"probe", "--privilege", "--concurrency", "2", "--json", "web1",
	})
	if code != clikit.ExitOK {
		t.Fatalf("hosts probe 位置目标退出码=%d, out=%s", code, outPos.String())
	}
	if len(stub.probedTargets) != 1 || stub.probedTargets[0] != "web1" {
		t.Fatalf("期望仅探测 web1，实际=%v", stub.probedTargets)
	}
	if len(stub.probedPrivs) != 1 || stub.probedPrivs[0] != "web1" {
		t.Fatalf("期望探测 web1 提权方式，实际=%v", stub.probedPrivs)
	}
	if !strings.Contains(outPos.String(), `"privilege_method":"sudo"`) {
		t.Fatalf("JSON 应含 privilege_method=sudo，实际=%s", outPos.String())
	}

	rtNoUnified, _, errNoUnified := newP3AssetRuntime(t, stub, domi18n.LocaleEn)
	rtNoUnified.EngineFactory = func(context.Context, clikit.EngineInitOptions) (clikit.EngineHandle, error) {
		return clikit.EngineHandle{Session: stub}, nil
	}
	if code := cmdasset.RunHosts(context.Background(), rtNoUnified, []string{
		"probe", "--tags", "prod", "--exclude-nodes", "web2", "--privilege", "--concurrency", "2",
	}); code != clikit.ExitGeneral || !strings.Contains(errNoUnified.String(), "UnifiedResolverClient") {
		t.Fatalf("缺少 UnifiedResolverClient 期望 ExitGeneral，实际=%d stderr=%q", code, errNoUnified.String())
	}

	uStub := &unifiedProbeStub{p3AssetStub: stub}
	rtUnified, _, _ := newP3AssetRuntime(t, stub, domi18n.LocaleEn)
	rtUnified.EngineFactory = func(context.Context, clikit.EngineInitOptions) (clikit.EngineHandle, error) {
		return assetHandle(uStub), nil
	}
	if code := cmdasset.RunHosts(context.Background(), rtUnified, []string{
		"probe", "--tags", "prod", "--exclude-nodes", "web2", "--privilege", "--concurrency", "2", "--json",
	}); code != clikit.ExitUsage {
		t.Fatalf("空 SelectionResult 期望 ExitUsage，实际=%d", code)
	}
	if uStub.selCalls != 1 || len(uStub.lastSelReq.Tags) != 1 || uStub.lastSelReq.Tags[0].String() != "prod" ||
		len(uStub.lastSelReq.ExcludeNodes) != 1 || uStub.lastSelReq.ExcludeNodes[0] != "web2" {
		t.Fatalf("ResolveSelection 透传失配: calls=%d req=%+v", uStub.selCalls, uStub.lastSelReq)
	}

	rt2, _, errBuf := newP3AssetRuntime(t, stub, domi18n.LocaleZh)
	if code := cmdasset.RunHosts(context.Background(), rt2, []string{"probe", "--all", "web1"}); code != clikit.ExitUsage {
		t.Fatalf("期望 ExitUsage，实际=%d err=%s", code, errBuf.String())
	}
}

func TestHostsAddNodeBundleAndVerify(t *testing.T) {
	defer goleak.VerifyNone(t)
	stub := &p3AssetStub{}

	rt, outBuf, _ := newP3AssetRuntime(t, stub, domi18n.LocaleEn)
	code := cmdasset.RunHosts(context.Background(), rt, []string{
		"node", "add", "--id", "web1", "--address", "10.0.0.1:22", "--user", "ops",
	})
	if code != clikit.ExitOK {
		t.Fatalf("node add bundle 失败: code=%d out=%s", code, outBuf.String())
	}
	if !stub.bundleCalled || stub.lastBundleReq.Node.ID().String() != "web1" || stub.lastBundleReq.Host.ID().String() != "host-web1" {
		t.Fatalf("未正确调用 UpsertManagedNodeBundle: called=%v req=%+v", stub.bundleCalled, stub.lastBundleReq)
	}

	stub2 := &p3AssetStub{}
	rt2, outBuf2, _ := newP3AssetRuntime(t, stub2, domi18n.LocaleEn)
	code = cmdasset.RunHosts(context.Background(), rt2, []string{
		"node", "add", "--id", "web2", "--address", "10.0.0.2:22", "--user", "ops", "--verify", "--json",
	})
	if code != clikit.ExitOK {
		t.Fatalf("node add --verify 失败: code=%d out=%s", code, outBuf2.String())
	}
	if !stub2.pendingCalled || stub2.lastPendingReq.Host.IsNone() || stub2.lastPendingReq.Identity.IsNone() {
		t.Fatalf("期望 WithPendingEnrollment 携带三实体暂存，实际 called=%v", stub2.pendingCalled)
	}

	rt3, _, _ := newP3AssetRuntime(t, stub2, domi18n.LocaleEn)
	if c := cmdasset.RunHosts(context.Background(), rt3, []string{"node", "update", "--id", "w", "--host", "h", "--identity", "i", "--verify"}); c != clikit.ExitUsage {
		t.Fatalf("node update --verify 期望 ExitUsage，实际=%d", c)
	}
	if c := cmdasset.RunHosts(context.Background(), rt3, []string{"node", "add", "--id", "w", "--address", "10.0.0.1:22"}); c != clikit.ExitUsage {
		t.Fatalf("不完整包期望 ExitUsage，实际=%d", c)
	}
}

func TestCredsAll8Subcommands(t *testing.T) {
	defer goleak.VerifyNone(t)
	stub := newTestMaintStub(t)
	assertVaultInspectAndRewrap(t, stub)
	assertVaultReencryptCloneRestorePrune(t, stub)
	assertVaultEnrollTOTPAndChallenge(t, stub)
}

func newTestMaintStub(t *testing.T) *p3AssetStub {
	t.Helper()
	return &p3AssetStub{
		inspectRep: mustUnmarshalJSON[engine.VaultInspectReport](t,
			`{"format_version":2,"unlock_mode":"passphrase","kdf":"argon2id",`+
				`"kdf_params":{"time":3,"memory_kib":65536,"threads":4},`+
				`"kdf_isolation":"subprocess","generation":2,"item_count":5}`),
		rewrapRes: engine.VaultRewrapCallResult{
			Store:        "offline",
			ConfigSynced: true,
			Report:       mustUnmarshalJSON[engine.VaultRewrapReport](t, `{"previous_unlock_mode":"passphrase","unlock_mode":"key_file","generation":2,"key_file_path":"/tmp/vault.key"}`),
		},
		reencryptRep: mustUnmarshalJSON[engine.VaultReencryptReport](t, `{"previous_generation":2,"new_generation":3,"reencrypted_items":5,"dry_run":true}`),
		cloneRep:     mustUnmarshalJSON[engine.VaultCloneReport](t, `{"dest_dir":"/tmp/backup","generation":2,"copied_items":5,"verified_files":6}`),
		restoreRep:   mustUnmarshalJSON[engine.VaultRestoreReport](t, `{"source_dir":"/tmp/backup","generation":2,"restored_items":5,"verified_files":6}`),
		pruneRep:     mustUnmarshalJSON[engine.VaultPruneReport](t, `{"dry_run":true,"removed_temp_files":2,"removed_reencrypt_dirs":1,"skipped_active_locks":1,"reclaimed_bytes":1024}`),
	}
}

func assertVaultInspectAndRewrap(t *testing.T, stub *p3AssetStub) {
	t.Helper()
	rt, out, _ := newP3AssetRuntime(t, stub, domi18n.LocaleZh)
	if c := cmdasset.RunVault(context.Background(), rt, []string{"inspect", "--store", "offline"}); c != clikit.ExitOK {
		t.Fatalf("inspect 失败: %d %s", c, out.String())
	}
	if stub.lastInspectReq.Store != "offline" || !strings.Contains(out.String(), "subprocess") {
		t.Fatalf("inspect 输出不符预期: %s", out.String())
	}
	rt, out, _ = newP3AssetRuntime(t, stub, domi18n.LocaleEn)
	if c := cmdasset.RunVault(context.Background(), rt, []string{"rewrap", "--store", "offline", "--mode", "key_file", "--key-file", "/tmp/vault.key", "--json"}); c != clikit.ExitOK {
		t.Fatalf("rewrap key_file 失败: %d %s", c, out.String())
	}
	if stub.lastRewrapReq.Request.TargetUnlockMode() != engine.VaultUnlockModeKeyFile || stub.lastRewrapReq.Request.NewKeyFileDest().IsNone() {
		t.Fatalf("rewrap key_file 参数未正确透传")
	}
	if c := cmdasset.RunVault(context.Background(), rt, []string{"rewrap", "--mode", "passphrase", "--kdf-time", "3"}); c != clikit.ExitUsage {
		t.Fatalf("不完整 KDF 三元组期望 ExitUsage，实际=%d", c)
	}
	if c := cmdasset.RunVault(context.Background(), rt, []string{"rewrap", "--mode", "key_file", "--kdf-time", "3", "--kdf-memory", "65536", "--kdf-threads", "4"}); c != clikit.ExitUsage {
		t.Fatalf("key_file 搭配 --kdf-* 期望 ExitUsage，实际=%d", c)
	}
}

func assertVaultReencryptCloneRestorePrune(t *testing.T, stub *p3AssetStub) {
	t.Helper()
	rt, out, _ := newP3AssetRuntime(t, stub, domi18n.LocaleEn)
	if c := cmdasset.RunVault(context.Background(), rt, []string{"reencrypt", "--store", "offline", "--dry-run", "--expected-generation", "2", "--json"}); c != clikit.ExitOK {
		t.Fatalf("reencrypt 失败: %d %s", c, out.String())
	}
	if !stub.lastReencryptReq.Request.DryRun() || stub.lastReencryptReq.Request.ExpectedGeneration().OrElse(0) != 2 {
		t.Fatalf("reencrypt 参数未正确透传")
	}
	rt, out, _ = newP3AssetRuntime(t, stub, domi18n.LocaleEn)
	if c := cmdasset.RunVault(context.Background(), rt, []string{"clone", "--dest", "/tmp/backup", "--overwrite", "--json"}); c != clikit.ExitOK {
		t.Fatalf("clone 失败: %d %s", c, out.String())
	}
	if !stub.lastCloneReq.Request.Overwrite() || stub.lastCloneReq.Request.DestDir().String() != "/tmp/backup" {
		t.Fatalf("clone 参数不符")
	}
	rt, out, _ = newP3AssetRuntime(t, stub, domi18n.LocaleEn)
	if c := cmdasset.RunVault(context.Background(), rt, []string{"restore", "--src", "/tmp/backup", "--force", "--json"}); c != clikit.ExitOK {
		t.Fatalf("restore 失败: %d %s", c, out.String())
	}
	if !stub.lastRestoreReq.Request.Force() || stub.lastRestoreReq.Request.SourceDir().String() != "/tmp/backup" {
		t.Fatalf("restore 参数不符")
	}
	rt, out, _ = newP3AssetRuntime(t, stub, domi18n.LocaleZh)
	if c := cmdasset.RunVault(context.Background(), rt, []string{"prune", "--store", "offline", "--dry-run"}); c != clikit.ExitOK {
		t.Fatalf("prune 失败: %d %s", c, out.String())
	}
	if !stub.lastPruneReq.Request.DryRun() || !strings.Contains(out.String(), "跳过活跃锁=1") {
		t.Fatalf("prune 中文渲染不符: %s", out.String())
	}
}

func assertVaultEnrollTOTPAndChallenge(t *testing.T, stub *p3AssetStub) {
	t.Helper()
	rt, out, _ := newP3AssetRuntime(t, stub, domi18n.LocaleEn)
	if c := cmdasset.RunVault(context.Background(), rt, []string{
		"enroll-totp", "ops-id", "--issuer", "XOps", "--account", "ops@prod", "--algorithm", "SHA256", "--digits", "6", "--period", "30", "--json",
	}); c != clikit.ExitOK {
		t.Fatalf("enroll-totp 失败: %d %s", c, out.String())
	}
	if !stub.promptedSecret || !stub.totpSeedValid || stub.lastTOTPReq.IdentityID.String() != "ops-id" || stub.lastTOTPReq.OTPAuthSpec.Algorithm != secret.OTPAuthSHA256 {
		t.Fatalf("enroll-totp 未经 SecretBox 或参数不符: prompted=%v valid=%v req=%+v", stub.promptedSecret, stub.totpSeedValid, stub.lastTOTPReq)
	}
	rt, out, _ = newP3AssetRuntime(t, stub, domi18n.LocaleEn)
	if c := cmdasset.RunVault(context.Background(), rt, []string{
		"enroll-challenge", "ops-id", "--rule-kind", "secret_ref", "--name", "otp", "--pattern", "(?i)token", "--secret-ref", "offline/tok", "--replace", "--json",
	}); c != clikit.ExitOK {
		t.Fatalf("enroll-challenge secret_ref 失败: %d %s", c, out.String())
	}
	if stub.lastChallengeReq.IdentityID.String() != "ops-id" || stub.lastChallengeReq.Rule.Kind() != inventory.ChallengeRuleKindSecretRef || !stub.lastChallengeReq.ReplaceRule {
		t.Fatalf("enroll-challenge 参数不符: %+v", stub.lastChallengeReq)
	}
	rt, out, _ = newP3AssetRuntime(t, stub, domi18n.LocaleEn)
	if c := cmdasset.RunVault(context.Background(), rt, []string{
		"enroll-challenge", "ops-id", "--rule-kind", "command", "--pattern", "code", "--command", "/usr/bin/otp", "--arg", "-n", "--timeout", "5s",
	}); c != clikit.ExitOK {
		t.Fatalf("enroll-challenge command 失败: %d %s", c, out.String())
	}
	if stub.lastChallengeReq.Rule.Kind() != inventory.ChallengeRuleKindCommand {
		t.Fatalf("期望 ChallengeRuleKindCommand，实际=%v", stub.lastChallengeReq.Rule.Kind())
	}
	_ = algebraic.None[int]()
}
