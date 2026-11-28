package cmdasset_test

import (
	"bytes"
	"context"
	jsonv2 "encoding/json/v2"
	"strings"
	"testing"
	"time"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/entry/cli/cmdasset"
	"github.com/wentf9/xops-cli/internal/i18n"
)

type m2AssetStub struct {
	assetStub
	hosts           []inventory.Host
	idents          []inventory.Identity
	nodes           []inventory.Node
	lastHostMut     engine.HostMutationRequest
	lastIdentMut    engine.IdentityMutationRequest
	lastVaultOp     engine.VaultOpRequest
	lastVaultIntOp  engine.InteractiveVaultOpRequest
	vaultStatusResp engine.VaultStatus
	vaultDocResp    engine.CredentialDoctorRep
}

func (s *m2AssetStub) CreateHost(_ context.Context, req engine.HostMutationRequest) (res engine.MutationResult, err error) {
	s.lastHostMut = req
	s.hosts = append(s.hosts, req.Host)
	return res, nil
}
func (s *m2AssetStub) UpdateHost(_ context.Context, req engine.HostMutationRequest) (res engine.MutationResult, err error) {
	s.lastHostMut = req
	return res, nil
}
func (s *m2AssetStub) ListHosts(_ context.Context, _ engine.InventoryQueryRequest) (out []inventory.Host, rev engine.Revision, err error) {
	return s.hosts, rev, nil
}
func (s *m2AssetStub) GetHost(_ context.Context, _ inventory.HostID, _ engine.InventoryQueryRequest) (h inventory.Host, rev engine.Revision, err error) {
	return s.hosts[0], rev, nil
}
func (s *m2AssetStub) CreateIdentity(_ context.Context, req engine.IdentityMutationRequest) (res engine.MutationResult, err error) {
	s.lastIdentMut = req
	s.idents = append(s.idents, req.Identity)
	return res, nil
}
func (s *m2AssetStub) ListIdentities(_ context.Context, _ engine.InventoryQueryRequest) (out []inventory.Identity, rev engine.Revision, err error) {
	return s.idents, rev, nil
}
func (s *m2AssetStub) CreateNode(_ context.Context, req engine.NodeMutationRequest) (res engine.MutationResult, err error) {
	s.lastNodeMut = req
	s.nodes = append(s.nodes, req.Node)
	return res, nil
}
func (s *m2AssetStub) ListNodes(_ context.Context, _ engine.InventoryQueryRequest) (out []inventory.Node, rev engine.Revision, err error) {
	return s.nodes, rev, nil
}
func (s *m2AssetStub) GetNode(_ context.Context, _ inventory.NodeID, _ engine.InventoryQueryRequest) (n inventory.Node, rev engine.Revision, err error) {
	return s.nodes[0], rev, nil
}
func (s *m2AssetStub) VaultStatus(_ context.Context, req engine.VaultOpRequest) (engine.VaultStatus, error) {
	s.lastVaultOp = req
	return s.vaultStatusResp, nil
}
func (s *m2AssetStub) VaultInitInteractive(_ context.Context, req engine.InteractiveVaultOpRequest) error {
	s.lastVaultIntOp = req
	return nil
}
func (s *m2AssetStub) VaultUnlockInteractive(_ context.Context, req engine.InteractiveVaultOpRequest) error {
	s.lastVaultIntOp = req
	return nil
}
func (s *m2AssetStub) VaultLock(_ context.Context, req engine.VaultOpRequest) error {
	s.lastVaultOp = req
	return nil
}
func (s *m2AssetStub) VaultDoctor(_ context.Context, _ engine.VaultDoctorRequest) (engine.CredentialDoctorRep, error) {
	return s.vaultDocResp, nil
}

func newM2AssetRuntime(stub *m2AssetStub, loc *i18n.Localizer) (*clikit.Runtime, *bytes.Buffer, *bytes.Buffer) {
	var stdout, stderr bytes.Buffer
	rt := &clikit.Runtime{
		Stdin:           strings.NewReader(""),
		Stdout:          &stdout,
		Stderr:          &stderr,
		Localizer:       loc,
		ShutdownTimeout: time.Second,
		EngineFactory: func(context.Context, clikit.EngineInitOptions) (clikit.EngineHandle, error) {
			return clikit.EngineHandle{Runner: stub}, nil
		},
	}
	return rt, &stdout, &stderr
}

func TestRunHosts_M2MultiAliasesAndOptionalPasswordPrompt(t *testing.T) {
	defer goleak.VerifyNone(t)

	stub := &m2AssetStub{}
	rt, stdout, stderr := newM2AssetRuntime(stub, nil)

	// 1) create-host 支持多个 --alias / --aliases 并正确展示 aliases=...。
	if code := cmdasset.RunHosts(context.Background(), rt, []string{
		"create-host", "--id", "h1", "--address", "10.0.0.10:22", "--alias", "web-a", "--aliases", "edge-1,prod-web",
	}); code != clikit.ExitOK {
		t.Fatalf("create-host 多 alias 失败: code=%d stderr=%q", code, stderr.String())
	}
	if len(stub.lastHostMut.Host.Aliases()) != 3 {
		t.Fatalf("Host.Aliases 数量失配: %+v", stub.lastHostMut.Host.Aliases())
	}
	for _, listArgs := range [][]string{{"list", "--kind", "hosts"}, {"get", "--kind", "host", "h1"}} {
		stdout.Reset()
		if code := cmdasset.RunHosts(context.Background(), rt, listArgs); code != clikit.ExitOK || !strings.Contains(stdout.String(), "aliases=") {
			t.Fatalf("hosts %v 未展示 aliases: code=%d out=%q", listArgs, code, stdout.String())
		}
	}

	// 2) create-identity password 省略 --password-ref 走惰性交互口令（INV-F1），列表展示 password(prompt)。
	if code := cmdasset.RunHosts(context.Background(), rt, []string{
		"create-identity", "--id", "id-prompt", "--user", "ops", "--auth-kind", "password",
	}); code != clikit.ExitOK {
		t.Fatalf("create-identity(无 --password-ref) 失败: code=%d stderr=%q", code, stderr.String())
	}
	pwAuth, ok := stub.lastIdentMut.Identity.Auth().(*inventory.AuthPassword)
	if !ok || pwAuth.PasswordRef().IsSome() {
		t.Fatalf("省略 --password-ref 时应为 AuthPasswordPrompt (PasswordRef=None): %T %+v", stub.lastIdentMut.Identity.Auth(), pwAuth)
	}
	if code := cmdasset.RunHosts(context.Background(), rt, []string{
		"create-identity", "--id", "id-ref", "--user", "ops", "--auth-kind", "password", "--password-ref", "offline/pw",
	}); code != clikit.ExitOK {
		t.Fatalf("create-identity(带 --password-ref) 失败: code=%d stderr=%q", code, stderr.String())
	}
	stdout.Reset()
	if code := cmdasset.RunHosts(context.Background(), rt, []string{"list", "--kind", "identities"}); code != clikit.ExitOK {
		t.Fatalf("hosts list identities 失败: code=%d", code)
	}
	if !strings.Contains(stdout.String(), "auth=password(prompt)") || !strings.Contains(stdout.String(), "auth=password\n") {
		t.Fatalf("identities 列表认证摘要异常:\n%s", stdout.String())
	}
}

func TestRunHosts_M2NodePrivilegeAndFishTcsh(t *testing.T) {
	defer goleak.VerifyNone(t)

	stub := &m2AssetStub{}
	rt, stdout, stderr := newM2AssetRuntime(stub, nil)

	if code := cmdasset.RunHosts(context.Background(), rt, []string{
		"create-node", "--id", "n-fish", "--host", "h1", "--identity", "id-ref",
		"--dialect", "fish", "--privilege", "su", "--privilege-non-interactive", "--privilege-prompt-pattern", "^Pass:",
	}); code != clikit.ExitOK {
		t.Fatalf("create-node(fish+privilege) 失败: code=%d stderr=%q", code, stderr.String())
	}
	if lp, ok := stub.lastNodeMut.Node.Execution().Get(); !ok || lp.Dialect() != execution.DialectFish || lp.Interpreter() != execution.InterpreterFish {
		t.Fatalf("Node fish LaunchProfile 失配: ok=%v lp=%v", ok, lp)
	}
	if priv, ok := stub.lastNodeMut.Node.Privilege().Get(); !ok || priv.Method() != inventory.PrivilegePolicySu || !priv.NonInteractive() || priv.PromptPattern().OrElse("") != "^Pass:" {
		t.Fatalf("Node PrivilegePolicy 失配: ok=%v priv=%v", ok, priv)
	}
	stdout.Reset()
	if code := cmdasset.RunHosts(context.Background(), rt, []string{"list", "--kind", "nodes"}); code != clikit.ExitOK || !strings.Contains(stdout.String(), "privilege=su") {
		t.Fatalf("nodes list 未展示 privilege: code=%d out=%q", code, stdout.String())
	}
	if code := cmdasset.RunHosts(context.Background(), rt, []string{
		"create-node", "--id", "n-tcsh", "--host", "h1", "--identity", "id-ref", "--interpreter", "tcsh",
	}); code != clikit.ExitOK {
		t.Fatalf("create-node(tcsh) 失败: code=%d stderr=%q", code, stderr.String())
	}
	if lp, ok := stub.lastNodeMut.Node.Execution().Get(); !ok || lp.Dialect() != execution.DialectCsh || lp.Interpreter() != execution.InterpreterTcsh {
		t.Fatalf("Node tcsh LaunchProfile 失配: ok=%v lp=%v", ok, lp)
	}

	for _, bad := range [][]string{
		{"create-identity", "--id", "id-bad", "--user", "ops", "--auth-kind", "password", "--password-ref", "badref"},
		{"create-node", "--id", "n-bad", "--host", "h1", "--identity", "id-ref", "--privilege", "none", "--privilege-non-interactive"},
		{"create-node", "--id", "n-bad", "--host", "h1", "--identity", "id-ref", "--privilege", "sudo", "--privilege-prompt-pattern", "^P:"},
		{"create-node", "--id", "n-bad", "--host", "h1", "--identity", "id-ref", "--privilege-non-interactive"},
	} {
		rtBad, _, _ := newM2AssetRuntime(&m2AssetStub{}, nil)
		if c := cmdasset.RunHosts(context.Background(), rtBad, bad); c != clikit.ExitUsage {
			t.Fatalf("非法 hosts 参数 %v 应返回 ExitUsage，实际=%d", bad, c)
		}
	}
}

func TestRunVault_M2MultiStoreAndDoctorStoreStatuses(t *testing.T) {
	defer goleak.VerifyNone(t)

	cat, err := i18n.LoadCatalog()
	if err != nil {
		t.Fatalf("LoadCatalog: %v", err)
	}
	stUnlocked := mustDecodeStatus(t, `{"state":"unlocked","known_stores":["offline","offline2"],"detail":"ready"}`)
	stLocked := mustDecodeStatus(t, `{"state":"locked","known_stores":["offline2"],"detail":"sealed"}`)
	stub := &m2AssetStub{
		vaultStatusResp: stUnlocked,
		vaultDocResp: engine.CredentialDoctorRep{
			Healthy:       false,
			StoreStatuses: map[string]engine.VaultStatus{"z-vault": stLocked, "a-vault": stUnlocked},
			Findings: []engine.DoctorFinding{{
				Severity:  engine.DoctorSeverityWarn,
				Code:      "vault_locked",
				Subject:   "z-vault",
				Message:   "vault is locked; skipping read-only secret probe",
				Localized: algebraic.Some(domi18n.NewMessage(domi18n.KeyUCDoctorVaultLockedSkip)),
			}},
		},
	}

	assertVaultStoreScopedOps(t, stub, cat.For(domi18n.LocaleZh))
	assertVaultDoctorStoreStatuses(t, stub, cat.For(domi18n.LocaleEn), cat.For(domi18n.LocaleZh))
	assertVaultUnlockModeDisplayAndKeyFileControl(t, cat.For(domi18n.LocaleEn), cat.For(domi18n.LocaleZh))
}

func assertVaultUnlockModeDisplayAndKeyFileControl(t *testing.T, enLoc, zhLoc *i18n.Localizer) {
	t.Helper()
	stKeyFile := mustDecodeStatus(t, `{"state":"unlocked","known_stores":["ci"],"detail":"ready","unlock_mode":"key_file","non_interactive":true}`)
	stPass := mustDecodeStatus(t, `{"state":"locked","known_stores":["offline"],"unlock_mode":"passphrase"}`)
	stub := &m2AssetStub{
		vaultStatusResp: stKeyFile,
		vaultDocResp: engine.CredentialDoctorRep{
			Healthy:       true,
			StoreStatuses: map[string]engine.VaultStatus{"ci": stKeyFile, "offline": stPass},
		},
	}
	assertVaultUnlockModeTextEN(t, stub, enLoc)
	assertVaultKeyFileHeadlessControlZH(t, stub, zhLoc)
}

func assertVaultUnlockModeTextEN(t *testing.T, stub *m2AssetStub, enLoc *i18n.Localizer) {
	t.Helper()
	rtEN, outEN, errEN := newM2AssetRuntime(stub, enLoc)
	if code := cmdasset.RunVault(context.Background(), rtEN, []string{"status"}); code != clikit.ExitOK || !strings.Contains(outEN.String(), "unlock_mode=key_file") {
		t.Fatalf("EN vault status 缺少 unlock_mode=key_file: code=%d out=%q stderr=%q", code, outEN.String(), errEN.String())
	}
	outEN.Reset()
	if code := cmdasset.RunVault(context.Background(), rtEN, []string{"status", "--store", "ci"}); code != clikit.ExitOK ||
		!strings.Contains(outEN.String(), "store=ci") || !strings.Contains(outEN.String(), "unlock_mode=key_file") {
		t.Fatalf("EN vault status --store ci 缺少 unlock_mode=key_file: code=%d out=%q", code, outEN.String())
	}
	outEN.Reset()
	if code := cmdasset.RunVault(context.Background(), rtEN, []string{"doctor"}); code != clikit.ExitOK ||
		!strings.Contains(outEN.String(), "store ci: state=unlocked detail=ready unlock_mode=key_file") ||
		!strings.Contains(outEN.String(), "store offline: state=locked unlock_mode=passphrase") {
		t.Fatalf("EN vault doctor 缺少 unlock_mode 渲染: code=%d out=\n%s", code, outEN.String())
	}
}

func assertVaultKeyFileHeadlessControlZH(t *testing.T, stub *m2AssetStub, zhLoc *i18n.Localizer) {
	t.Helper()
	rtZH, outZH, errZH := newM2AssetRuntime(stub, zhLoc)
	if code := cmdasset.RunVault(context.Background(), rtZH, []string{"status", "--store", "ci"}); code != clikit.ExitOK || !strings.Contains(outZH.String(), "unlock_mode=key_file") {
		t.Fatalf("ZH vault status 缺少 unlock_mode=key_file: code=%d out=%q stderr=%q", code, outZH.String(), errZH.String())
	}
	for _, sub := range []string{"init", "unlock"} {
		outZH.Reset()
		stub.lastVaultIntOp = engine.InteractiveVaultOpRequest{}
		if code := cmdasset.RunVault(context.Background(), rtZH, []string{sub, "--store", "ci", "--json"}); code != clikit.ExitOK {
			t.Fatalf("key_file 无头 vault %s --store ci 失败: code=%d stderr=%q", sub, code, errZH.String())
		}
		if stub.lastVaultIntOp.Store != "ci" || !strings.Contains(outZH.String(), `"store":"ci"`) {
			t.Fatalf("key_file 无头 vault %s 请求或输出失配: req=%+v out=%q", sub, stub.lastVaultIntOp, outZH.String())
		}
	}
}

func assertVaultStoreScopedOps(t *testing.T, stub *m2AssetStub, zhLoc *i18n.Localizer) {
	t.Helper()
	rtZH, outZH, errZH := newM2AssetRuntime(stub, zhLoc)
	if code := cmdasset.RunVault(context.Background(), rtZH, []string{"status", "--store", "offline2"}); code != clikit.ExitOK {
		t.Fatalf("vault status --store 失败: code=%d stderr=%q", code, errZH.String())
	}
	if stub.lastVaultOp.Store != "offline2" || !strings.Contains(outZH.String(), "凭据库 存储=offline2 状态=unlocked") {
		t.Fatalf("vault status --store 失配: req=%+v out=%q", stub.lastVaultOp, outZH.String())
	}
	for _, sub := range []string{"init", "unlock"} {
		outZH.Reset()
		if code := cmdasset.RunVault(context.Background(), rtZH, []string{sub, "--store", "offline2"}); code != clikit.ExitOK {
			t.Fatalf("vault %s --store 失败: code=%d", sub, code)
		}
		if stub.lastVaultIntOp.Store != "offline2" || !strings.Contains(outZH.String(), "offline2") {
			t.Fatalf("vault %s --store 失配: req=%+v out=%q", sub, stub.lastVaultIntOp, outZH.String())
		}
	}
	outZH.Reset()
	if code := cmdasset.RunVault(context.Background(), rtZH, []string{"lock", "--store", "offline2"}); code != clikit.ExitOK {
		t.Fatalf("vault lock --store 失败: code=%d", code)
	}
	if stub.lastVaultOp.Store != "offline2" || !strings.Contains(outZH.String(), "offline2") {
		t.Fatalf("vault lock --store 失配: req=%+v out=%q", stub.lastVaultOp, outZH.String())
	}
}

func assertVaultDoctorStoreStatuses(t *testing.T, stub *m2AssetStub, enLoc, zhLoc *i18n.Localizer) {
	t.Helper()
	rtEN, outEN, _ := newM2AssetRuntime(stub, enLoc)
	if code := cmdasset.RunVault(context.Background(), rtEN, []string{"doctor"}); code != clikit.ExitGeneral {
		t.Fatalf("unhealthy vault doctor 期望 ExitGeneral，实际=%d", code)
	}
	idxA := strings.Index(outEN.String(), "store a-vault: state=unlocked detail=ready")
	idxZ := strings.Index(outEN.String(), "store z-vault: state=locked detail=sealed")
	if idxA < 0 || idxZ < 0 || idxA >= idxZ {
		t.Fatalf("EN vault doctor StoreStatuses 排序或格式异常:\n%s", outEN.String())
	}
	rtZH, outZH, _ := newM2AssetRuntime(stub, zhLoc)
	if code := cmdasset.RunVault(context.Background(), rtZH, []string{"doctor"}); code != clikit.ExitGeneral {
		t.Fatalf("unhealthy vault doctor (zh) 期望 ExitGeneral，实际=%d", code)
	}
	if !strings.Contains(outZH.String(), "存储 a-vault：状态=unlocked 详情=ready") ||
		!strings.Contains(outZH.String(), "存储 z-vault：状态=locked 详情=sealed") ||
		!strings.Contains(outZH.String(), "凭据库处于锁定状态，跳过只读凭据探活") {
		t.Fatalf("ZH vault doctor 输出异常:\n%s", outZH.String())
	}
}

func mustDecodeStatus(t *testing.T, raw string) engine.VaultStatus {
	t.Helper()
	var st engine.VaultStatus
	if err := jsonv2.Unmarshal([]byte(raw), &st); err != nil {
		t.Fatalf("Unmarshal VaultStatus(%s): %v", raw, err)
	}
	return st
}
