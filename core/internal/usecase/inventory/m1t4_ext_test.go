package inventory_test

import (
	"context"
	jsonv2 "encoding/json/v2"
	"errors"
	"slices"
	"strings"
	"testing"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/secret"
	ucinv "github.com/wentf9/xops-cli/core/internal/usecase/inventory"
)

func mustParseHostID(t *testing.T, raw string) inventory.HostID {
	t.Helper()
	id, err := inventory.ParseHostID(raw)
	if err != nil {
		t.Fatalf("ParseHostID(%q): %v", raw, err)
	}
	return id
}

func mustParseNodeID(t *testing.T, raw string) inventory.NodeID {
	t.Helper()
	id, err := inventory.ParseNodeID(raw)
	if err != nil {
		t.Fatalf("ParseNodeID(%q): %v", raw, err)
	}
	return id
}

func mustParseEndpoint(t *testing.T, host string, port uint16) netaddr.Endpoint {
	t.Helper()
	ch, err := netaddr.ParseCanonicalHost(host)
	if err != nil {
		t.Fatalf("ParseCanonicalHost(%q): %v", host, err)
	}
	ep, err := netaddr.NewEndpoint(ch, port)
	if err != nil {
		t.Fatalf("NewEndpoint(%q,%d): %v", host, port, err)
	}
	return ep
}

func mustParseIdentity(t *testing.T, id, user string, auth inventory.AuthMethod) inventory.Identity {
	t.Helper()
	iid, err := inventory.ParseIdentityID(id)
	if err != nil {
		t.Fatalf("ParseIdentityID(%q): %v", id, err)
	}
	u, err := option.ParseUsername(user)
	if err != nil {
		t.Fatalf("ParseUsername(%q): %v", user, err)
	}
	ident, err := inventory.NewIdentity(inventory.IdentitySpec{ID: iid, User: u, Auth: auth})
	if err != nil {
		t.Fatalf("NewIdentity(%q): %v", id, err)
	}
	return ident
}

func mustParseSecretRef(t *testing.T, raw string) secret.Ref {
	t.Helper()
	ref, err := secret.ParseRef(raw)
	if err != nil {
		t.Fatalf("ParseRef(%q): %v", raw, err)
	}
	return ref
}

func mustAlias(t *testing.T, raw string) inventory.Alias {
	t.Helper()
	a, err := inventory.ParseAlias(raw)
	if err != nil {
		t.Fatalf("ParseAlias(%q): %v", raw, err)
	}
	return a
}

func mustHostWithAliases(t *testing.T, id, host string, port uint16, aliases ...string) inventory.Host {
	t.Helper()
	al := make([]inventory.Alias, len(aliases))
	for i, raw := range aliases {
		al[i] = mustAlias(t, raw)
	}
	h, err := inventory.NewHost(inventory.HostSpec{
		ID: mustParseHostID(t, id), Endpoint: mustParseEndpoint(t, host, port), Aliases: al,
	})
	if err != nil {
		t.Fatalf("NewHost(%s): %v", id, err)
	}
	return h
}

func mustLaunchProfile(t *testing.T, dialect execution.LaunchDialect, interp execution.Interpreter) execution.LaunchProfile {
	t.Helper()
	p, err := execution.NewLaunchProfile(execution.LaunchProfileSpec{
		Dialect: algebraic.Some(dialect), Interpreter: interp, Login: execution.LoginModeInherit,
	})
	if err != nil {
		t.Fatalf("NewLaunchProfile(%s/%s): %v", dialect, interp, err)
	}
	return p
}

func mustPrivPolicy(t *testing.T, spec inventory.PrivilegePolicySpec) inventory.PrivilegePolicy {
	t.Helper()
	p, err := inventory.NewPrivilegePolicy(spec)
	if err != nil {
		t.Fatalf("NewPrivilegePolicy(%+v): %v", spec, err)
	}
	return p
}

func mustCreateHost(t *testing.T, svc *ucinv.Service, host inventory.Host) {
	t.Helper()
	if _, err := svc.CreateHost(context.Background(), ucinv.HostMutationRequest{Host: host}); err != nil {
		t.Fatalf("CreateHost(%s): %v", host.ID(), err)
	}
}

func mustCreateIdentity(t *testing.T, svc *ucinv.Service, ident inventory.Identity) {
	t.Helper()
	if _, err := svc.CreateIdentity(context.Background(), ucinv.IdentityMutationRequest{Identity: ident}); err != nil {
		t.Fatalf("CreateIdentity(%s): %v", ident.ID(), err)
	}
}

func mustCreateNode(t *testing.T, svc *ucinv.Service, node inventory.Node) {
	t.Helper()
	if _, err := svc.CreateNode(context.Background(), ucinv.NodeMutationRequest{Node: node}); err != nil {
		t.Fatalf("CreateNode(%s): %v", node.ID(), err)
	}
}

func mustNewNode(t *testing.T, spec inventory.NodeSpec) inventory.Node {
	t.Helper()
	n, err := inventory.NewNode(spec)
	if err != nil {
		t.Fatalf("NewNode(%s): %v", spec.ID, err)
	}
	return n
}

func mustBundle(t *testing.T, hosts ...inventory.Host) inventory.ImportBundle {
	t.Helper()
	b, err := inventory.NewImportBundle(inventory.ImportBundleSpec{SourceFormat: "custom", Hosts: hosts})
	if err != nil {
		t.Fatalf("NewImportBundle: %v", err)
	}
	return b
}

// TestInventory_HostAliasesCRUDLookupAndImport 验证 HostSpec.Aliases / Host.Aliases() 在 CRUD、
// LookupHost（ID 与别名双检索）、唯一性碰撞拒绝及 PlanImport/ApplyImport 中的端到端契约。
func TestInventory_HostAliasesCRUDLookupAndImport(t *testing.T) {
	defer goleak.VerifyNone(t)
	h := newInvHarness(t, nil)

	hostA := mustHostWithAliases(t, "h-web-01", "10.10.0.11", 22, "web-primary", "web-prod")
	mustCreateHost(t, h.svc, hostA)
	assertHostLookupAndCollisions(t, h.svc, hostA)
	assertHostAliasImportContract(t, h.svc)
}

func assertHostLookupAndCollisions(t *testing.T, svc *ucinv.Service, hostA inventory.Host) {
	t.Helper()
	ctx := context.Background()
	gotByID, _, err := svc.LookupHost(ctx, "h-web-01", ucinv.QueryRequest{})
	if err != nil || !gotByID.Equal(hostA) {
		t.Fatalf("LookupHost(ID) 失配: got=%+v err=%v", gotByID, err)
	}
	gotByAlias, _, err := svc.LookupHost(ctx, "web-prod", ucinv.QueryRequest{})
	if err != nil || !gotByAlias.ID().Equal(hostA.ID()) || len(gotByAlias.Aliases()) != 2 {
		t.Fatalf("LookupHost(alias) 失配: got=%+v err=%v", gotByAlias, err)
	}
	if _, _, err := svc.LookupHost(ctx, "   ", ucinv.QueryRequest{}); !errors.Is(err, ucinv.ErrInvalidRequest) {
		t.Fatalf("空 LookupHost 期望 ErrInvalidRequest，实际=%v", err)
	}
	if _, _, err := svc.LookupHost(ctx, "no-such-host", ucinv.QueryRequest{}); !errors.Is(err, ucinv.ErrAssetNotFound) {
		t.Fatalf("不存在 LookupHost 期望 ErrAssetNotFound，实际=%v", err)
	}
	collideAlias := mustHostWithAliases(t, "h-web-02", "10.10.0.12", 22, "web-prod")
	if _, err := svc.CreateHost(ctx, ucinv.HostMutationRequest{Host: collideAlias}); !errors.Is(err, inventory.ErrDuplicateAssetID) {
		t.Fatalf("Host 别名冲突期望 ErrDuplicateAssetID，实际=%v", err)
	}
	collideID := mustHostWithAliases(t, "h-web-02", "10.10.0.12", 22, "h-web-01")
	if _, err := svc.CreateHost(ctx, ucinv.HostMutationRequest{Host: collideID}); !errors.Is(err, inventory.ErrDuplicateAssetID) {
		t.Fatalf("Host 别名撞既有 HostID 期望 ErrDuplicateAssetID，实际=%v", err)
	}
}

func assertHostAliasImportContract(t *testing.T, svc *ucinv.Service) {
	t.Helper()
	ctx := context.Background()
	impOK := mustHostWithAliases(t, "h-db-01", "10.10.0.21", 22, "db-primary")
	res, err := svc.ApplyImport(ctx, ucinv.ApplyImportRequest{
		Source: ucinv.ImportSourceRequest{Bundle: algebraic.Some(mustBundle(t, impOK))},
	})
	if err != nil || !res.Applied() {
		t.Fatalf("ApplyImport(ok): res=%+v err=%v", res, err)
	}
	gotImp, _, err := svc.LookupHost(ctx, "db-primary", ucinv.QueryRequest{})
	if err != nil || !gotImp.Equal(impOK) {
		t.Fatalf("导入后按 Host 别名检索失配: got=%+v err=%v", gotImp, err)
	}
	impConflict := mustHostWithAliases(t, "h-db-02", "10.10.0.22", 22, "db-primary")
	conflictBundle := mustBundle(t, impConflict)
	prev, err := svc.PlanImport(ctx, ucinv.ImportSourceRequest{Bundle: algebraic.Some(conflictBundle)})
	if err != nil || !prev.Report().HasConflicts() {
		t.Fatalf("PlanImport 应检出 Host 别名冲突: report=%+v err=%v", prev.Report(), err)
	}
	if _, err := svc.ApplyImport(ctx, ucinv.ApplyImportRequest{
		Source: ucinv.ImportSourceRequest{Bundle: algebraic.Some(conflictBundle)},
	}); !errors.Is(err, ucinv.ErrImportConflict) {
		t.Fatalf("ApplyImport 冲突期望 ErrImportConflict，实际=%v", err)
	}
}

// TestInventory_NodePrivilegeOptionalPasswordAndIntermediateStrip 验证 Node.Privilege() 透传至 ResolvedTarget、
// AuthPassword.PasswordRef()==None（交互口令）全生命周期无误报及中间跳 INV-D2 剥离。
func TestInventory_NodePrivilegeOptionalPasswordAndIntermediateStrip(t *testing.T) {
	defer goleak.VerifyNone(t)
	h := newInvHarness(t, nil)

	hostBastion := mustHostWithAliases(t, "h-bastion", "10.20.0.1", 22, "bastion-alias")
	hostApp := mustHostWithAliases(t, "h-app", "10.20.0.2", 2222, "app-alias")
	identPrompt := mustParseIdentity(t, "id-prompt", "ops", inventory.NewAuthPasswordPrompt())
	privRef := mustParseSecretRef(t, testStoreName+"/priv-su-app")
	putTestSecret(t, h.vault, privRef, "su-pass-01")
	suPolicy := mustPrivPolicy(t, inventory.PrivilegePolicySpec{
		Method: inventory.PrivilegePolicySu, PromptPattern: algebraic.Some("Passwort:"),
	})

	mustCreateHost(t, h.svc, hostBastion)
	mustCreateHost(t, h.svc, hostApp)
	mustCreateIdentity(t, h.svc, identPrompt)
	seedJumpAndPrivNodes(t, h.svc, hostBastion.ID(), hostApp.ID(), identPrompt.ID(), suPolicy, privRef)

	assertResolvedPrivAndHops(t, h.svc, suPolicy, privRef)
	assertStagedPrivAndDoctorPromptAuth(t, h.svc, hostApp.ID(), identPrompt.ID())
	assertOpenSSHPasswordFallbackAndZeroRT(t, h.svc)
}

func seedJumpAndPrivNodes(t *testing.T, svc *ucinv.Service, bastionHost, appHost inventory.HostID, identID inventory.IdentityID, suPol inventory.PrivilegePolicy, privRef secret.Ref) {
	t.Helper()
	envFilt, err := option.ParseEnvFilter("LANG")
	if err != nil {
		t.Fatalf("ParseEnvFilter: %v", err)
	}
	hopTarget, err := option.ParseHopTarget("bastion")
	if err != nil {
		t.Fatalf("ParseHopTarget: %v", err)
	}
	jumpRoute, err := option.NewProxyJumpChain(algebraic.NewNonEmpty(hopTarget))
	if err != nil {
		t.Fatalf("NewProxyJumpChain: %v", err)
	}
	opts := option.UnsetOptionLayer().WithForwardAgent(true).WithSendEnv(envFilt)
	mustCreateNode(t, svc, mustNewNode(t, inventory.NodeSpec{
		ID: mustParseNodeID(t, "bastion"), HostRef: bastionHost, IdentityRef: algebraic.Some(identID),
		Options: opts, Origin: inventory.NewOriginManaged(),
	}))
	mustCreateNode(t, svc, mustNewNode(t, inventory.NodeSpec{
		ID: mustParseNodeID(t, "app-01"), HostRef: appHost, IdentityRef: algebraic.Some(identID),
		Proxy: jumpRoute, Options: opts, Privilege: algebraic.Some(suPol),
		PrivilegePasswordRef: algebraic.Some(privRef), Origin: inventory.NewOriginManaged(),
	}))
}

func assertResolvedPrivAndHops(t *testing.T, svc *ucinv.Service, suPolicy inventory.PrivilegePolicy, privRef secret.Ref) {
	t.Helper()
	rt, err := svc.ResolveTarget(context.Background(), ucinv.ResolveTargetRequest{Target: "app-01"})
	if err != nil {
		t.Fatalf("ResolveTarget(app-01): %v", err)
	}
	if gotPriv, hasPriv := rt.Privilege().Get(); !hasPriv || !gotPriv.Equal(suPolicy) {
		t.Fatalf("ResolvedTarget.Privilege() 失配: got=%+v ok=%v", gotPriv, hasPriv)
	}
	if gotRef, hasRef := rt.PrivilegePasswordRef().Get(); !hasRef || !gotRef.Equal(privRef) {
		t.Fatalf("ResolvedTarget.PrivilegePasswordRef() 失配: got=%+v ok=%v", gotRef, hasRef)
	}
	hops := rt.Plan().Hops().Slice()
	if len(hops) != 2 {
		t.Fatalf("期望 2 跳连接计划，实际=%d", len(hops))
	}
	if hops[0].Transport().ForwardAgent() || !hops[0].Transport().SendEnv().IsUnset() {
		t.Fatalf("中间跳未按 INV-D2 剥离 ForwardAgent/SendEnv: %+v", hops[0].Transport())
	}
	if !hops[1].Transport().ForwardAgent() || hops[1].Transport().SendEnv().IsUnset() {
		t.Fatalf("末跳应保留 ForwardAgent/SendEnv")
	}
	if pwAuth, okPW := hops[1].Auth().(*inventory.AuthPassword); !okPW || pwAuth.PasswordRef().IsSome() {
		t.Fatalf("期望交互口令认证 PasswordRef()==None，实际=%#v", hops[1].Auth())
	}
}

func assertStagedPrivAndDoctorPromptAuth(t *testing.T, svc *ucinv.Service, hostID inventory.HostID, identID inventory.IdentityID) {
	t.Helper()
	ctx := context.Background()
	autoPolicy := mustPrivPolicy(t, inventory.PrivilegePolicySpec{Method: inventory.PrivilegePolicyAuto, NonInteractive: true})
	stagedNode := mustNewNode(t, inventory.NodeSpec{
		ID: mustParseNodeID(t, "staged-auto"), HostRef: hostID, IdentityRef: algebraic.Some(identID),
		Privilege: algebraic.Some(autoPolicy), Origin: inventory.NewOriginManaged(),
	})
	stagedRT, err := svc.ResolveStagedTarget(ctx, ucinv.ResolveStagedTargetRequest{Node: stagedNode})
	if err != nil {
		t.Fatalf("ResolveStagedTarget: %v", err)
	}
	if sp, ok := stagedRT.Privilege().Get(); !ok || !sp.Equal(autoPolicy) {
		t.Fatalf("ResolveStagedTarget.Privilege() 失配: got=%+v ok=%v", sp, ok)
	}
	rep, err := svc.Doctor(ctx, ucinv.DoctorRequest{CheckVaultSecrets: true})
	if err != nil || !rep.Healthy || rep.SecretRefCount != 1 {
		t.Fatalf("Doctor 对可选口令身份不应误报: healthy=%v refs=%d findings=%+v err=%v", rep.Healthy, rep.SecretRefCount, rep.Findings, err)
	}
}

func assertOpenSSHPasswordFallbackAndZeroRT(t *testing.T, svc *ucinv.Service) {
	t.Helper()
	ctx := context.Background()
	pwOnlyCLI := option.UnsetOptionLayer().WithPubkeyAuthentication(false).WithKbdInteractiveAuthentication(false).WithPasswordAuthentication(true)
	rtPW, err := svc.ResolveTarget(ctx, ucinv.ResolveTargetRequest{Target: "ops@10.20.0.99", CLIOptions: pwOnlyCLI})
	if err != nil {
		t.Fatalf("ResolveTarget(pwOnly): %v", err)
	}
	leafPW, _ := rtPW.Plan().Target()
	if pw, ok := leafPW.Auth().(*inventory.AuthPassword); !ok || pw.PasswordRef().IsSome() {
		t.Fatalf("期望回退 AuthPassword(None)，实际=%#v", leafPW.Auth())
	}
	if _, err := svc.ResolveTarget(ctx, ucinv.ResolveTargetRequest{
		Target: "ops@10.20.0.99", CLIOptions: pwOnlyCLI.WithPasswordAuthentication(false),
	}); !errors.Is(err, ucinv.ErrNoAuthMethod) {
		t.Fatalf("全部认证禁用期望 ErrNoAuthMethod，实际=%v", err)
	}
	var zeroRT ucinv.ResolvedTarget
	if zeroRT.NodeExecution().IsSome() || zeroRT.Privilege().IsSome() || zeroRT.PrivilegePasswordRef().IsSome() || zeroRT.EffectiveDefaultProfile().IsValid() {
		t.Fatalf("零值 ResolvedTarget 访问器必须失败关闭")
	}
}

// TestInventory_DefaultExecutionGlobalLayerAndDoctorLegacyHint 验证 ServiceConfig.DefaultExecution 全局继承层
// （Node > Global > server）与 Doctor 纯数据只读 LegacyConfigDetectedPath 迁移告警提示。
func TestInventory_DefaultExecutionGlobalLayerAndDoctorLegacyHint(t *testing.T) {
	defer goleak.VerifyNone(t)
	var zeroProf execution.LaunchProfile
	if _, err := ucinv.NewService(ucinv.ServiceConfig{
		DefaultExecution: algebraic.Some(zeroProf),
	}); !errors.Is(err, ucinv.ErrInvalidConfig) {
		t.Fatalf("非法 DefaultExecution 期望 ErrInvalidConfig，实际=%v", err)
	}

	h := newInvHarness(t, nil)
	fishProf := mustLaunchProfile(t, execution.DialectFish, execution.InterpreterFish)
	cshProf := mustLaunchProfile(t, execution.DialectCsh, execution.InterpreterCsh)
	svcGlobal, err := ucinv.NewService(ucinv.ServiceConfig{
		Env: mustLocalEnv(t, nil), Store: h.store, Gate: h.gate, Vault: h.vault, VaultControl: h.vault,
		Clock: h.clock, Entropy: h.rng.Fork(), KnownStores: []string{testStoreName},
		DefaultExecution: algebraic.Some(fishProf), LegacyConfigDetectedPath: "  /home/ops/.xops/xops_config.yaml  ",
	})
	if err != nil {
		t.Fatalf("NewService(global): %v", err)
	}
	if got, ok := svcGlobal.DefaultExecution().Get(); !ok || !got.Equal(fishProf) {
		t.Fatalf("Service.DefaultExecution() 失配: got=%+v ok=%v", got, ok)
	}

	host := mustHostWithAliases(t, "h-exec", "10.30.0.10", 22)
	ident := mustParseIdentity(t, "id-exec", "dev", inventory.NewAuthPasswordPrompt())
	nodeInherit := mustNewNode(t, inventory.NodeSpec{
		ID: mustParseNodeID(t, "node-inherit"), HostRef: host.ID(), IdentityRef: algebraic.Some(ident.ID()), Origin: inventory.NewOriginManaged(),
	})
	nodeOverride := mustNewNode(t, inventory.NodeSpec{
		ID: mustParseNodeID(t, "node-csh"), HostRef: host.ID(), IdentityRef: algebraic.Some(ident.ID()),
		Execution: algebraic.Some(cshProf), Origin: inventory.NewOriginManaged(),
	})
	mustCreateHost(t, svcGlobal, host)
	mustCreateIdentity(t, svcGlobal, ident)
	mustCreateNode(t, svcGlobal, nodeInherit)
	mustCreateNode(t, svcGlobal, nodeOverride)

	assertGlobalExecutionInheritance(t, svcGlobal, h.svc, fishProf, cshProf)
	assertDoctorLegacyHintsAndPromptDelete(t, svcGlobal, h.svc, nodeInherit.ID(), nodeOverride.ID(), ident.ID())
}

func assertGlobalExecutionInheritance(t *testing.T, svcGlobal, svcPlain *ucinv.Service, fishProf, cshProf execution.LaunchProfile) {
	t.Helper()
	noneProf := algebraic.None[execution.LaunchProfile]()
	assertResolvedExecutionTriple(t, svcGlobal, "node-inherit", noneProf, algebraic.Some(fishProf), fishProf)
	assertResolvedExecutionTriple(t, svcGlobal, "node-csh", algebraic.Some(cshProf), algebraic.Some(cshProf), cshProf)
	assertResolvedExecutionTriple(t, svcGlobal, "dev@10.30.0.99", noneProf, algebraic.Some(fishProf), fishProf)
	assertResolvedExecutionTriple(t, svcPlain, "node-inherit", noneProf, noneProf, execution.DefaultServerLaunchProfile())
}

func assertResolvedExecutionTriple(
	t *testing.T,
	svc *ucinv.Service,
	target string,
	wantNode, wantDef algebraic.Option[execution.LaunchProfile],
	wantEff execution.LaunchProfile,
) {
	t.Helper()
	rt, err := svc.ResolveTarget(context.Background(), ucinv.ResolveTargetRequest{Target: target})
	if err != nil {
		t.Fatalf("ResolveTarget(%s): %v", target, err)
	}
	assertOptLaunchProfile(t, target+".NodeExecution", rt.NodeExecution(), wantNode)
	assertOptLaunchProfile(t, target+".DefaultProfile", rt.DefaultProfile(), wantDef)
	if !rt.EffectiveDefaultProfile().Equal(wantEff) {
		t.Fatalf("%s.EffectiveDefaultProfile 失配: got=%+v want=%+v", target, rt.EffectiveDefaultProfile(), wantEff)
	}
}

func assertOptLaunchProfile(t *testing.T, label string, got, want algebraic.Option[execution.LaunchProfile]) {
	t.Helper()
	wp, wOK := want.Get()
	gp, gOK := got.Get()
	if gOK != wOK || (wOK && !gp.Equal(wp)) {
		t.Fatalf("%s 失配: got=(%+v,%v) want=(%+v,%v)", label, gp, gOK, wp, wOK)
	}
}

func assertDoctorLegacyHintsAndPromptDelete(t *testing.T, svcGlobal, svcPlain *ucinv.Service, n1, n2 inventory.NodeID, identID inventory.IdentityID) {
	t.Helper()
	ctx := context.Background()
	repCfg, err := svcGlobal.Doctor(ctx, ucinv.DoctorRequest{})
	if err != nil || !repCfg.Healthy || repCfg.WarnCount == 0 {
		t.Fatalf("Doctor(config legacy hint): rep=%+v err=%v", repCfg, err)
	}
	assertHasLegacyFinding(t, repCfg, "/home/ops/.xops/xops_config.yaml")

	repReq, err := svcGlobal.Doctor(ctx, ucinv.DoctorRequest{LegacyConfigDetectedPath: "/etc/xops/legacy.yaml"})
	if err != nil || !repReq.Healthy {
		t.Fatalf("Doctor(request legacy override): rep=%+v err=%v", repReq, err)
	}
	assertHasLegacyFinding(t, repReq, "/etc/xops/legacy.yaml")

	repClean, err := svcPlain.Doctor(ctx, ucinv.DoctorRequest{LegacyConfigDetectedPath: "   "})
	if err != nil {
		t.Fatalf("Doctor(empty legacy hint): %v", err)
	}
	if slices.ContainsFunc(repClean.Findings, func(f ucinv.DoctorFinding) bool { return f.Code == "legacy_config_detected" }) {
		t.Fatalf("空/纯空白 LegacyConfigDetectedPath 不应产生迁移告警: %+v", repClean.Findings)
	}

	for _, id := range []inventory.NodeID{n1, n2} {
		if _, err := svcPlain.DeleteNode(ctx, ucinv.DeleteNodeRequest{ID: id}); err != nil {
			t.Fatalf("DeleteNode(%s): %v", id, err)
		}
	}
	if _, err := svcPlain.DeleteIdentity(ctx, ucinv.DeleteIdentityRequest{
		ID: identID, DeleteUnusedSecrets: true, RequireSecretsUnreferenced: true,
	}); err != nil {
		t.Fatalf("DeleteIdentity(AuthPassword None): %v", err)
	}
}

func assertHasLegacyFinding(t *testing.T, rep ucinv.DoctorReport, wantPath string) {
	t.Helper()
	idx := slices.IndexFunc(rep.Findings, func(f ucinv.DoctorFinding) bool { return f.Code == "legacy_config_detected" })
	if idx < 0 {
		t.Fatalf("DoctorReport 缺失 legacy_config_detected 告警: %+v", rep.Findings)
	}
	f := rep.Findings[idx]
	if f.Severity != ucinv.DoctorSeverityWarn || f.Subject != wantPath || !strings.Contains(f.Message, "xops-migrate") {
		t.Fatalf("legacy_config_detected 告警内容失配: %+v", f)
	}
	locMsg, hasLoc := f.Localized.Get()
	if !hasLoc || locMsg.ID() != domi18n.KeyUCDoctorLegacyConfigDetected || locMsg.Canonical() != f.Message {
		t.Fatalf("legacy_config_detected 缺失双轨结构化 Localized: loc=%+v has=%v msg=%q", locMsg, hasLoc, f.Message)
	}
	raw, err := jsonv2.Marshal(rep)
	if err != nil {
		t.Fatalf("jsonv2.Marshal(DoctorReport): %v", err)
	}
	var roundTrip ucinv.DoctorReport
	if err := jsonv2.Unmarshal(raw, &roundTrip); err != nil {
		t.Fatalf("jsonv2.Unmarshal(DoctorReport): %v", err)
	}
	if !roundTrip.Healthy || roundTrip.WarnCount != rep.WarnCount {
		t.Fatalf("DoctorReport JSON v2 往返失配: %+v", roundTrip)
	}
}
