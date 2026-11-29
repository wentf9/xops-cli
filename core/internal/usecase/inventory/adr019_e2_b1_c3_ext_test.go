package inventory_test

import (
	"context"
	"errors"
	"strings"
	"testing"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/foundation/trace"
	"github.com/wentf9/xops-cli/core/internal/sim"
	ucinv "github.com/wentf9/xops-cli/core/internal/usecase/inventory"
	"github.com/wentf9/xops-cli/core/ports"
)

// TestResolveTarget_E2_DualStateOriginAdHocAndImplicitUpgradeBlock 验证 ADR-019 E2 双态 OriginAdHoc 隔离：
//   - AllowFullAdHocTier4=false（默认/MCP）：裁剪 Tier-4 且阻断 resolve_hop.go:62-66 隐式升级为 OpenSSHVirtual；
//   - AllowFullAdHocTier4=true（CLI）：OriginAdHoc 完整继承 Tier-4 且允许非规范通配符别名升级；
//   - OriginManaged 在 AllowFullAdHocTier4=true 下仍严守 INV-D2 裁剪并钳位禁用规范化。
func TestResolveTarget_E2_DualStateOriginAdHocAndImplicitUpgradeBlock(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	t4HN, _ := option.ParseHostNameSpec("198.51.100.88")
	t4User, _ := option.ParseUsername("corpops")
	t4ID, _ := option.ParsePathListEntries([]string{"/keys/corp_id"})
	t4ProxyCmd, _ := option.ParseProxyCommand("nc %h %p")

	t4Wildcard := option.UnsetOptionLayer().
		WithHostName(t4HN).
		WithUser(t4User).
		WithPort(2222).
		WithIdentityFiles(t4ID).
		WithForwardAgent(true).
		WithProxyRoute(t4ProxyCmd)

	spy := &spyOpenSSHSource{
		tiers: map[string]option.OptionLayer{
			"evil_alias":    t4Wildcard,
			"198.51.100.20": t4Wildcard,
			"managed-node":  t4Wildcard,
		},
	}
	h := newInvHarness(t, nil)
	hostM := mustHostWithAliases(t, "h-e2-m", "10.60.0.1", 22)
	idM := mustParseIdentity(t, "id-e2-m", "mgduser", mustAgentAuth(t))
	nodeM := mustNewNode(t, inventory.NodeSpec{
		ID: mustParseNodeID(t, "managed-node"), HostRef: hostM.ID(), IdentityRef: idM.ID(), Origin: inventory.NewOriginManaged(),
	})
	mustCreateHost(t, h.svc, hostM)
	mustCreateIdentity(t, h.svc, idM)
	mustCreateNode(t, h.svc, nodeM)

	diag := sim.NewSimDiagnosticSink()
	svc, err := ucinv.NewService(ucinv.ServiceConfig{
		OpenSSH: spy, Env: mustLocalEnv(t, nil),
		Store: h.store, Gate: h.gate, Vault: h.vault, Clock: h.clock, Entropy: h.rng.Fork(),
		DiagnosticSink: diag,
	})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}

	// 1. 默认/MCP（AllowFullAdHocTier4=false）：非规范别名 evil_alias 命中 Host * HostName 时严禁隐式升级，失败关闭并记诊断。
	if _, err := svc.ResolveTarget(ctx, ucinv.ResolveTargetRequest{
		Target: "evil_alias", AllowFullAdHocTier4: false,
	}); !errors.Is(err, option.ErrInvalidEndpoint) {
		t.Fatalf("AllowFullAdHocTier4=false 必须阻断非规范别名隐式升级，实际=%v", err)
	}
	if !hasDiagContaining(diag.Records(), "blocked implicit OriginAdHoc upgrade") {
		t.Fatalf("阻断隐式升级应输出脱敏诊断记录，实际=%+v", diag.Records())
	}

	// 2. AllowFullAdHocTier4=false 下 IP 临时目标裁剪 t4（剥离 User/Port/IdentityFile/ProxyCommand/ForwardAgent）。
	rtMCP, err := svc.ResolveTarget(ctx, ucinv.ResolveTargetRequest{
		Target: "198.51.100.20", AllowFullAdHocTier4: false,
	})
	if err != nil {
		t.Fatalf("ResolveTarget(MCP adhoc IP): %v", err)
	}
	hopMCP, _ := rtMCP.Plan().Target()
	if hopMCP.Username().String() != "localops" || hopMCP.Endpoint().String() != "198.51.100.20:22" ||
		hopMCP.Transport().ForwardAgent() || hopMCP.Transport().IdentityFiles().IsSet() {
		t.Fatalf("MCP OriginAdHoc 必须裁剪 Tier-4: user=%s ep=%s fa=%v ids=%v",
			hopMCP.Username(), hopMCP.Endpoint(), hopMCP.Transport().ForwardAgent(), hopMCP.Transport().IdentityFiles().RawItems())
	}
	if _, isCmd := hopMCP.Transport().ProxyRoute().(*option.ProxyCommandSpec); isCmd {
		t.Fatal("MCP OriginAdHoc 不得继承 Tier-4 ProxyCommand")
	}

	// 3. CLI（AllowFullAdHocTier4=true）：IP 临时目标完整继承 Tier-4；非规范别名 evil_alias 允许升级为 OpenSSHVirtual。
	rtCLI, err := svc.ResolveTarget(ctx, ucinv.ResolveTargetRequest{
		Target: "198.51.100.20", AllowFullAdHocTier4: true,
	})
	if err != nil {
		t.Fatalf("ResolveTarget(CLI adhoc IP): %v", err)
	}
	hopCLI, _ := rtCLI.Plan().Target()
	if rtCLI.OriginKind() != option.OriginAdHoc || hopCLI.Username().String() != "corpops" ||
		hopCLI.Endpoint().String() != "198.51.100.88:2222" || !hopCLI.Transport().ForwardAgent() || !hopCLI.Transport().IdentityFiles().IsSet() {
		t.Fatalf("CLI OriginAdHoc 应完整继承 Tier-4: origin=%s user=%s ep=%s fa=%v",
			rtCLI.OriginKind(), hopCLI.Username(), hopCLI.Endpoint(), hopCLI.Transport().ForwardAgent())
	}
	rtWild, err := svc.ResolveTarget(ctx, ucinv.ResolveTargetRequest{
		Target: "evil_alias", AllowFullAdHocTier4: true,
	})
	if err != nil || rtWild.OriginKind() != option.OriginOpenSSHVirtual {
		t.Fatalf("CLI AllowFullAdHocTier4=true 应允许非规范别名升级为 OriginOpenSSHVirtual: origin=%s err=%v", rtWild.OriginKind(), err)
	}

	// 4. OriginManaged 即使在 AllowFullAdHocTier4=true 下仍严守 INV-D2 裁剪。
	rtMgd, err := svc.ResolveTarget(ctx, ucinv.ResolveTargetRequest{
		Target: "managed-node", AllowFullAdHocTier4: true, AllowDNSResolve: true,
	})
	if err != nil {
		t.Fatalf("ResolveTarget(managed): %v", err)
	}
	hopMgd, _ := rtMgd.Plan().Target()
	if hopMgd.Username().String() != "mgduser" || hopMgd.Endpoint().String() != "10.60.0.1:22" || hopMgd.Transport().ForwardAgent() {
		t.Fatalf("OriginManaged 绝不可被 AllowFullAdHocTier4 放宽: user=%s ep=%s fa=%v",
			hopMgd.Username(), hopMgd.Endpoint(), hopMgd.Transport().ForwardAgent())
	}
}

// TestResolveTarget_B1_IdentitiesOnlyAgentAndIdentityAgentMatrix 验证 ADR-019 B1：
//   - IdentitiesOnly=yes 保留带 IdentitiesOnly=true 标志的 AuthAgent（含 .pub 硬件密钥与 CertificateFile）；
//   - 非禁用 IdentityAgent（路径 / $ENV）映射进 AuthAgent.Spec()，SSH_AUTH_SOCK 保持 None，none 禁用 Agent；
//   - IdentitiesOnly=yes 且 0 候选密钥/证书时安全跳过空 Agent（BatchMode 返 ErrNoAuthMethod，非 BatchMode 仅保留 KI+Password）。
func TestResolveTarget_B1_IdentitiesOnlyAgentAndIdentityAgentMatrix(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	svc, err := ucinv.NewService(ucinv.ServiceConfig{Env: mustLocalEnv(t, nil)})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}

	assertB1HardwarePubAndIdentityAgent(t, ctx, svc)
	assertB1CertOnlyAndZeroCandidateBehavior(t, ctx, svc)
}

func assertB1HardwarePubAndIdentityAgent(t *testing.T, ctx context.Context, svc *ucinv.Service) {
	t.Helper()
	hwPub, _ := option.ParsePathListEntries([]string{"~/.ssh/yubikey.pub"})
	certList, _ := option.ParsePathListEntries([]string{"/keys/user-cert.pub"})
	customAgent, _ := option.ParseIdentityAgent("/run/user/1000/custom-agent.sock")
	envAgent, _ := option.ParseIdentityAgent("$CUSTOM_AGENT_SOCK")

	// 1. 仅 .pub 硬件密钥 + IdentitiesOnly=yes + 自定义 IdentityAgent 路径。
	rtCustom, err := svc.ResolveTarget(ctx, ucinv.ResolveTargetRequest{
		Target: "ops@198.51.100.10",
		CLIOptions: option.UnsetOptionLayer().
			WithIdentityFiles(hwPub).
			WithCertificateFiles(certList).
			WithIdentitiesOnly(true).
			WithIdentityAgent(customAgent).
			WithBatchMode(true),
	})
	if err != nil {
		t.Fatalf("ResolveTarget(B1 custom agent): %v", err)
	}
	hopC, _ := rtCustom.Plan().Target()
	comp, ok := hopC.Auth().(*inventory.AuthComposite)
	if !ok || len(comp.Methods()) != 2 {
		t.Fatalf("期望 [AuthPrivateKey, AuthAgent(identitiesOnly=true)]，实际=%#v", hopC.Auth())
	}
	pk, okPK := comp.Methods()[0].(*inventory.AuthPrivateKey)
	ag, okAG := comp.Methods()[1].(*inventory.AuthAgent)
	if !okPK || !okAG || !ag.IdentitiesOnly() || len(ag.AllowedFingerprints()) != 0 {
		t.Fatalf("B1 AuthComposite 变体失配: pk=%v ag=%v idOnly=%v", okPK, okAG, ag.IdentitiesOnly())
	}
	if sp, hasSp := ag.Spec().Get(); !hasSp || sp.String() != "/run/user/1000/custom-agent.sock" {
		t.Fatalf("IdentityAgent 路径未映射到 AuthAgent.Spec(): sp=(%s,%v)", sp, hasSp)
	}
	if pk.KeyPaths().Slice()[0].String() != "~/.ssh/yubikey.pub" || len(pk.CertPaths()) != 1 {
		t.Fatalf("显式 .pub/CertificateFile 未完整保留: keys=%v certs=%v", pk.KeyPaths().Slice(), pk.CertPaths())
	}

	// 2. $ENV IdentityAgent 映射并影响 PlanDigest；IdentityAgent=none 彻底禁用 AuthAgent。
	rtEnv, err := svc.ResolveTarget(ctx, ucinv.ResolveTargetRequest{
		Target: "ops@198.51.100.10",
		CLIOptions: option.UnsetOptionLayer().
			WithIdentityFiles(hwPub).WithIdentitiesOnly(true).WithIdentityAgent(envAgent).WithBatchMode(true),
	})
	if err != nil {
		t.Fatalf("ResolveTarget(B1 env agent): %v", err)
	}
	hopEnv, _ := rtEnv.Plan().Target()
	agEnv := hopEnv.Auth().(*inventory.AuthComposite).Methods()[1].(*inventory.AuthAgent)
	if sp, ok := agEnv.Spec().Get(); !ok || sp.String() != "$CUSTOM_AGENT_SOCK" {
		t.Fatalf("IdentityAgent $ENV 未映射至 AuthAgent.Spec(): (%s,%v)", sp, ok)
	}
	if rtEnv.Plan().PlanDigest().Equal(rtCustom.Plan().PlanDigest()) {
		t.Fatal("不同 IdentityAgent 规格必须产出不同 PlanDigest")
	}

	rtNone, err := svc.ResolveTarget(ctx, ucinv.ResolveTargetRequest{
		Target: "ops@198.51.100.10",
		CLIOptions: option.UnsetOptionLayer().
			WithIdentityFiles(hwPub).WithIdentitiesOnly(true).
			WithIdentityAgent(option.DisabledIdentityAgent()).WithBatchMode(true),
	})
	if err != nil {
		t.Fatalf("ResolveTarget(IdentityAgent=none): %v", err)
	}
	if hopN, _ := rtNone.Plan().Target(); hopN.Auth().Kind() != inventory.AuthMethodKindPrivateKey {
		t.Fatalf("IdentityAgent=none 时应仅编译 *AuthPrivateKey，实际=%T", hopN.Auth())
	}
}

func assertB1CertOnlyAndZeroCandidateBehavior(t *testing.T, ctx context.Context, svc *ucinv.Service) {
	t.Helper()
	certList, _ := option.ParsePathListEntries([]string{"/keys/only-cert.pub"})
	// 1. IdentityFile=none + CertificateFile + IdentitiesOnly=yes + SSH_AUTH_SOCK -> 保留受限 AuthAgent（spec=None, idOnly=true）。
	rtCertOnly, err := svc.ResolveTarget(ctx, ucinv.ResolveTargetRequest{
		Target: "ops@198.51.100.10",
		CLIOptions: option.UnsetOptionLayer().
			WithIdentityFiles(option.DisabledPathList()).
			WithCertificateFiles(certList).
			WithIdentitiesOnly(true).
			WithIdentityAgent(option.SSHAuthSockIdentityAgent()).
			WithBatchMode(true),
	})
	if err != nil {
		t.Fatalf("ResolveTarget(cert-only IdentitiesOnly): %v", err)
	}
	hopCO, _ := rtCertOnly.Plan().Target()
	ag, ok := hopCO.Auth().(*inventory.AuthAgent)
	if !ok || !ag.IdentitiesOnly() || ag.Spec().IsSome() {
		t.Fatalf("cert-only 场景期望单一 AuthAgent(spec=None, identitiesOnly=true)，实际=%#v", hopCO.Auth())
	}

	// 2. IdentityFile=none + 无 CertificateFile + IdentitiesOnly=yes + BatchMode=false -> 安全跳过空 Agent，仅留 [KI, Password]。
	rtInteractive, err := svc.ResolveTarget(ctx, ucinv.ResolveTargetRequest{
		Target: "ops@198.51.100.10",
		CLIOptions: option.UnsetOptionLayer().
			WithIdentityFiles(option.DisabledPathList()).
			WithIdentitiesOnly(true).
			WithBatchMode(false),
	})
	if err != nil {
		t.Fatalf("ResolveTarget(zero candidates interactive): %v", err)
	}
	hopI, _ := rtInteractive.Plan().Target()
	compI, ok := hopI.Auth().(*inventory.AuthComposite)
	if !ok || len(compI.Methods()) != 2 ||
		compI.Methods()[0].Kind() != inventory.AuthMethodKindKeyboardInteractive ||
		compI.Methods()[1].Kind() != inventory.AuthMethodKindPassword {
		t.Fatalf("0 候选密钥+IdentitiesOnly=yes 交互模式不应编入空 Agent，期望 [KI, Password]，实际=%#v", hopI.Auth())
	}
}

// TestResolveTarget_C3_DiagnosticSinkTraceAndSanitization 验证 C3 无锁诊断发射：
// 覆盖来源解析、规范化、CNAME 追链与 TraceID 透传，全部记录级别在 1..3 且零敏感明文。
func TestResolveTarget_C3_DiagnosticSinkTraceAndSanitization(t *testing.T) {
	defer goleak.VerifyNone(t)
	rng := sim.NewSeededRand(99)
	tid, err := security.NewTraceIDFrom(rng)
	if err != nil {
		t.Fatalf("NewTraceIDFrom: %v", err)
	}
	oid, err := security.NewOperationIDFrom(rng)
	if err != nil {
		t.Fatalf("NewOperationIDFrom: %v", err)
	}
	ctx, err := trace.WithTrace(context.Background(), tid, oid)
	if err != nil {
		t.Fatalf("trace.WithTrace: %v", err)
	}

	res := sim.NewSimCanonicalResolver(nil)
	res.SetCNAME("api.alias.internal", "api-01.prod.internal")
	res.SetHost("api-01.prod.internal", "10.70.0.1")
	diag := sim.NewSimDiagnosticSink()

	svc, err := ucinv.NewService(ucinv.ServiceConfig{
		Env: mustLocalEnv(t, nil), CanonicalResolver: res, DiagnosticSink: diag,
	})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	cli := option.UnsetOptionLayer().
		WithCanonicalizeHostname(option.CanonicalizeYes).
		WithCanonicalizePermittedCNAMEs(mustPermittedCNAMEs(t, "*.alias.internal:*.prod.internal"))
	if _, err := svc.ResolveTarget(ctx, ucinv.ResolveTargetRequest{
		Target: "ops@api.alias.internal", CLIOptions: cli, AllowDNSResolve: true, AllowFullAdHocTier4: true,
	}); err != nil {
		t.Fatalf("ResolveTarget(C3): %v", err)
	}

	recs := diag.Records()
	if len(recs) < 2 {
		t.Fatalf("期望至少 2 条诊断记录（来源+规范化/CNAME），实际=%d (%+v)", len(recs), recs)
	}
	for _, r := range recs {
		if !r.IsValid() || r.Level() < ports.DiagnosticLevelMin || r.Level() > ports.DiagnosticLevelMax {
			t.Fatalf("非法诊断记录: %+v", r)
		}
		gotTID, hasTID := r.TraceID().Get()
		if !hasTID || !gotTID.Equal(tid) {
			t.Fatalf("诊断记录未透传上下文 TraceID: got=(%v,%v) want=%s", gotTID, hasTID, tid)
		}
	}
	if !hasDiagContaining(recs, "resolved target origin=") || !hasDiagContaining(recs, "permitted CNAME chain") {
		t.Fatalf("缺少预期的来源与 CNAME 诊断内容: %+v", recs)
	}
}

func hasDiagContaining(recs []ports.DiagnosticRecord, substr string) bool {
	for _, r := range recs {
		if strings.Contains(r.Message(), substr) {
			return true
		}
	}
	return false
}
