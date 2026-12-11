package assetfmt

import (
	"context"
	"errors"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
)

type stubVaultPromptRunner struct {
	node inventory.Node
	host inventory.Host
}

var _ targetResolverClient = (*stubVaultPromptRunner)(nil)

func (s *stubVaultPromptRunner) ResolveTarget(context.Context, engine.ResolveTargetRequest) (res engine.ResolvedTarget, err error) {
	return res, nil
}

func (s *stubVaultPromptRunner) ResolveAssetRef(context.Context, engine.AssetKind, string, engine.InventoryQueryRequest) (res engine.ResolvedAsset, rev engine.Revision, err error) {
	return res, rev, nil
}

func (s *stubVaultPromptRunner) ResolveSelection(context.Context, engine.SelectionRequest) (res engine.SelectionResult, err error) {
	return res, nil
}

func (s *stubVaultPromptRunner) LookupNode(context.Context, string, engine.InventoryQueryRequest) (_ inventory.Node, rev engine.Revision, _ error) {
	return s.node, rev, nil
}

func (s *stubVaultPromptRunner) LookupHost(context.Context, string, engine.InventoryQueryRequest) (_ inventory.Host, rev engine.Revision, _ error) {
	return s.host, rev, nil
}

func TestFormatVaultPromptTargetAndFallback(t *testing.T) {
	if got := formatVaultPromptTarget("ops", "198.51.100.40:2222", "node-7a3c9e1b"); got != "ops@198.51.100.40:2222" {
		t.Fatalf("期望 user@host:port，实际=%q", got)
	}
	if got := formatVaultPromptTarget("root", "[2001:db8::1]:22", "node-7a3c9e1b"); got != "root@[2001:db8::1]:22" {
		t.Fatalf("IPv6 期望 user@[host]:port，实际=%q", got)
	}
	if got := formatVaultPromptTarget("", "198.51.100.40:2222", "node-7a3c9e1b"); got != "198.51.100.40:2222" {
		t.Fatalf("仅端点时应返回 host:port，实际=%q", got)
	}
	if got := formatVaultPromptTarget("", "", "node-7a3c9e1b"); got != "node-7a3c9e1b" {
		t.Fatalf("空用户与端点应回退 NodeID，实际=%q", got)
	}
	longEP := strings.Repeat("a", 50) + "." + strings.Repeat("b", 50) + "." + strings.Repeat("c", 50) + ".example.com:2200"
	gotLong := formatVaultPromptTarget("deploy", longEP, "node-long")
	if len(gotLong) > maxVaultPromptSubjectBytes || !utf8.ValidString(gotLong) ||
		!strings.HasPrefix(gotLong, "deploy@...") || !strings.HasSuffix(gotLong, ".example.com:2200") {
		t.Fatalf("超长 FQDN 提示主体裁剪异常: len=%d got=%q", len(gotLong), gotLong)
	}

	ctx := context.Background()
	nid, _ := inventory.ParseNodeID("node-7a3c9e1b")
	hid, _ := inventory.ParseHostID("host-7a3c9e1b")
	ch, _ := netaddr.ParseCanonicalHost("198.51.100.41")
	ep, _ := netaddr.NewEndpoint(ch, 2202)
	h, _ := inventory.NewHost(inventory.HostSpec{ID: hid, Endpoint: ep})
	n, _ := inventory.NewNode(inventory.NodeSpec{ID: nid, HostRef: hid, Origin: inventory.NewOriginManaged()})

	hostOnlyRunner := &stubVaultPromptRunner{node: n, host: h}
	hostOnlyClients := clikit.EngineClients{
		Inventory: hostOnlyRunner,
		Session:   hostOnlyRunner,
	}
	if got := ResolveVaultTargetPromptSubject(ctx, hostOnlyClients, nid); got != "198.51.100.41:2202" {
		t.Fatalf("仅主机可解析时应回退 host:port，实际=%q", got)
	}
	emptyRunner := &stubVaultPromptRunner{}
	emptyClients := clikit.EngineClients{
		Inventory: emptyRunner,
		Session:   emptyRunner,
	}
	if got := ResolveVaultTargetPromptSubject(ctx, emptyClients, nid); got != nid.String() {
		t.Fatalf("完全未解析时应回退规范 NodeID，实际=%q", got)
	}
}

type spyUnifiedAssetRunner struct {
	resolveKind  engine.AssetKind
	resolveRef   string
	resolveCalls int
	resolveErr   error
}

func (s *spyUnifiedAssetRunner) ResolveAssetRef(_ context.Context, kind engine.AssetKind, idOrAlias string, _ engine.InventoryQueryRequest) (res engine.ResolvedAsset, rev engine.Revision, err error) {
	s.resolveCalls++
	s.resolveKind = kind
	s.resolveRef = idOrAlias
	return res, rev, s.resolveErr
}

func (s *spyUnifiedAssetRunner) ResolveSelection(context.Context, engine.SelectionRequest) (res engine.SelectionResult, err error) {
	return res, nil
}

func TestRenameAndVaultNodeResolve_RouteThroughUnifiedResolver(t *testing.T) {
	ctx := context.Background()
	rawID, err := inventory.ParseNodeID("web-alias")
	if err != nil {
		t.Fatalf("ParseNodeID: %v", err)
	}
	spy := &spyUnifiedAssetRunner{}
	spyClients := clikit.EngineClients{Inventory: spy}
	if _, err := ResolveCLIRenameOldID(ctx, spyClients, rawID); err != nil {
		t.Fatalf("ResolveCLIRenameOldID: %v", err)
	}
	if spy.resolveCalls != 1 || spy.resolveKind != engine.AssetKindNode || spy.resolveRef != "web-alias" {
		t.Fatalf("ResolveCLIRenameOldID 未经 UnifiedResolverClient.ResolveAssetRef: calls=%d kind=%v ref=%q", spy.resolveCalls, spy.resolveKind, spy.resolveRef)
	}
	if _, err := ResolveVaultTargetNodeID(ctx, spyClients, rawID); err != nil {
		t.Fatalf("ResolveVaultTargetNodeID: %v", err)
	}
	if spy.resolveCalls != 2 || spy.resolveKind != engine.AssetKindNode || spy.resolveRef != "web-alias" {
		t.Fatalf("ResolveVaultTargetNodeID 未经 UnifiedResolverClient.ResolveAssetRef: calls=%d kind=%v ref=%q", spy.resolveCalls, spy.resolveKind, spy.resolveRef)
	}
	if _, err := ResolveHostsProbeTargets(ctx, clikit.EngineClients{}, HostsProbeFlags{AllNodes: true}); !errors.Is(err, clikit.ErrUnsupportedRunner) {
		t.Fatalf("缺少 UnifiedResolverClient 时 ResolveHostsProbeTargets 应返回 ErrUnsupportedRunner，实际=%v", err)
	}
}

func TestParseOptionalRevision_DelegatesToEngine(t *testing.T) {
	for _, blank := range []string{"", "   "} {
		if opt, err := ParseOptionalRevision(blank); err != nil || opt.IsSome() {
			t.Fatalf("空白修订号 %q 期望 None, err=nil; got opt=%v err=%v", blank, opt, err)
		}
	}
	opt, err := ParseOptionalRevision("rev-42")
	if err != nil {
		t.Fatalf("合法修订号解析失败: %v", err)
	}
	if rev, ok := opt.Get(); !ok || rev.String() != "rev-42" {
		t.Fatalf("修订号值失配: ok=%v got=%q", ok, rev.String())
	}
	for _, bad := range []string{"  rev-42  ", "bad\nrev"} {
		if _, err := ParseOptionalRevision(bad); !errors.Is(err, clikit.ErrUsage) {
			t.Fatalf("非法修订号 %q 期望 ErrUsage，实际=%v", bad, err)
		}
	}
}
