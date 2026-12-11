package store_test

import (
	"context"
	"strings"
	"testing"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/internal/host/store"
)

func TestOpenSSHImporter_TwoPassBareIPProxyJumpAndStripsNodeOptions(t *testing.T) {
	defer goleak.VerifyNone(t)

	imp, err := store.NewOpenSSHImporter(store.OpenSSHImporterSpec{})
	if err != nil {
		t.Fatalf("NewOpenSSHImporter: %v", err)
	}
	rawCfg := `
Host 10.0.0.1
  User root
  Port 10039
  ForwardAgent yes

Host app
  HostName 10.0.0.2
  User deploy
  ProxyJump ops@10.0.0.1:2222
  ConnectTimeout 10
`
	bundle, err := imp.Import(context.Background(), "~/.ssh/config", strings.NewReader(rawCfg))
	if err != nil {
		t.Fatalf("Import: %v", err)
	}
	g, err := inventory.NewGraph(inventory.GraphSpec{
		Hosts:      bundle.Hosts(),
		Identities: bundle.Identities(),
		Nodes:      bundle.Nodes(),
	})
	if err != nil {
		t.Fatalf("NewGraph(imported bundle): %v", err)
	}
	var ipNode, appNode inventory.Node
	for _, n := range g.Nodes() {
		if n.ID().String() == "app" {
			appNode = n
		} else {
			ipNode = n
		}
	}
	assertRemappedBareIPNode(t, ipNode, "10.0.0.1")
	jc, ok := appNode.Proxy().(*option.ProxyJumpChain)
	if !ok || !jc.IsValid() || len(jc.Hops().Slice()) != 1 {
		t.Fatalf("app ProxyJump 异常: %+v", appNode.Proxy())
	}
	hop := jc.Hops().Slice()[0]
	wantHop := "ops@" + ipNode.ID().String() + ":2222"
	if hop.String() != wantHop {
		t.Fatalf("app ProxyJump 期望级联重写为 %q，实际 %q", wantHop, hop.String())
	}
}

func assertRemappedBareIPNode(t *testing.T, ipNode inventory.Node, wantExternalID string) {
	t.Helper()
	if !ipNode.IsValid() || !strings.HasPrefix(ipNode.ID().String(), "ssh-") || inventory.IsBareIPLiteral(ipNode.ID().String()) {
		t.Fatalf("裸 IP 节点映射异常: %+v", ipNode)
	}
	if _, ok := ipNode.Origin().(*inventory.OriginManaged); !ok {
		t.Fatalf("导入节点应产出 *OriginManaged: %+v", ipNode.Origin())
	}
	assertSyncSourceEquals(t, ipNode.ID().String(), ipNode.SyncSource(), "openssh", "~/.ssh/config", wantExternalID, "~/.ssh/config")
	if _, forbidden := ipNode.Options().FirstNodeForbiddenOptionField(); forbidden {
		t.Fatalf("导入节点 options 不应残留被禁止字段: %+v", ipNode.Options())
	}
}

func TestOpenSSHImporter_SkippedIPDoesNotPolluteAndIPv6CanonicalCascade(t *testing.T) {
	defer goleak.VerifyNone(t)
	imp, err := store.NewOpenSSHImporter(store.OpenSSHImporterSpec{})
	if err != nil {
		t.Fatalf("NewOpenSSHImporter: %v", err)
	}
	rawCfg := `
Host 10.0.0.99
  Port 2222

Host 2001:0db8::1
  User root

Host app-v6
  HostName 10.0.0.2
  User deploy
  ProxyJump ops@[2001:0db8::1]:2222
`
	bundle, err := imp.Import(context.Background(), "~/.ssh/config", strings.NewReader(rawCfg))
	if err != nil {
		t.Fatalf("Import: %v", err)
	}
	for _, w := range bundle.Warnings() {
		if w.Code() == "ip_alias_remapped" && w.Subject() == "10.0.0.99" {
			t.Fatalf("被跳过主机 10.0.0.99 不得产出 ip_alias_remapped 告警: %+v", w)
		}
	}
	g, err := inventory.NewGraph(inventory.GraphSpec{
		Hosts: bundle.Hosts(), Identities: bundle.Identities(), Nodes: bundle.Nodes(),
	})
	if err != nil {
		t.Fatalf("NewGraph(ipv6 cascade): %v", err)
	}
	if len(g.Nodes()) != 2 {
		t.Fatalf("应仅包含 2001:0db8::1 映射节点与 app-v6，实际=%d", len(g.Nodes()))
	}
}
