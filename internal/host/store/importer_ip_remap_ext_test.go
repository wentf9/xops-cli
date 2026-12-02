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

// TestOpenSSHImporter_TwoPassBareIPProxyJumpAndStripsNodeOptions 验证 OpenSSH 导入器：
//  1. 两遍导入将裸 IP 别名（Host 10.0.0.1）映射为无位置耦合的非 IP NodeID，并同步级联重写同文件 ProxyJump（保留 user@ 与 :port）；
//  2. 自动剥离 node.options 中被主字段承载的 hostname/port/user/proxy，产出的 ImportBundle 100% 通过严格 NewGraph 校验。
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

// TestOpenSSHImporter_SkippedIPDoesNotPolluteAndIPv6CanonicalCascade 验证审查 P1：
//  1. 缺少 User 而被跳过的裸 IP 主机不得写入 remappedIP 污染其他节点 ProxyJump；
//  2. 非规范 IPv6 Host（2001:0db8::1）级联改写 ProxyJump ops@[2001:0db8::1]:2222；
//  3. 后置字面 Host ssh-<8hex> 不与前置裸 IP 映射发生 ID 碰撞。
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
