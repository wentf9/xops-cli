package main

import (
	"slices"
	"strings"
	"testing"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/ports"
)

type stubEnv struct {
	vals map[string]string
	id   ports.LocalIdentityInfo
}

func (e stubEnv) LookupEnv(key string) (string, bool) {
	v, ok := e.vals[key]
	return v, ok
}
func (e stubEnv) Environ() map[string]string                            { return e.vals }
func (e stubEnv) LookupLocalIdentity() (ports.LocalIdentityInfo, error) { return e.id, nil }

func TestCollectMCPAllowedKeyFiles_IdentitiesCertsGlobalsAndTemplates(t *testing.T) {
	defer goleak.VerifyNone(t)

	homeDir, _ := pathalg.ParseLocalDir("/home/alice")
	stateDir, _ := pathalg.ParseLocalDir("/home/alice/.xops")
	localID, err := ports.NewLocalIdentityInfo(ports.LocalIdentityInfoSpec{
		LocalUser: "alice",
		HomeDir:   homeDir.String(),
		LocalHost: "workstation.local",
	})
	if err != nil {
		t.Fatalf("NewLocalIdentityInfo: %v", err)
	}
	env := stubEnv{
		vals: map[string]string{"KEY_ROOT": "/opt/corpkeys"},
		id:   localID,
	}

	kpPlain, _ := inventory.ParseKeyPathSpec("~/.ssh/id_plain")
	kpRel, _ := inventory.ParseKeyPathSpec("keys/id_rel")
	kpPubOnly, _ := inventory.ParseKeyPathSpec("~/.ssh/id_sk.pub")
	cpExplicit, _ := inventory.ParseCertPathSpec("~/.ssh/explicit-cert.pub")

	authPlain, _ := inventory.NewAuthPrivateKey(algebraic.NewNonEmpty(kpPlain), algebraic.None[inventory.KeyPassphraseBinding](), []inventory.CertPathSpec{cpExplicit})
	authRel, _ := inventory.NewAuthPrivateKey(algebraic.NewNonEmpty(kpRel, kpPubOnly), algebraic.None[inventory.KeyPassphraseBinding](), nil)
	authAg, _ := inventory.NewAuthAgent(algebraic.None[inventory.AgentSpec]())
	authComp, _ := inventory.NewAuthComposite(algebraic.NewNonEmpty[inventory.AuthMethod](authRel, authAg))

	uDeploy, _ := option.ParseUsername("deploy")
	id1Name, _ := inventory.ParseIdentityID("id-1")
	id2Name, _ := inventory.ParseIdentityID("id-2")
	ident1, _ := inventory.NewIdentity(inventory.IdentitySpec{ID: id1Name, User: uDeploy, Auth: authPlain})
	ident2, _ := inventory.NewIdentity(inventory.IdentitySpec{ID: id2Name, User: uDeploy, Auth: authComp})

	hID, _ := inventory.ParseHostID("h-app")
	ep, _ := netaddr.ParseEndpoint("10.20.0.5:2222")
	hostObj, _ := inventory.NewHost(inventory.HostSpec{ID: hID, Endpoint: ep})

	nodeCertList, err := option.ParsePathListEntries([]string{"~/.ssh/%r-%h-cert.pub"})
	if err != nil {
		t.Fatalf("ParsePathList(nodeCert): %v", err)
	}
	nID, _ := inventory.ParseNodeID("app-1")
	nodeObj, _ := inventory.NewNode(inventory.NodeSpec{
		ID:          nID,
		HostRef:     hID,
		IdentityRef: algebraic.Some(id1Name),
		Origin:      inventory.NewOriginManaged(),
		Options:     option.UnsetOptionLayer().WithCertificateFiles(nodeCertList),
	})

	g, err := inventory.NewGraph(inventory.GraphSpec{
		Hosts:      []inventory.Host{hostObj},
		Identities: []inventory.Identity{ident1, ident2},
		Nodes:      []inventory.Node{nodeObj},
	})
	if err != nil {
		t.Fatalf("NewGraph: %v", err)
	}

	globalKeyList, err := option.ParsePathListEntries([]string{"${KEY_ROOT}/global_ed25519"})
	if err != nil {
		t.Fatalf("ParsePathList(globalKey): %v", err)
	}
	globalOpts := option.UnsetOptionLayer().WithIdentityFiles(globalKeyList)

	allowlist, sshKeys, err := collectMCPAllowedKeyFiles(mcpKeyAllowlistInput{
		Graph:         g,
		GlobalOptions: globalOpts,
		StateDir:      stateDir,
		HomeDir:       homeDir,
		Env:           env,
		Flavor:        pathalg.LocalPathFlavorPOSIX,
	})
	if err != nil {
		t.Fatalf("collectMCPAllowedKeyFiles: %v", err)
	}
	if !allowlist.IsValid() {
		t.Fatal("allowlist 期望有效")
	}
	wantSSHKeys := []string{
		"/home/alice/.ssh/id_plain",
		"/home/alice/.xops/keys/id_rel",
		"/opt/corpkeys/global_ed25519",
	}
	if !slices.Equal(sshKeys, wantSSHKeys) {
		t.Fatalf("sshKeyPaths 失配:\ngot =%v\nwant=%v", sshKeys, wantSSHKeys)
	}
	if allowlist.PrivateKeyCount() != 3 {
		t.Fatalf("PrivateKeyCount 期望 3，实际=%d", allowlist.PrivateKeyCount())
	}
	if allowlist.Len() < 10 {
		t.Fatalf("allowlist 总条目数过少（缺少证书或旁路条目）: len=%d", allowlist.Len())
	}
	for _, k := range sshKeys {
		if strings.HasSuffix(k, ".pub") {
			t.Fatalf("sshKeyPaths 不得包含公钥或证书文件: %q", k)
		}
	}
}
