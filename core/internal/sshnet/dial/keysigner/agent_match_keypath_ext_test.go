package keysigner_test

import (
	"context"
	"encoding/pem"
	"io"
	"net"
	"testing"
	"time"

	"go.uber.org/goleak"
	"golang.org/x/crypto/ssh"

	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/internal/sshnet/dial/keysigner"
	"github.com/wentf9/xops-cli/core/osfs"
	"github.com/wentf9/xops-cli/core/ports"
)

type recordingKeyObserver struct {
	paths []string
	fps   []inventory.KeyFingerprint
}

func (o *recordingKeyObserver) RecordSignedKeyPath(keyPath string, fp inventory.KeyFingerprint) {
	o.paths = append(o.paths, keyPath)
	o.fps = append(o.fps, fp)
}

func TestBuildUnifiedPubkeySteps_EncryptedUnboundKeyAgentMatchRecordsKeyPath(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	priv, agentSigner := mustGenEd25519Signer(t, "m7-enc")
	encBlock, err := ssh.MarshalPrivateKeyWithPassphrase(priv, "", []byte("agent-loaded-pass"))
	if err != nil {
		t.Fatalf("MarshalPrivateKeyWithPassphrase: %v", err)
	}
	dir, err := pathalg.ParseLocalDir(t.TempDir())
	if err != nil {
		t.Fatalf("ParseLocalDir: %v", err)
	}
	rootFS := osfs.NewScopedRootFS()
	dest, _ := pathalg.ParseLocalRootedDest("id_m7_enc")
	if err := rootFS.WithRoot(dir, func(root ports.RootHandle) error {
		return root.AtomicReplace(dest, 0o600, func(w io.Writer) error {
			_, wErr := w.Write(pem.EncodeToMemory(encBlock))
			return wErr
		})
	}); err != nil {
		t.Fatalf("写入加密私钥失败: %v", err)
	}
	rawPath := dir.String() + "/id_m7_enc"
	kp, err := inventory.ParseKeyPathSpec(rawPath)
	if err != nil {
		t.Fatalf("ParseKeyPathSpec: %v", err)
	}
	pkAuth, err := inventory.NewAuthPrivateKey(algebraic.NewNonEmpty(kp), algebraic.None[inventory.KeyPassphraseBinding](), nil)
	if err != nil {
		t.Fatalf("NewAuthPrivateKey: %v", err)
	}

	fp := keysigner.FingerprintOfSSHKey(agentSigner.PublicKey())
	obs := &recordingKeyObserver{}
	steps, err := keysigner.BuildUnifiedPubkeySteps(keysigner.UnifiedPubkeyInput{
		Ctx:            ctx,
		ReadFS:         osfs.NewOperatorReadFS(),
		Env:            &staticEnvStub{home: dir.String()},
		IdentitiesOnly: true,
		PrivKeys:       []*inventory.AuthPrivateKey{pkAuth},
		AgentEntries: []keysigner.AgentKeyEntry{{
			Pub:    agentSigner.PublicKey(),
			FP:     fp,
			BaseFP: fp,
			Signer: agentSigner,
		}},
		KeyObserver: obs,
	})
	if err != nil || len(steps) != 1 {
		t.Fatalf("BuildUnifiedPubkeySteps 期望 1 个代理匹配步骤: len=%d err=%v", len(steps), err)
	}
	signViaLoopbackSSH(t, steps[0].Method, agentSigner.PublicKey())
	if len(obs.paths) != 1 || obs.paths[0] != rawPath || !obs.fps[0].Equal(fp) {
		t.Fatalf("M7 回归：KeyObserver 期望记录 (%q, %s)，实际 paths=%v fps=%v", rawPath, fp, obs.paths, obs.fps)
	}
}

func signViaLoopbackSSH(t *testing.T, authMethod ssh.AuthMethod, wantPub ssh.PublicKey) {
	t.Helper()
	_, hostSigner := mustGenEd25519Signer(t, "m7-host")
	var lc net.ListenConfig
	ln, err := lc.Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	defer func() { _ = ln.Close() }()

	srvCfg := buildPubKeyAcceptServerConfig(hostSigner, wantPub)
	if err := conc.RunWait(context.Background(), func(_ context.Context, n *conc.Nursery) error {
		if gErr := n.Go(func(context.Context) error {
			serveOneSSHConn(ln, srvCfg)
			return nil
		}); gErr != nil {
			return gErr
		}
		return dialOneSSHConn(ln.Addr().String(), authMethod, hostSigner.PublicKey())
	}); err != nil {
		t.Fatalf("SSH 客户端握手失败: %v", err)
	}
}

func buildPubKeyAcceptServerConfig(hostSigner ssh.Signer, wantPub ssh.PublicKey) *ssh.ServerConfig {
	srvCfg := &ssh.ServerConfig{
		PublicKeyCallback: func(_ ssh.ConnMetadata, pub ssh.PublicKey) (*ssh.Permissions, error) {
			if ssh.FingerprintSHA256(pub) == ssh.FingerprintSHA256(wantPub) {
				return &ssh.Permissions{}, nil
			}
			return nil, ports.ErrAuthFailed
		},
	}
	srvCfg.AddHostKey(hostSigner)
	return srvCfg
}

func serveOneSSHConn(ln net.Listener, srvCfg *ssh.ServerConfig) {
	sConn, aErr := ln.Accept()
	if aErr != nil {
		return
	}
	defer func() { _ = sConn.Close() }()
	_ = sConn.SetDeadline(time.Now().Add(5 * time.Second))
	if sc, _, _, sErr := ssh.NewServerConn(sConn, srvCfg); sErr == nil {
		_ = sc.Close()
	}
}

func dialOneSSHConn(addr string, authMethod ssh.AuthMethod, hostPub ssh.PublicKey) error {
	var d net.Dialer
	cConn, err := d.DialContext(context.Background(), "tcp", addr)
	if err != nil {
		return err
	}
	defer func() { _ = cConn.Close() }()
	_ = cConn.SetDeadline(time.Now().Add(5 * time.Second))
	cliCfg := &ssh.ClientConfig{
		User:            "ops",
		Auth:            []ssh.AuthMethod{authMethod},
		HostKeyCallback: ssh.FixedHostKey(hostPub),
	}
	cc, _, _, err := ssh.NewClientConn(cConn, addr, cliCfg)
	if err != nil {
		return err
	}
	_ = cc.Close()
	return nil
}
