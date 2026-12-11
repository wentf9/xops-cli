package dial_test

import (
	"context"
	"io"
	"net"
	"path/filepath"
	"testing"
	"time"

	"go.uber.org/goleak"
	"golang.org/x/crypto/ssh"

	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/internal/sshnet/dial"
	"github.com/wentf9/xops-cli/core/osfs"
	"github.com/wentf9/xops-cli/core/ports"
)

func TestVerifiedHook_H1_HostKeyVerifiedAndBatchModePropagated(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	db, keyDir := newRealKnownHostsDB(t)
	cliSigner, plainPEM, _, _ := generateTestEd25519Key(t, "")
	writeScopedFile(t, keyDir, "id_h1", plainPEM)
	keyPath := filepath.Join(keyDir.String(), "id_h1")
	srv, _ := newLoopbackSSHSpec(t)
	srv.authorizedPubs = []ssh.PublicKey{cliSigner.PublicKey()}

	pkAuth := mustPrivateKeyAuth(t, keyPath, "", algebraic.None[inventory.KeyPassphraseBinding]())
	hook := &recordingVerifiedHook{}
	d, err := dial.NewDialer(dial.Config{
		HostTrust: db, ReadFS: osfs.NewOperatorReadFS(), DialContext: srv.dialFunc(), VerifiedHook: hook,
	})
	if err != nil {
		t.Fatalf("NewDialer: %v", err)
	}

	epNo, _ := netaddr.ParseEndpoint("198.51.100.210:22")
	hopNo, digNo := mustHopWithOriginAndLayer(t, option.OriginAdHoc, "adhoc-no", epNo, pkAuth,
		option.UnsetOptionLayer().WithStrictHostKeyChecking(option.StrictHostKeyCheckingNo))
	connNo, err := d.DialHop(ctx, hopNo, digNo, nil)
	if err != nil {
		t.Fatalf("DialHop(no): %v", err)
	}
	_ = connNo.Close()

	epMis, _ := netaddr.ParseEndpoint("198.51.100.211:22")
	_, otherPub := newLoopbackSSHSpec(t)
	if err := db.RecordHostKey(ctx, epMis, otherPub, option.UnsetKnownHostsList()); err != nil {
		t.Fatalf("RecordHostKey(other): %v", err)
	}
	hopMis, digMis := mustHopWithOriginAndLayer(t, option.OriginAdHoc, "adhoc-mis", epMis, pkAuth,
		option.UnsetOptionLayer().WithStrictHostKeyChecking(option.StrictHostKeyCheckingNo))
	connMis, err := d.DialHop(ctx, hopMis, digMis, nil)
	if err != nil {
		t.Fatalf("DialHop(mismatch+no): %v", err)
	}
	_ = connMis.Close()

	epOK, _ := netaddr.ParseEndpoint("198.51.100.212:22")
	hopOK, digOK := mustHopWithOriginAndLayer(t, option.OriginAdHoc, "adhoc-ok", epOK, pkAuth,
		option.UnsetOptionLayer().WithStrictHostKeyChecking(option.StrictHostKeyCheckingAcceptNew).WithBatchMode(true))
	connOK, err := d.DialHop(ctx, hopOK, digOK, nil)
	if err != nil {
		t.Fatalf("DialHop(accept-new+batch): %v", err)
	}
	_ = connOK.Close()

	calls := hook.snapshot()
	if len(calls) != 3 {
		t.Fatalf("期望 3 次回调，实际=%d", len(calls))
	}
	if calls[0].meta.HostKeyVerified || calls[0].meta.BatchMode {
		t.Fatalf("StrictHostKeyChecking=no 期望 HostKeyVerified=false BatchMode=false，实际=%+v", calls[0].meta)
	}
	if calls[1].meta.HostKeyVerified {
		t.Fatalf("HostTrustMismatch 期望 HostKeyVerified=false，实际=%+v", calls[1].meta)
	}
	if !calls[2].meta.HostKeyVerified || !calls[2].meta.BatchMode {
		t.Fatalf("accept-new+BatchMode 期望 HostKeyVerified=true BatchMode=true，实际=%+v", calls[2].meta)
	}
}

type blockingKeepaliveHook struct {
	keepaliveReplied <-chan struct{}
	repliedDuringCB  bool
}

//xops:syncclosure
//xops:borrowed
func (h *blockingKeepaliveHook) OnVerifiedConnection(ctx context.Context, _ ports.VerifiedConnectionMeta, _ *secret.SecretBox) error {
	select {
	case <-h.keepaliveReplied:
		h.repliedDuringCB = true
	case <-ctx.Done():
	case <-time.After(3 * time.Second):
	}
	return nil
}

func TestVerifiedHook_H3_ClientDrainsKeepaliveWhileHookBlocks(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	db, _ := newRealKnownHostsDB(t)
	hostSigner, _, _, hostPubInfo := generateTestEd25519Key(t, "")
	ep, _ := netaddr.ParseEndpoint("198.51.100.215:22")
	if err := db.RecordHostKey(ctx, ep, hostPubInfo, option.UnsetKnownHostsList()); err != nil {
		t.Fatalf("RecordHostKey: %v", err)
	}

	keepaliveReplied := make(chan struct{})
	dialCtx := buildH3KeepaliveDialContext(hostSigner, keepaliveReplied)

	hook := &blockingKeepaliveHook{keepaliveReplied: keepaliveReplied}
	d, err := dial.NewDialer(dial.Config{
		HostTrust: db, Interaction: &sequencedInteractionPort{replies: []string{"h3-pass"}},
		DialContext: dialCtx, VerifiedHook: hook,
	})
	if err != nil {
		t.Fatalf("NewDialer: %v", err)
	}
	hop, dig := mustHopWithOrigin(t, option.OriginAdHoc, "adhoc-h3", ep, inventory.NewAuthPasswordPrompt())
	conn, err := d.DialHop(ctx, hop, dig, nil)
	if err != nil {
		t.Fatalf("DialHop(H3): %v", err)
	}
	_ = conn.Close()
	if !hook.repliedDuringCB {
		t.Fatal("H3 回归：VerifiedHook 阻塞期间客户端必须已启动 ssh.NewClient 泵并应答服务端 keepalive 请求")
	}
}

func buildH3KeepaliveDialContext(hostSigner ssh.Signer, keepaliveReplied chan struct{}) dial.DialContextFunc {
	srvCfg := &ssh.ServerConfig{
		PasswordCallback: func(_ ssh.ConnMetadata, pass []byte) (*ssh.Permissions, error) {
			if string(pass) == "h3-pass" {
				return &ssh.Permissions{}, nil
			}
			return nil, io.EOF
		},
	}
	srvCfg.AddHostKey(hostSigner)
	return func(dCtx context.Context, _, _ string) (net.Conn, error) {
		var lc net.ListenConfig
		ln, err := lc.Listen(dCtx, "tcp", "127.0.0.1:0")
		if err != nil {
			return nil, err
		}
		srvNursery, err := conc.NewNursery(context.Background())
		if err != nil {
			_ = ln.Close()
			return nil, err
		}
		srvDone := make(chan struct{})
		if err := srvNursery.Go(func(context.Context) error {
			defer close(srvDone)
			serveH3KeepaliveConn(ln, srvCfg, keepaliveReplied)
			return nil
		}); err != nil {
			_ = ln.Close()
			_ = srvNursery.Close()
			return nil, err
		}
		var nd net.Dialer
		cConn, err := nd.DialContext(dCtx, "tcp", ln.Addr().String())
		if err != nil {
			_ = ln.Close()
			<-srvDone
			_ = srvNursery.Close()
			return nil, err
		}
		return &pipeWrapConn{Conn: cConn, onClose: func() { <-srvDone; _ = srvNursery.Close() }}, nil
	}
}

func serveH3KeepaliveConn(ln net.Listener, srvCfg *ssh.ServerConfig, keepaliveReplied chan struct{}) {
	defer func() { _ = ln.Close() }()
	sConn, err := ln.Accept()
	_ = ln.Close()
	if err != nil {
		return
	}
	defer func() { _ = sConn.Close() }()
	sshSrv, chans, reqs, err := ssh.NewServerConn(sConn, srvCfg)
	if err != nil {
		return
	}
	defer func() { _ = sshSrv.Close() }()
	_ = conc.RunWait(context.Background(), func(_ context.Context, n *conc.Nursery) error {
		_ = n.Go(func(context.Context) error { ssh.DiscardRequests(reqs); return nil })
		_ = n.Go(func(context.Context) error {
			for ch := range chans {
				_ = ch.Reject(ssh.UnknownChannelType, "none")
			}
			return nil
		})
		_, _, _ = sshSrv.SendRequest("keepalive@openssh.com", true, nil)
		close(keepaliveReplied)
		return nil
	})
}

type pipeWrapConn struct {
	net.Conn
	onClose func()
}

func (c *pipeWrapConn) Close() error {
	err := c.Conn.Close()
	if c.onClose != nil {
		c.onClose()
	}
	return err
}

func TestVerifiedHook_H6_WinningUnencryptedKeyAndGenericAgentDistinguished(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	db, keyDir := newRealKnownHostsDB(t)

	_, plainPEM1, _, _ := generateTestEd25519Key(t, "")
	signer2, plainPEM2, _, pubInfo2 := generateTestEd25519Key(t, "")
	agentSigner, _, _, agentPubInfo := generateTestEd25519Key(t, "")
	writeScopedFile(t, keyDir, "id_wrong", plainPEM1)
	writeScopedFile(t, keyDir, "id_winner", plainPEM2)
	path1 := filepath.Join(keyDir.String(), "id_wrong")
	path2 := filepath.Join(keyDir.String(), "id_winner")

	srvA, hostPubA := newLoopbackSSHSpec(t)
	srvA.authorizedPubs = []ssh.PublicKey{signer2.PublicKey()}
	epA, _ := netaddr.ParseEndpoint("198.51.100.220:22")
	_ = db.RecordHostKey(ctx, epA, hostPubA, option.UnsetKnownHostsList())
	hookA := &recordingVerifiedHook{}
	dA, err := dial.NewDialer(dial.Config{
		HostTrust: db, ReadFS: osfs.NewOperatorReadFS(), DialContext: srvA.dialFunc(), VerifiedHook: hookA,
	})
	if err != nil {
		t.Fatalf("NewDialer(A): %v", err)
	}
	kp1, _ := inventory.ParseKeyPathSpec(path1)
	kp2, _ := inventory.ParseKeyPathSpec(path2)
	pkAuth, _ := inventory.NewAuthPrivateKey(algebraic.NewNonEmpty(kp1, kp2), algebraic.None[inventory.KeyPassphraseBinding](), nil)
	hopA, digA := mustHopWithOrigin(t, option.OriginAdHoc, "adhoc-key2", epA, pkAuth)
	connA, err := dA.DialHop(ctx, hopA, digA, nil)
	if err != nil {
		t.Fatalf("DialHop(A): %v", err)
	}
	_ = connA.Close()
	callsA := hookA.snapshot()
	if len(callsA) != 1 || callsA[0].meta.KeyPath != path2 || !callsA[0].meta.KeyFingerprint.Equal(pubInfo2.Fingerprint()) || callsA[0].hadBox {
		t.Fatalf("场景 A 期望精准记录第 2 把无密私钥 path=%q fp=%q，实际=%+v", path2, pubInfo2.Fingerprint(), callsA)
	}

	srvB, hostPubB := newLoopbackSSHSpec(t)
	srvB.authorizedPubs = []ssh.PublicKey{agentSigner.PublicKey()}
	epB, _ := netaddr.ParseEndpoint("198.51.100.221:22")
	_ = db.RecordHostKey(ctx, epB, hostPubB, option.UnsetKnownHostsList())
	hookB := &recordingVerifiedHook{}
	dB, err := dial.NewDialer(dial.Config{
		HostTrust: db, ReadFS: osfs.NewOperatorReadFS(),
		Agent: &recordingAgentPort{base: &testSignerPort{signer: agentSigner, pub: agentPubInfo}}, DialContext: srvB.dialFunc(), VerifiedHook: hookB,
	})
	if err != nil {
		t.Fatalf("NewDialer(B): %v", err)
	}
	pkWrong, _ := inventory.NewAuthPrivateKey(algebraic.NewNonEmpty(kp1), algebraic.None[inventory.KeyPassphraseBinding](), nil)
	agAuth, _ := inventory.NewAuthAgent(algebraic.None[inventory.AgentSpec]())
	compAuth, _ := inventory.NewAuthComposite(algebraic.NewNonEmpty[inventory.AuthMethod](pkWrong, agAuth))
	hopB, digB := mustHopWithOrigin(t, option.OriginAdHoc, "adhoc-agent", epB, compAuth)
	connB, err := dB.DialHop(ctx, hopB, digB, nil)
	if err != nil {
		t.Fatalf("DialHop(B): %v", err)
	}
	_ = connB.Close()
	callsB := hookB.snapshot()
	if len(callsB) != 1 || callsB[0].meta.KeyPath != "" || !callsB[0].meta.KeyFingerprint.Equal(agentPubInfo.Fingerprint()) {
		t.Fatalf("场景 B 期望通用 Agent 获胜清空 KeyPath 且保留指纹 %q，实际=%+v", agentPubInfo.Fingerprint(), callsB)
	}
}
