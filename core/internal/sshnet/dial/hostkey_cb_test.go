package dial

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"net"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/core/ports/tck"
)

type rekeyCtxSpyTrust struct {
	calls       int
	ctxErrs     []error
	hadDeadline []bool
}

func (*rekeyCtxSpyTrust) PreferredAlgorithms(context.Context, netaddr.Endpoint, option.KnownHostsList) ([]string, error) {
	return nil, nil
}

func (s *rekeyCtxSpyTrust) VerifyHostKey(ctx context.Context, req ports.HostTrustRequest) (ports.HostTrustCheck, error) {
	_, hasDL := ctx.Deadline()
	s.calls++
	s.ctxErrs = append(s.ctxErrs, ctx.Err())
	s.hadDeadline = append(s.hadDeadline, hasDL)
	return ports.NewHostTrustCheck(ports.HostTrustCheckSpec{
		Endpoint:  req.Endpoint(),
		Presented: req.Presented(),
		Status:    ports.HostTrustTrusted,
	})
}

func (*rekeyCtxSpyTrust) RecordHostKey(context.Context, netaddr.Endpoint, ports.PublicKeyInfo, option.KnownHostsList) error {
	return nil
}

func genTestSSHPub(t *testing.T) ssh.PublicKey {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	sshPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatalf("NewPublicKey: %v", err)
	}
	return sshPub
}

func TestHostKeyCallback_RekeyUsesFreshBoundedContextAndRejectsSwap(t *testing.T) {
	ep := tck.MustEndpoint(t, "rekey-cb.example.test", 22)
	user, err := option.ParseUsername("ops")
	if err != nil {
		t.Fatalf("ParseUsername: %v", err)
	}
	auth, err := inventory.NewAuthAgent(algebraic.None[inventory.AgentSpec]())
	if err != nil {
		t.Fatalf("NewAuthAgent: %v", err)
	}
	unset := option.UnsetOptionLayer()
	eff, err := option.ResolveEffectivePolicy(option.OriginManaged, ep, unset, unset, unset, unset)
	if err != nil {
		t.Fatalf("ResolveEffectivePolicy: %v", err)
	}
	hop, err := plan.NewHopSpecFromAuth(0, "test-node", user, auth, eff)
	if err != nil {
		t.Fatalf("NewHopSpecFromAuth: %v", err)
	}

	spy := &rekeyCtxSpyTrust{}
	d, err := NewDialer(Config{HostTrust: spy})
	if err != nil {
		t.Fatalf("NewDialer: %v", err)
	}

	hsCtx, cancelHS := context.WithCancel(context.Background())
	cb, markDone, isVerified := d.buildHostKeyCallback(hsCtx, hop, nil)
	key1 := genTestSSHPub(t)
	key2 := genTestSSHPub(t)
	addr := &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 22}

	if err := cb("rekey-cb.example.test:22", addr, key1); err != nil {
		t.Fatalf("initial hostKeyCallback: %v", err)
	}
	if !isVerified() {
		t.Fatal("initial hostKeyCallback must mark verified")
	}
	markDone()
	cancelHS()

	if err := cb("rekey-cb.example.test:22", addr, key1); err != nil {
		t.Fatalf("rekey hostKeyCallback with same key after hsCtx cancel failed: %v", err)
	}
	if spy.calls != 2 || spy.ctxErrs[1] != nil || !spy.hadDeadline[1] {
		t.Fatalf("rekey VerifyHostKey must use fresh bounded context: calls=%d errs=%v hadDL=%v", spy.calls, spy.ctxErrs, spy.hadDeadline)
	}
	if err := cb("rekey-cb.example.test:22", addr, key2); !errors.Is(err, ports.ErrHostKeyMismatch) {
		t.Fatalf("rekey hostKeyCallback with swapped key expected ErrHostKeyMismatch, got %v", err)
	}
}
