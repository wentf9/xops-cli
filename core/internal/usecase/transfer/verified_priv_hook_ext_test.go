package transfer_test

import (
	"context"
	"errors"
	"sync"
	"testing"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/sim"
	"github.com/wentf9/xops-cli/core/internal/usecase/transfer"
	"github.com/wentf9/xops-cli/core/ports"
)

type spyTransferPrivHook struct {
	mu      sync.Mutex
	want    string
	calls   int
	nodeIDs []string
	methods []ports.PrivilegeMethod
	matched []bool
}

//xops:syncclosure
//xops:borrowed
func (h *spyTransferPrivHook) OnVerifiedPrivilegeSecret(
	_ context.Context,
	nodeID string,
	method ports.PrivilegeMethod,
	_ algebraic.Option[option.Username],
	//xops:borrowed
	secretBox *secret.SecretBox,
) error {
	var ok bool
	_ = secret.WithBytes([]byte(h.want), func(wantBox *secret.SecretBox) error {
		ok = secretBox != nil && secretBox.Equal(wantBox)
		return nil
	})
	h.mu.Lock()
	h.calls++
	h.nodeIDs = append(h.nodeIDs, nodeID)
	h.methods = append(h.methods, method)
	h.matched = append(h.matched, ok)
	h.mu.Unlock()
	return errors.New("non-fatal hook err")
}

func TestTransferService_VerifiedPrivilegeHookAndMCPSandboxStrip(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	rig := newSessTestRig(t, gate.PolicyProfileDirectOperator, []byte("xfr-sudo-pw"))
	defer rig.close()

	dirPath, _ := pathalg.ParseRemotePath("/etc")
	_ = rig.rfs.MkdirAll(ctx, dirPath, 0o755)
	ui := sim.NewSimInteractionPort(true)
	hook := &spyTransferPrivHook{want: "xfr-sudo-pw"}
	svc, err := transfer.NewService(transfer.ServiceConfig{
		Gate: rig.gate, Pool: rig.pool, Clock: rig.clk, Entropy: rig.rng.Fork(), SystemBus: rig.bus,
		PrivilegedRemoteFS:    rig.privRFS,
		Interaction:           ui,
		VerifiedPrivilegeHook: hook,
	})
	requireNoErr(t, err, "NewService")

	sudoPol, _ := inventory.NewPrivilegePolicy(inventory.PrivilegePolicySpec{Method: inventory.PrivilegePolicySudo})
	privOpts := transfer.PrivilegeOptions{Policy: algebraic.Some(sudoPol)}
	hop, _ := rig.plan.Target()
	base := transfer.CallBase{Plan: rig.plan, NodeID: hop.NodeID(), Privilege: privOpts}

	ui.SetReplies("", []byte("wrong-pw"))
	if _, err := svc.Stat(ctx, transfer.StatRequest{CallBase: base, Path: dirPath}); !errors.Is(err, ports.ErrAuthFailed) {
		t.Fatalf("错误口令 Stat 期望 ErrAuthFailed，实际=%v", err)
	}
	if hook.calls != 0 {
		t.Fatalf("口令被拒不应触发 hook: calls=%d", hook.calls)
	}

	ui.SetReplies("", []byte("xfr-sudo-pw"))
	if _, err := svc.Stat(ctx, transfer.StatRequest{CallBase: base, Path: dirPath}); err != nil {
		t.Fatalf("提权 Stat: %v", err)
	}
	if hook.calls != 1 || !hook.matched[0] || hook.methods[0] != ports.PrivilegeMethodSudo {
		t.Fatalf("提权 Stat 期望触发 1 次匹配回调: calls=%d matched=%v methods=%v", hook.calls, hook.matched, hook.methods)
	}

	ui.SetReplies("", []byte("xfr-sudo-pw"))
	lease, err := svc.OpenSFTPSession(ctx, transfer.OpenSFTPSessionRequest{CallBase: base, ExplicitCLI: true})
	if err != nil {
		t.Fatalf("OpenSFTPSession: %v", err)
	}
	defer func() { _ = svc.CloseSFTPSession(ctx, lease.Handle()) }()
	if hook.calls != 2 || !hook.matched[1] || hook.nodeIDs[1] != hop.NodeID() {
		t.Fatalf("OpenSFTPSession 期望触发第 2 次匹配回调: calls=%d matched=%v nodes=%v", hook.calls, hook.matched, hook.nodeIDs)
	}

	mcpSvc := svc.WithoutOperatorReadFS()
	if _, err := mcpSvc.Stat(ctx, transfer.StatRequest{CallBase: base, Path: dirPath}); err == nil {
		t.Fatal("MCP 沙箱视图缺少交互口令与 Vault 时提权 Stat 必须失败关闭")
	}
	if hook.calls != 2 {
		t.Fatalf("MCP 沙箱视图绝不可触发 VerifiedPrivilegeHook: calls=%d", hook.calls)
	}
}
