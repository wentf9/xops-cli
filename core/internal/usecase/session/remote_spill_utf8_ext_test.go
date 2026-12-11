package session_test

import (
	"bytes"
	"context"
	"io"
	"strings"
	"testing"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/sim"
	ucsess "github.com/wentf9/xops-cli/core/internal/usecase/session"
	"github.com/wentf9/xops-cli/core/ports"
)

func TestSession_RemoteSpill_UTF8ExpansionWindowRedTeam(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	clk := sim.NewSimClock(sim.DefaultBaseTime())
	rfs := sim.NewSimRemoteFS(clk)
	aliceHome := mustP2RemotePath(t, "/home/alice")
	if err := rfs.MkdirAll(ctx, aliceHome, 0o755); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	dialer := &spillTestDialer{rfs: rfs, homeDir: aliceHome}
	rig, cleanup := newP2SessRig(t, p2SessRigOpts{
		profile: gate.PolicyProfileStrictAgent,
		thresh:  security.RiskModerate,
		dialer:  dialer,
	})
	defer cleanup()

	connPlan := mustTestPlan(t, "")
	cmd := mustArgvPlan(t, mustProfile(t, execution.DialectPOSIX, execution.InterpreterSH), "echo", "spill")

	cases := []struct {
		name      string
		payload   []byte
		maxInline uint64
		wantSpill bool
	}{
		{
			name:      "gbk_1600B_expands_to_2400B_gt_2048",
			payload:   bytes.Repeat([]byte{0xD6, 0xD0}, 800),
			maxInline: 2048,
			wantSpill: true,
		},
		{
			name:      "gb18030_0x80_3x_expansion_400B_to_1200B_gt_1024",
			payload:   bytes.Repeat([]byte{0x80}, 400),
			maxInline: 1024,
			wantSpill: true,
		},
		{
			name:      "interleaved_invalid_bytes_1200B_to_2400B_gt_2048",
			payload:   bytes.Repeat([]byte{0xFF, 'a'}, 600),
			maxInline: 2048,
			wantSpill: true,
		},
		{
			name:      "valid_utf8_1600B_le_2048_no_false_spill",
			payload:   bytes.Repeat([]byte("你好世界\n"), 123),
			maxInline: 2048,
			wantSpill: false,
		},
		{
			name:      "tiny_gbk_9B_le_2048_no_false_spill",
			payload:   []byte{0xB0, 0xE6, 0xB1, 0xBE, 0xB2, 0xE2, 0xCA, 0xD4, '\n'},
			maxInline: 2048,
			wantSpill: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			runRemoteSpillExpansionCase(t, ctx, rig, dialer, rfs, connPlan, cmd, tc.name, tc.payload, tc.maxInline, tc.wantSpill)
		})
	}
}

func runRemoteSpillExpansionCase(
	t *testing.T,
	ctx context.Context,
	rig *p2SessRig,
	dialer *spillTestDialer,
	rfs *sim.SimRemoteFS,
	connPlan plan.SealedConnectionPlan,
	cmd execution.CommandPlan,
	name string,
	payload []byte,
	maxInline uint64,
	wantSpill bool,
) {
	t.Helper()
	dialer.stdout = payload
	spec := ucsess.RemoteSpillSpec{Enabled: true, MaxInlineBytes: maxInline}
	res, err := rig.svc.ExecWithSpill(ctx, ucsess.ExecRequest{
		Plan: connPlan, NodeID: "node-spill-utf8", Command: cmd, Approver: newSessApprover(ports.ApprovalDecisionApproved),
	}, spec)
	if err != nil {
		t.Fatalf("ExecWithSpill(%s): %v", name, err)
	}
	if res.Spill.Spilled != wantSpill || res.Spill.SpillError != nil {
		t.Fatalf("ExecWithSpill(%s): got Spilled=%v err=%v, want Spilled=%v", name, res.Spill.Spilled, res.Spill.SpillError, wantSpill)
	}
	if !wantSpill {
		return
	}
	sp, ok := res.Spill.SpillPath.Get()
	if !ok || res.Spill.SpillBytes != uint64(len(payload)) {
		t.Fatalf("ExecWithSpill(%s): SpillPath/SpillBytes 失配: %+v", name, res.Spill)
	}
	verifyRemoteSpillPayload(t, rfs, sp, "/home/alice/.cache/xops-mcp/exec-", payload)
}

func verifyRemoteSpillPayload(t *testing.T, rfs *sim.SimRemoteFS, remotePath pathalg.RemotePath, prefix string, want []byte) {
	t.Helper()
	if !strings.HasPrefix(remotePath.String(), prefix) {
		t.Fatalf("unexpected spill remote path: %s", remotePath)
	}
	lim, err := ports.NewReadLimits(int64(len(want) + 1024))
	if err != nil {
		t.Fatalf("NewReadLimits: %v", err)
	}
	var got []byte
	if err := rfs.WithReadFile(context.Background(), remotePath, lim, func(r io.Reader, _ int64) error {
		var rErr error
		got, rErr = io.ReadAll(r)
		return rErr
	}); err != nil {
		t.Fatalf("read spilled artifact: %v", err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("spilled content mismatch: got %d bytes, want %d", len(got), len(want))
	}
}
