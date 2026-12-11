package toolutil_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime/protocol"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime/tools/internal/toolutil"
	uctrans "github.com/wentf9/xops-cli/core/internal/usecase/transfer"
	"github.com/wentf9/xops-cli/core/ports"
)

type mcpOverwriteCase struct {
	name              string
	overwrite         bool
	noClobber         bool
	hasExpectedAnchor bool
	wantPolicy        uctrans.OverwritePolicy
	wantNoClobber     bool
	wantErr           bool
}

func TestResolveMCPOverwritePolicy(t *testing.T) {
	cases := []mcpOverwriteCase{
		{"default_fail_closed", false, false, false, uctrans.OverwriteNoClobber, true, false},
		{"explicit_no_clobber", false, true, false, uctrans.OverwriteNoClobber, true, false},
		{"explicit_overwrite", true, false, false, uctrans.OverwriteForce, false, false},
		{"explicit_overwrite_with_anchor", true, false, true, uctrans.OverwriteForce, false, false},
		{"cas_expected_anchor_only", false, false, true, uctrans.OverwriteUnset, false, false},
		{"conflict_overwrite_and_no_clobber", true, true, false, uctrans.OverwriteNoClobber, true, true},
		{"conflict_no_clobber_and_anchor", false, true, true, uctrans.OverwriteNoClobber, true, true},
		{"conflict_all_three", true, true, true, uctrans.OverwriteNoClobber, true, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assertMCPOverwriteCase(t, tc)
		})
	}
}

func assertMCPOverwriteCase(t *testing.T, tc mcpOverwriteCase) {
	t.Helper()
	pol, nc, err := toolutil.ResolveMCPOverwritePolicy(tc.overwrite, tc.noClobber, tc.hasExpectedAnchor)
	if tc.wantErr {
		if !errors.Is(err, protocol.ErrInvalidParams) || !strings.Contains(err.Error(), "mutually exclusive") {
			t.Fatalf("期望 ErrInvalidParams+mutually exclusive，实际=%v", err)
		}
		return
	}
	if err != nil {
		t.Fatalf("未期望错误: %v", err)
	}
	if pol != tc.wantPolicy || nc != tc.wantNoClobber {
		t.Fatalf("got=(%v, %v), want=(%v, %v)", pol, nc, tc.wantPolicy, tc.wantNoClobber)
	}
}

func TestBuildSandboxTransferRequests_RejectsExpectedAnchor(t *testing.T) {
	root, err := pathalg.ParseLocalDir("/sandbox/transfers")
	if err != nil {
		t.Fatalf("ParseLocalDir: %v", err)
	}
	anc, err := ports.NewRemoteFileAnchor(ports.RemoteFileRegular, true, 1, 2)
	if err != nil {
		t.Fatalf("NewRemoteFileAnchor: %v", err)
	}
	rootOpt := algebraic.Some(root)
	baseArgs := toolutil.TransferArgs{
		RemotePath:     "/srv/app.bin",
		LocalDest:      "app.bin",
		ExpectedAnchor: algebraic.Some(anc),
	}
	for _, tc := range []struct {
		name      string
		overwrite bool
		noClobber bool
	}{
		{"anchor_only", false, false},
		{"anchor_with_overwrite", true, false},
		{"anchor_with_no_clobber", false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			args := baseArgs
			args.Overwrite = tc.overwrite
			args.NoClobber = tc.noClobber
			if _, err := toolutil.BuildSandboxUploadRequest(rootOpt, uctrans.CallBase{}, args); !errors.Is(err, protocol.ErrInvalidParams) || !strings.Contains(err.Error(), "not supported") {
				t.Fatalf("BuildSandboxUploadRequest(%s) = %v, want ErrInvalidParams+not supported", tc.name, err)
			}
			if _, err := toolutil.BuildSandboxDownloadRequest(rootOpt, uctrans.CallBase{}, args); !errors.Is(err, protocol.ErrInvalidParams) || !strings.Contains(err.Error(), "not supported") {
				t.Fatalf("BuildSandboxDownloadRequest(%s) = %v, want ErrInvalidParams+not supported", tc.name, err)
			}
		})
	}
}
