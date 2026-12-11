package transfer_test

import (
	"context"
	"errors"
	"strings"
	"testing"

	"go.uber.org/goleak"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/internal/usecase/transfer"
	"github.com/wentf9/xops-cli/core/ports"
)

func TestTransfer_RelayErrorContextIdentifiesSourceDestAndMissingParent(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	rig, cleanup := newP2XfrRig(t, p2XfrRigOpts{omitScoped: true, omitOpRead: true})
	defer cleanup()

	srcRFS := rig.dialer.rfsForHost("198.51.100.31")
	dstRFS := rig.dialer.rfsForHost("198.51.100.32")
	srcPlan := mustTestPlanForNode(t, "ubuntu", "198.51.100.31")
	dstPlan := mustTestPlanForNode(t, "bsd", "198.51.100.32")

	mustWriteRemote(t, srcRFS, "/tmp/present.txt", []byte("hello"))
	requireNoErr(t, dstRFS.MkdirAll(ctx, mustRemotePath(t, "/existing"), 0o755), "MkdirAll /existing")
	mustWriteRemote(t, dstRFS, "/existing/taken.txt", []byte("old"))

	_, err := rig.svc.RelayRemoteTransfer(ctx, transfer.RelayRemoteTransferRequest{
		SrcPlan: srcPlan, SrcNodeID: "ubuntu", SrcPath: mustRemotePath(t, "/tmp/missing.txt"),
		DstPlan: dstPlan, DstNodeID: "bsd", DstPath: mustRemotePath(t, "/existing/out.txt"),
	})
	if !errors.Is(err, ports.ErrNotFound) {
		t.Fatalf("missing source expected ports.ErrNotFound, got: %v", err)
	}
	if !domi18n.HasErrorID(err, domi18n.KeyUCTransferRelaySourceFailed) {
		t.Fatalf("missing source expected KeyUCTransferRelaySourceFailed, got: %v", err)
	}
	if !strings.Contains(err.Error(), "source ubuntu:/tmp/missing.txt") {
		t.Fatalf("missing source error lacks side context: %v", err)
	}

	_, err = rig.svc.RelayRemoteTransfer(ctx, transfer.RelayRemoteTransferRequest{
		SrcPlan: srcPlan, SrcNodeID: "ubuntu", SrcPath: mustRemotePath(t, "/tmp/present.txt"),
		DstPlan: dstPlan, DstNodeID: "bsd", DstPath: mustRemotePath(t, "/no/such/dir/out.txt"),
	})
	if !errors.Is(err, ports.ErrNotFound) {
		t.Fatalf("missing dst parent expected ports.ErrNotFound, got: %v", err)
	}
	if !domi18n.HasErrorID(err, domi18n.KeyUCTransferRelayDestParentMissing) {
		t.Fatalf("missing dst parent expected KeyUCTransferRelayDestParentMissing, got: %v", err)
	}
	if !strings.Contains(err.Error(), "destination bsd:/no/such/dir/out.txt") || !strings.Contains(err.Error(), "/no/such/dir") {
		t.Fatalf("missing dst parent error lacks context: %v", err)
	}

	_, err = rig.svc.RelayRemoteTransfer(ctx, transfer.RelayRemoteTransferRequest{
		SrcPlan: srcPlan, SrcNodeID: "ubuntu", SrcPath: mustRemotePath(t, "/tmp/present.txt"),
		DstPlan: dstPlan, DstNodeID: "bsd", DstPath: mustRemotePath(t, "/existing/taken.txt"),
		NoClobber: true,
	})
	if !errors.Is(err, ports.ErrAlreadyExists) {
		t.Fatalf("no-clobber conflict expected ports.ErrAlreadyExists, got: %v", err)
	}
	if !domi18n.HasErrorID(err, domi18n.KeyUCTransferRelayDestFailed) {
		t.Fatalf("no-clobber conflict expected KeyUCTransferRelayDestFailed, got: %v", err)
	}
	if !strings.Contains(err.Error(), "destination bsd:/existing/taken.txt") {
		t.Fatalf("dst error lacks side context: %v", err)
	}
}
