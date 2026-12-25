package simports_test

import (
	"context"
	"errors"
	"testing"

	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/internal/sim/simports"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/core/ports/tck"
)

func TestSimHostTrust_RevokedKeyExcludedFromExpectedAlgosAndRecord(t *testing.T) {
	ctx := context.Background()
	trust := simports.NewHostTrust()
	ep := tck.MustEndpoint(t, "sim-rot.example.test", 22)
	k1 := tck.MustPublicKey(t, tck.TestFingerprintA, 0x11)
	k2 := tck.MustPublicKey(t, tck.TestFingerprintB, 0x22)

	if err := trust.RecordHostKey(ctx, ep, k1, option.UnsetKnownHostsList()); err != nil {
		t.Fatalf("RecordHostKey(k1): %v", err)
	}
	trust.RevokeKey(k1.Fingerprint())

	req1, _ := ports.NewHostTrustRequest(ports.HostTrustRequestSpec{
		Endpoint: ep, Presented: k1, Mode: option.StrictHostKeyCheckingYes,
	})
	if chk1, err := trust.VerifyHostKey(ctx, req1); err != nil || chk1.Status() != ports.HostTrustRevoked {
		t.Fatalf("revoked k1 expected HostTrustRevoked, got status=%s err=%v", chk1.Status(), err)
	}

	req2, _ := ports.NewHostTrustRequest(ports.HostTrustRequestSpec{
		Endpoint: ep, Presented: k2, Mode: option.StrictHostKeyCheckingYes,
	})
	chk2, err := trust.VerifyHostKey(ctx, req2)
	if err != nil || chk2.Status() != ports.HostTrustUnknown || len(chk2.ExpectedFingerprints()) != 0 {
		t.Fatalf("rotated k2 after k1 revoked expected Unknown + empty ExpectedFingerprints, got status=%s expected=%v err=%v",
			chk2.Status(), chk2.ExpectedFingerprints(), err)
	}

	algos, err := trust.PreferredAlgorithms(ctx, ep, option.UnsetKnownHostsList())
	if err != nil || len(algos) != 0 {
		t.Fatalf("PreferredAlgorithms must exclude revoked k1, got %v err=%v", algos, err)
	}

	if rErr := trust.RecordHostKey(ctx, ep, k1, option.UnsetKnownHostsList()); !errors.Is(rErr, ports.ErrHostKeyRevoked) {
		t.Fatalf("RecordHostKey on revoked k1 expected ErrHostKeyRevoked, got %v", rErr)
	}
}
