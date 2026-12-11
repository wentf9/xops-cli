package tck

import (
	"testing"

	"github.com/wentf9/xops-cli/core/ports/tck/internal/tcktransport"
)

type DialerFixture = tcktransport.DialerFixture

type MuxSocketFixture = tcktransport.MuxSocketFixture

type MuxPolicyParityFixture = tcktransport.MuxPolicyParityFixture

func RunDialerSuite(t *testing.T, fx DialerFixture) {
	t.Helper()
	tcktransport.RunDialerSuite(t, fx)
}

func RunMuxSocketSuite(t *testing.T, fx MuxSocketFixture) {
	t.Helper()
	tcktransport.RunMuxSocketSuite(t, fx)
}

func RunMuxPolicyParitySuite(t *testing.T, fx MuxPolicyParityFixture) {
	t.Helper()
	tcktransport.RunMuxPolicyParitySuite(t, fx)
}
