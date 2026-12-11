// Package tck 提供面向 core/ports 全部出站端口的可复用测试契约夹具套件。
package tck

import (
	"io"
	"testing"
	"time"

	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/domain/fsm"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/core/ports/tck/internal/tckutil"
)

const (
	TestSecretTokenA = tckutil.TestSecretTokenA
	TestSecretTokenB = tckutil.TestSecretTokenB
	TestFingerprintA = tckutil.TestFingerprintA
	TestFingerprintB = tckutil.TestFingerprintB
)

type DeterministicEntropy = tckutil.DeterministicEntropy

func BaseTime() time.Time { return tckutil.BaseTime() }

func VerifyNoLeaks(t *testing.T) { t.Helper(); tckutil.VerifyNoLeaks(t) }

func NewDeterministicEntropy(seed byte) *DeterministicEntropy {
	return tckutil.NewDeterministicEntropy(seed)
}

func MustEndpoint(t *testing.T, host string, port uint16) netaddr.Endpoint {
	t.Helper()
	return tckutil.MustEndpoint(t, host, port)
}
func MustRef(t *testing.T, store, id string) secret.Ref {
	t.Helper()
	return tckutil.MustRef(t, store, id)
}
func MustFingerprint(t *testing.T, raw string) inventory.KeyFingerprint {
	t.Helper()
	return tckutil.MustFingerprint(t, raw)
}
func MustPublicKey(t *testing.T, fpRaw string, seed byte) ports.PublicKeyInfo {
	t.Helper()
	return tckutil.MustPublicKey(t, fpRaw, seed)
}
func MustGraph(t *testing.T, suffix string) inventory.Graph {
	t.Helper()
	return tckutil.MustGraph(t, suffix)
}
func MustRichGraph(t *testing.T, suffix string) inventory.Graph {
	t.Helper()
	return tckutil.MustRichGraph(t, suffix)
}
func GraphsEqual(a, b inventory.Graph) bool {
	return tckutil.GraphsEqual(a, b)
}
func MustHopAndPlan(t *testing.T) (plan.SealedConnectionPlan, plan.SealedConnectionPlan) {
	t.Helper()
	return tckutil.MustHopAndPlan(t)
}
func MustCommandPlan(t *testing.T, cmd string) execution.CommandPlan {
	t.Helper()
	return tckutil.MustCommandPlan(t, cmd)
}
func MustBinding(t *testing.T, tool, action string) security.OperationBinding {
	t.Helper()
	return tckutil.MustBinding(t, tool, action)
}
func MustApprovalEnvelope(t *testing.T, entropy io.Reader) security.ApprovalEnvelope {
	t.Helper()
	return tckutil.MustApprovalEnvelope(t, entropy)
}
func MustAuditEntry(t *testing.T, procID ports.ProcessInstanceID, traceID security.TraceID, opID security.OperationID, phase ports.AuditPhase, outcome ports.AuditOutcome) ports.AuditEntry {
	t.Helper()
	return tckutil.MustAuditEntry(t, procID, traceID, opID, phase, outcome)
}
func MustV2JournalChain(t *testing.T, transferID security.OperationID) []fsm.TransferJournalRecord {
	t.Helper()
	return tckutil.MustV2JournalChain(t, transferID)
}
func MustV2JournalChainGen(t *testing.T, transferID security.OperationID, gen uint64) []fsm.TransferJournalRecord {
	t.Helper()
	return tckutil.MustV2JournalChainGen(t, transferID, gen)
}

func requireNoErr(t *testing.T, err error, label string) {
	t.Helper()
	tckutil.RequireNoErr(t, err, label)
}
func requireErr(t *testing.T, err error, label string) { t.Helper(); tckutil.RequireErr(t, err, label) }
func requireErrIs(t *testing.T, err, target error, label string) {
	t.Helper()
	tckutil.RequireErrIs(t, err, target, label)
}
func requireTrue(t *testing.T, cond bool, msg string) { t.Helper(); tckutil.RequireTrue(t, cond, msg) }
