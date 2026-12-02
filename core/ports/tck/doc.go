// Package tck 提供面向 core/ports 全部出站端口的可复用测试契约夹具套件（Test Compatibility Kit，ADR-002 / Plan P2-T1）。
//
// 本包仅允许被测试代码导入（0 生产可达，由 xopsvet/archbound 在编译期强制），可供以下适配层直接复用：
//   - core/osfs（ScopedRootFS / OperatorReadFS / 旁路锁与崩溃清理契约）
//   - core/internal/sim（全部端口的确定性仿真适配器）
//   - internal/host/{store,vault,sys,audit}（本机真实宿主适配器）
//   - core/internal/sshnet/{dial,priv,mux,sftp}（真实 SSH / SFTP 传输适配器）
//
// 关键工程与静态分析不变量：
//   - 并发契约测试统一通过 core/conc.RunWait / RunScoped 驱动并搭配 go.uber.org/goleak 验证零协程泄漏（0 裸 go）；
//   - SecretVault 与 InteractionPort 套件严禁消费明文（零 box.Use 调用、零 fmt/testing 格式化 SecretBox），
//     且每次 secret.WithBytes 调用均严格内嵌于单个 t.Run 回调内部，避免借用 *secret.SecretBox 跨越非 syncclosure 闭包边界；
//   - 全包零行内 nolint 豁免、0 path/filepath 依赖；无状态确定性夹具与通用断言下沉至 internal/tckutil；
//   - 交互终端/操作员交互套件实现下沉至 internal/tckinteract，拨号/传输/多路复用套件实现下沉至 internal/tcktransport，
//     本包以类型别名与一行式委托保持全部导出符号 100% 不变（外部调用方须继续导入精确的 core/ports/tck）。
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
	// TestSecretTokenA 与 TestSecretTokenB 供 SecretVault 与 InteractionPort TCK 套件构造受管 SecretBox。
	TestSecretTokenA = tckutil.TestSecretTokenA
	TestSecretTokenB = tckutil.TestSecretTokenB
	// TestFingerprintA 与 TestFingerprintB 为合法的 43 字符无填充 Base64 SHA-256 主机密钥指纹。
	TestFingerprintA = tckutil.TestFingerprintA
	TestFingerprintB = tckutil.TestFingerprintB
)

// DeterministicEntropy 提供并发安全的确定性递增字节流，用于 TCK 测试中零隐式随机源地生成 ID 与 Nonce。
type DeterministicEntropy = tckutil.DeterministicEntropy

// BaseTime 返回 TCK 确定性基准 UTC 时间。
func BaseTime() time.Time { return tckutil.BaseTime() }

// VerifyNoLeaks 使用 go.uber.org/goleak 校验当前测试未残留后台协程。
func VerifyNoLeaks(t *testing.T) { t.Helper(); tckutil.VerifyNoLeaks(t) }

// NewDeterministicEntropy 返回从给定非零种子字节开始的确定性熵源读取器。
func NewDeterministicEntropy(seed byte) *DeterministicEntropy {
	return tckutil.NewDeterministicEntropy(seed)
}

// 以下导出函数全部一行式委托至 internal/tckutil，保持全仓 tck.* 公开测试夹具 API 100% 兼容。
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
