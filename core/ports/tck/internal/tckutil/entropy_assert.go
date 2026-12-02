// Package tckutil 提供 core/ports/tck 使用的无环内部测试夹具构造、确定性熵源与通用断言辅助。
// 本包严禁反向导入 core/ports/tck，仅依赖 core/domain/**、core/ports、core/conc 与测试基础库。
package tckutil

import (
	"errors"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/ports"
	"go.uber.org/goleak"
)

const (
	// TestSecretTokenA 与 TestSecretTokenB 供 SecretVault 与 InteractionPort TCK 套件构造受管 SecretBox。
	TestSecretTokenA = "tck-secret-payload-alpha-v2"
	TestSecretTokenB = "tck-secret-payload-beta-v2"
	// TestFingerprintA 与 TestFingerprintB 为合法的 43 字符无填充 Base64 SHA-256 主机密钥指纹。
	TestFingerprintA = "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	TestFingerprintB = "SHA256:BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBA"
)

// BaseTime 返回 TCK 确定性基准 UTC 时间（纯函数避免包级可变 var，满足 xopsvet/noimplicit）。
func BaseTime() time.Time {
	return time.Date(2026, time.May, 1, 12, 0, 0, 0, time.UTC)
}

// VerifyNoLeaks 使用 go.uber.org/goleak 校验当前测试未残留后台协程。
func VerifyNoLeaks(t *testing.T) {
	t.Helper()
	goleak.VerifyNone(t)
}

// DeterministicEntropy 提供并发安全的确定性递增字节流，用于 TCK 测试中零隐式随机源地生成 ID 与 Nonce。
type DeterministicEntropy struct {
	mu   sync.Mutex
	next byte
}

// NewDeterministicEntropy 返回从给定非零种子字节开始的确定性熵源读取器。
func NewDeterministicEntropy(seed byte) *DeterministicEntropy {
	if seed == 0 {
		seed = 1
	}
	return &DeterministicEntropy{next: seed}
}

// Read 以互斥锁保护按确定性步进序列填充 p，永不返回全零 16 字节块；对 nil 接收者失败关闭。
func (e *DeterministicEntropy) Read(p []byte) (int, error) {
	if e == nil {
		return 0, ports.ErrInvalidArgument
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	for i := range p {
		e.next++
		if e.next == 0 {
			e.next = 1
		}
		p[i] = e.next
	}
	return len(p), nil
}

// RequireNoErr 断言 err 为 nil，否则终止当前测试。
func RequireNoErr(t *testing.T, err error, label string) {
	t.Helper()
	if err != nil {
		t.Fatalf("%s 返回非预期错误: %v", label, err)
	}
}

// RequireErr 断言 err 非 nil，否则终止当前测试。
func RequireErr(t *testing.T, err error, label string) {
	t.Helper()
	if err == nil {
		t.Fatalf("%s 期望返回错误，但得到 nil", label)
	}
}

// RequireErrIs 断言 err 通过 errors.Is 匹配 target，否则终止当前测试。
func RequireErrIs(t *testing.T, err, target error, label string) {
	t.Helper()
	if !errors.Is(err, target) {
		t.Fatalf("%s 期望错误匹配 %v，实际得到 %v", label, target, err)
	}
}

// RequireTrue 断言条件 cond 为 true，否则以 msg 终止当前测试。
func RequireTrue(t *testing.T, cond bool, msg string) {
	t.Helper()
	if !cond {
		t.Fatal(msg)
	}
}

func optEqualFunc[T any](a, b algebraic.Option[T], eq func(T, T) bool) bool {
	va, okA := a.Get()
	vb, okB := b.Get()
	return okA == okB && (!okA || eq(va, vb))
}

func hostEqualStrict(a, b inventory.Host) bool {
	return a.Equal(b) && optEqualFunc(a.SyncSource(), b.SyncSource(), inventory.SyncSource.Equal)
}

func identityEqualStrict(a, b inventory.Identity) bool {
	return a.Equal(b) && optEqualFunc(a.SyncSource(), b.SyncSource(), inventory.SyncSource.Equal)
}

func nodeEqualStrict(a, b inventory.Node) bool {
	return a.Equal(b) &&
		optEqualFunc(a.IdentityRef(), b.IdentityRef(), inventory.IdentityID.Equal) &&
		slices.EqualFunc(a.Profiles(), b.Profiles(), inventory.ProfileID.Equal) &&
		optEqualFunc(a.SyncSource(), b.SyncSource(), inventory.SyncSource.Equal)
}

// GraphsEqual 逐项比较两份资产图的主机、身份、复用模板、默认兜底身份与节点集合是否完全等价，
// 显式守卫 Graph.Profiles、Graph.DefaultIdentity、Node.Profiles、Node.IdentityRef 与 Host/Identity/Node 各自的 SyncSource 不被静默擦除。
func GraphsEqual(a, b inventory.Graph) bool {
	return a.IsValid() && b.IsValid() &&
		slices.EqualFunc(a.Hosts(), b.Hosts(), hostEqualStrict) &&
		slices.EqualFunc(a.Identities(), b.Identities(), identityEqualStrict) &&
		slices.EqualFunc(a.Profiles(), b.Profiles(), inventory.Profile.Equal) &&
		optEqualFunc(a.DefaultIdentity(), b.DefaultIdentity(), inventory.IdentityID.Equal) &&
		slices.EqualFunc(a.Nodes(), b.Nodes(), nodeEqualStrict)
}
