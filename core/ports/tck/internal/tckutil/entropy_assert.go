// Package tckutil 提供 TCK 共享的无环测试夹具构造、确定性熵源与断言辅助。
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
	TestSecretTokenA = "tck-secret-payload-alpha-v2"
	TestSecretTokenB = "tck-secret-payload-beta-v2"
	TestFingerprintA = "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	TestFingerprintB = "SHA256:BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBA"
)

func BaseTime() time.Time {
	return time.Date(2026, time.May, 1, 12, 0, 0, 0, time.UTC)
}

func VerifyNoLeaks(t *testing.T) {
	t.Helper()
	goleak.VerifyNone(t)
}

type DeterministicEntropy struct {
	mu   sync.Mutex
	next byte
}

func NewDeterministicEntropy(seed byte) *DeterministicEntropy {
	if seed == 0 {
		seed = 1
	}
	return &DeterministicEntropy{next: seed}
}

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

func RequireNoErr(t *testing.T, err error, label string) {
	t.Helper()
	if err != nil {
		t.Fatalf("%s 返回非预期错误: %v", label, err)
	}
}

func RequireErr(t *testing.T, err error, label string) {
	t.Helper()
	if err == nil {
		t.Fatalf("%s 期望返回错误，但得到 nil", label)
	}
}

func RequireErrIs(t *testing.T, err, target error, label string) {
	t.Helper()
	if !errors.Is(err, target) {
		t.Fatalf("%s 期望错误匹配 %v，实际得到 %v", label, target, err)
	}
}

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

func GraphsEqual(a, b inventory.Graph) bool {
	return a.IsValid() && b.IsValid() &&
		slices.EqualFunc(a.Hosts(), b.Hosts(), hostEqualStrict) &&
		slices.EqualFunc(a.Identities(), b.Identities(), identityEqualStrict) &&
		slices.EqualFunc(a.Profiles(), b.Profiles(), inventory.Profile.Equal) &&
		optEqualFunc(a.DefaultIdentity(), b.DefaultIdentity(), inventory.IdentityID.Equal) &&
		slices.EqualFunc(a.Nodes(), b.Nodes(), nodeEqualStrict)
}
