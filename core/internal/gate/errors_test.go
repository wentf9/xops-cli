package gate

import (
	"testing"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/ports"
)

// TestIsGateErrorInternalTypes 验证内部构造的 *OperationPanicError（含包装链）稳定命中 IsGateError。
func TestIsGateErrorInternalTypes(t *testing.T) {
	panicErr := newOperationPanicError("boom", []byte("stack"))
	if !IsGateError(panicErr) {
		t.Fatal("newOperationPanicError 必须命中 IsGateError")
	}
	if !IsGateError(domi18n.WrapSentinel(ports.ErrClosed, panicErr)) {
		t.Fatal("包装后的 *OperationPanicError 必须命中 IsGateError")
	}
}
