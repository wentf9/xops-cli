package bindingguard

import (
	"testing"

	"github.com/wentf9/xops-cli/core/domain/security"
)

func TestAllowedInTestFile(t *testing.T) {
	_ = security.OperationBindingSpec{
		Tool:       "ssh",
		Action:     "exec",
		NodeID:     "node-test",
		Endpoint:   "10.0.0.1:22",
		PlanDigest: "sha256:test",
	}
}
