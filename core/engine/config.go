package engine

import (
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/engine/internal/assembly"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/sshnet/dial"
)

type (
	GuardrailConfig    = assembly.GuardrailConfig
	SecurityConfig     = assembly.SecurityConfig
	RuntimeConfig      = assembly.RuntimeConfig
	VaultConfig        = assembly.VaultConfig
	StorageConfig      = assembly.StorageConfig
	NetworkConfig      = assembly.NetworkConfig
	PoolConfig         = assembly.PoolConfig
	LimitsConfig       = assembly.LimitsConfig
	Config             = assembly.Config
	MCPConfig          = assembly.MCPConfig
	ScopedKeyFileKind  = dial.ScopedKeyFileKind
	ScopedKeyFileSpec  = dial.ScopedKeyFileSpec
	ScopedKeyAllowlist = dial.ScopedKeyAllowlist
	DialContextFunc    = assembly.DialContextFunc
	RemoteFSFunc       = assembly.RemoteFSFunc
)

func DefaultGuardrailConfig() GuardrailConfig {
	return GuardrailConfig{ApprovalThreshold: security.RiskModerate, ProtectedPatterns: gate.StrictDefaultProtectedPatterns()}
}
