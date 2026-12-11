// Package keysigner 实现本地私钥/证书加载、惰性口令解密、Agent 编排与签名器适配器。
package keysigner

import (
	"sync"

	"golang.org/x/crypto/ssh"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/ports"
)

const (
	MaxPrivateKeyFileBytes int64 = 1 << 20
	MaxCertFileBytes       int64 = 1 << 20
)

type Config struct {
	ReadFS          ports.OperatorReadFS
	ScopedFS        ports.ScopedRootFS
	AllowedKeyFiles ScopedKeyAllowlist
	Vault           ports.SecretVault
	Agent           ports.SSHAgentPort
	Env             ports.EnvPort
	Entropy         ports.Entropy
}

type agentKeyEntry struct {
	spec   algebraic.Option[inventory.AgentSpec]
	signFP inventory.KeyFingerprint
	isCert bool
}

//xops:opaque
//xops:failclosed
type KeySigner struct {
	readFS     ports.OperatorReadFS
	scopedFS   ports.ScopedRootFS
	scopedKeys ScopedKeyAllowlist
	vault      ports.SecretVault
	agent      ports.SSHAgentPort
	env        ports.EnvPort
	entropy    ports.Entropy

	mu        sync.RWMutex
	signers   map[string]ssh.Signer
	agentKeys map[string]agentKeyEntry
	valid     bool
}

func NewKeySigner(cfg Config) (*KeySigner, error) {
	if cfg.AllowedKeyFiles.IsValid() && cfg.ScopedFS == nil {
		return nil, domi18n.EF(ports.ErrInvalidArgument, domi18n.KeyCommonMissingDep, domi18n.Str("component", "ScopedFS"))
	}
	hasScoped := cfg.ScopedFS != nil && cfg.AllowedKeyFiles.IsValid()
	if cfg.ReadFS == nil && cfg.Agent == nil && !hasScoped {
		return nil, domi18n.EF(ports.ErrInvalidArgument, domi18n.KeyCommonEitherMissingDep, domi18n.Str("first", "ReadFS"), domi18n.Str("second", "Agent"))
	}
	return &KeySigner{
		readFS:     cfg.ReadFS,
		scopedFS:   cfg.ScopedFS,
		scopedKeys: cfg.AllowedKeyFiles,
		vault:      cfg.Vault,
		agent:      cfg.Agent,
		env:        cfg.Env,
		entropy:    cfg.Entropy,
		signers:    make(map[string]ssh.Signer),
		agentKeys:  make(map[string]agentKeyEntry),
		valid:      true,
	}, nil
}
