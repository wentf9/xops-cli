package session

import (
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/pool"
	"github.com/wentf9/xops-cli/core/ports"
)

type Service struct {
	G        *gate.Gate
	P        *pool.Pool
	F        ports.OperatorReadFS
	UI       ports.InteractionPort
	Cap      ports.SecretPromptCapable
	Approver ports.ApprovalPort
}

func LeakOpFS() ports.OperatorReadFS {
	return nil
}

func LeakInteraction() ports.InteractionPort {
	return nil
}

func LeakSecretCapable() ports.SecretPromptCapable {
	return nil
}

type UIAlias = ports.InteractionPort

type CapAlias = ports.SecretPromptCapable
