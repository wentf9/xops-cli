package chanconn

import (
	"context"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"sync/atomic"

	"golang.org/x/crypto/ssh"

	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/ports"
)

const (
	AgentForwardChannelType = "auth-agent@openssh.com"
	maxConcurrentAgentChans = 32
)

// AgentForwardRouter 路由 auth-agent@openssh.com 入站通道；须常驻排空 HandleChannelOpen（否则堵塞 -R 等入站通道），且诊断在锁外发射。
//
//xops:opaque
//xops:failclosed
type AgentForwardRouter struct {
	lifeNursery  *conc.Nursery
	agent        ports.SSHAgentPort
	disallow     bool
	defaultSpec  algebraic.Option[inventory.AgentSpec]
	identityNone bool
	onDiag       func(ctx context.Context, level uint8, msg string)

	mu             sync.Mutex
	nextEpoch      uint64
	boundEffective algebraic.Option[inventory.AgentSpec]
	activeEpoch    map[uint64]struct{}
	activeChans    atomic.Int32
	valid          bool
}

type AgentForwardRouterConfig struct {
	LifeNursery  *conc.Nursery
	Agent        ports.SSHAgentPort
	Disallow     bool
	DefaultSpec  algebraic.Option[inventory.AgentSpec]
	IdentityNone bool
	OnDiag       func(ctx context.Context, level uint8, msg string)
}

func NewAgentForwardRouter(cfg AgentForwardRouterConfig) *AgentForwardRouter {
	defSpec := cfg.DefaultSpec
	idNone := cfg.IdentityNone
	if sp, ok := defSpec.Get(); ok {
		raw := strings.TrimSpace(sp.String())
		switch {
		case isDisabledAgentKeyword(raw):
			defSpec = algebraic.None[inventory.AgentSpec]()
			idNone = true
		case isDefaultAgentKeyword(raw):
			defSpec = algebraic.None[inventory.AgentSpec]()
		}
	}
	return &AgentForwardRouter{
		lifeNursery:  cfg.LifeNursery,
		agent:        cfg.Agent,
		disallow:     cfg.Disallow,
		defaultSpec:  defSpec,
		identityNone: idNone,
		onDiag:       cfg.OnDiag,
		activeEpoch:  make(map[uint64]struct{}),
		valid:        true,
	}
}

func (r *AgentForwardRouter) emitDiag(ctx context.Context, level uint8, msg string) {
	if r != nil && r.onDiag != nil {
		r.onDiag(ctx, level, msg)
	}
}

func (r *AgentForwardRouter) StartDrain(incoming <-chan ssh.NewChannel) error {
	if r == nil || !r.valid || r.lifeNursery == nil || incoming == nil {
		return nil
	}
	return r.lifeNursery.Go(func(nCtx context.Context) error {
		for newCh := range incoming {
			r.handleIncomingChannel(nCtx, newCh)
		}
		return nil
	})
}

func (r *AgentForwardRouter) ActivateSession(ctx context.Context, requested inventory.AgentSpec) (func(), bool, error) {
	if ctx == nil {
		return nil, false, ports.ErrNilContext
	}
	if err := ctx.Err(); err != nil {
		return nil, false, err
	}
	if !requested.IsValid() || isDisabledAgentKeyword(strings.TrimSpace(requested.String())) {
		return nil, false, domi18n.EF(ports.ErrInvalidArgument, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "forward_agent"))
	}
	if r == nil || !r.valid || r.disallow || r.agent == nil {
		return nil, false, nil
	}
	effective, ok := r.resolveSessionForwardSpec(requested)
	if !ok {
		r.emitDiag(ctx, 1, "cannot activate ForwardAgent: IdentityAgent is disabled (none)")
		return nil, false, nil
	}
	id, conflict, err := r.claimEpoch(ctx, effective)
	if err != nil {
		return nil, false, err
	}
	if conflict {
		r.emitDiag(ctx, 1, "rejected ForwardAgent activation: requested agent socket conflicts with active session epoch")
		return nil, false, domi18n.EF(ports.ErrPermissionDenied, domi18n.KeyMuxForwardAgentMismatch)
	}
	var once sync.Once
	revoke := func() {
		once.Do(func() {
			r.mu.Lock()
			delete(r.activeEpoch, id)
			if len(r.activeEpoch) == 0 {
				r.boundEffective = algebraic.None[inventory.AgentSpec]()
			}
			r.mu.Unlock()
		})
	}
	return revoke, true, nil
}

func (r *AgentForwardRouter) claimEpoch(ctx context.Context, effective algebraic.Option[inventory.AgentSpec]) (id uint64, conflict bool, err error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if cErr := ctx.Err(); cErr != nil {
		return 0, false, cErr
	}
	if len(r.activeEpoch) == 0 {
		r.boundEffective = effective
	} else if !agentSpecOptionEqual(r.boundEffective, effective) {
		return 0, true, nil
	}
	r.nextEpoch++
	id = r.nextEpoch
	r.activeEpoch[id] = struct{}{}
	return id, false, nil
}

func (r *AgentForwardRouter) resolveSessionForwardSpec(requested inventory.AgentSpec) (algebraic.Option[inventory.AgentSpec], bool) {
	raw := strings.TrimSpace(requested.String())
	if isDefaultAgentKeyword(raw) {
		if r.identityNone {
			return algebraic.None[inventory.AgentSpec](), false
		}
		return r.defaultSpec, true
	}
	return algebraic.Some(requested), true
}

func isDefaultAgentKeyword(raw string) bool {
	return strings.EqualFold(raw, "default") ||
		strings.EqualFold(raw, "SSH_AUTH_SOCK") ||
		strings.EqualFold(raw, "$SSH_AUTH_SOCK")
}

func isDisabledAgentKeyword(raw string) bool {
	return strings.EqualFold(raw, "none")
}

func agentSpecOptionEqual(a, b algebraic.Option[inventory.AgentSpec]) bool {
	av, aOK := a.Get()
	bv, bOK := b.Get()
	if aOK != bOK {
		return false
	}
	if !aOK {
		return true
	}
	return av.Equal(bv)
}

func (r *AgentForwardRouter) handleIncomingChannel(nCtx context.Context, newCh ssh.NewChannel) {
	spec, reason, allowed := r.authorizeChannel()
	if !allowed {
		r.emitDiag(nCtx, 1, fmt.Sprintf("rejected incoming %s channel: %s", AgentForwardChannelType, reason))
		_ = newCh.Reject(ssh.Prohibited, reason)
		return
	}
	if r.activeChans.Add(1) > maxConcurrentAgentChans {
		r.activeChans.Add(-1)
		r.emitDiag(nCtx, 1, fmt.Sprintf("rejected incoming %s channel: concurrency cap %d reached", AgentForwardChannelType, maxConcurrentAgentChans))
		_ = newCh.Reject(ssh.Prohibited, "agent forwarding concurrency limit reached")
		return
	}
	if err := r.lifeNursery.Go(func(cCtx context.Context) error {
		defer r.activeChans.Add(-1)
		r.serveAgentChannel(cCtx, newCh, spec)
		return nil
	}); err != nil {
		r.activeChans.Add(-1)
		_ = newCh.Reject(ssh.Prohibited, "connection closed")
	}
}

func (r *AgentForwardRouter) authorizeChannel() (algebraic.Option[inventory.AgentSpec], string, bool) {
	if r == nil || !r.valid || r.disallow {
		return algebraic.None[inventory.AgentSpec](), "agent forwarding disallowed", false
	}
	if r.agent == nil {
		return algebraic.None[inventory.AgentSpec](), "local agent unavailable", false
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.activeEpoch) == 0 {
		return algebraic.None[inventory.AgentSpec](), "no active authorized session epoch", false
	}
	return r.boundEffective, "", true
}

func (r *AgentForwardRouter) serveAgentChannel(ctx context.Context, newCh ssh.NewChannel, spec algebraic.Option[inventory.AgentSpec]) {
	localConn, err := r.agent.DialAgent(ctx, spec)
	if err != nil {
		if ctx.Err() == nil {
			r.emitDiag(ctx, 2, "failed to dial local SSH agent for forwarded channel")
			_ = newCh.Reject(ssh.ConnectionFailed, "failed to dial local agent")
		}
		return
	}
	ch, reqs, err := newCh.Accept()
	if err != nil {
		_ = localConn.Close()
		return
	}
	// RFC 4254 §5.3 对端常等待客户端先发 CHANNEL_CLOSE 才关闭 reqs；严禁同步 DiscardRequests（会死锁），须交由 lifeNursery 异步排空。
	if reqs != nil {
		if gErr := r.lifeNursery.Go(func(context.Context) error {
			ssh.DiscardRequests(reqs)
			return nil
		}); gErr != nil {
			_ = ch.Close()
			_ = localConn.Close()
			return
		}
	}
	r.emitDiag(ctx, 2, "accepted and bridging auth-agent@openssh.com channel")
	defer func() {
		_ = ch.Close()
		_ = localConn.Close()
	}()
	_ = RunWithAbortWatchdog(ctx, func() {
		_ = ch.Close()
		_ = localConn.Close()
	}, func() error {
		return bridgeAgentChannel(ctx, ch, localConn)
	})
}

func bridgeAgentChannel(ctx context.Context, ch ssh.Channel, localConn net.Conn) error {
	return conc.RunWait(ctx, func(_ context.Context, n *conc.Nursery) error {
		if err := n.Go(func(context.Context) error {
			_, _ = io.Copy(localConn, ch)
			closeHalfWrite(localConn)
			return nil
		}); err != nil {
			return err
		}
		_, _ = io.Copy(ch, localConn)
		_ = ch.CloseWrite()
		return nil
	})
}

type halfWriteCloser interface{ CloseWrite() error }

func closeHalfWrite(c net.Conn) {
	if hw, ok := c.(halfWriteCloser); ok {
		_ = hw.CloseWrite()
		return
	}
	_ = c.Close()
}
