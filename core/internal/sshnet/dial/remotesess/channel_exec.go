package remotesess

import (
	"context"
	"encoding/binary"
	"maps"
	"slices"

	"golang.org/x/crypto/ssh"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/ports"
)

type (
	setenvPayload struct {
		Name  string
		Value string
	}
	execReqPayload struct {
		Command string
	}
	subsystemReqPayload struct {
		Subsystem string
	}
	ptyReqPayload struct {
		Term     string
		Columns  uint32
		Rows     uint32
		Width    uint32
		Height   uint32
		Modelist string
	}
)

func (s *Session) applyForwardAgentEnvAndPTY(ctx context.Context, streams ports.ExecStreams) error {
	if err := s.applyForwardAgent(ctx, streams); err != nil {
		return err
	}
	if len(streams.Env) > 0 {
		for _, k := range slices.Sorted(maps.Keys(streams.Env)) {
			if err := ctx.Err(); err != nil {
				return err
			}
			// 按 OpenSSH SendEnv 惯例：服务端 AcceptEnv 拒绝（ok==false）不中断启动，仅透传传输级错误。
			if _, err := s.sendChannelRequest("env", true, ssh.Marshal(&setenvPayload{Name: k, Value: streams.Env[k]})); err != nil {
				return err
			}
		}
	}
	if ptyReq, ok := streams.PTY.Get(); ok {
		return s.requestPTY(ptyReq)
	}
	return nil
}

func (s *Session) applyForwardAgent(ctx context.Context, streams ports.ExecStreams) error {
	faSpec, hasFA := streams.ForwardAgent.Get()
	if !hasFA {
		return nil
	}
	if s.hooks.ActivateAgentForward == nil {
		s.emitDiag(ctx, 1, "agent forwarding requested but no agent router is attached")
		return nil
	}
	revoke, allowed, err := s.hooks.ActivateAgentForward(ctx, faSpec)
	if err != nil {
		return err
	}
	if !allowed {
		s.emitDiag(ctx, 1, "agent forwarding skipped: disallowed by policy or unavailable")
		return nil
	}
	if !s.setAgentRevoke(revoke) {
		return ports.ErrClosed
	}
	ok, err := s.sendChannelRequest("auth-agent-req@openssh.com", true, nil)
	if err != nil {
		s.revokeAgentEpoch()
		return err
	}
	if !ok {
		s.revokeAgentEpoch()
		s.emitDiag(ctx, 1, "remote server rejected auth-agent-req@openssh.com; continuing session without agent forwarding")
		return nil
	}
	s.emitDiag(ctx, 2, "remote server accepted auth-agent-req@openssh.com")
	return nil
}

func (s *Session) requestExecStart(rendered string) error {
	if s.ch == nil {
		return s.sshSess.Start(rendered)
	}
	ok, err := s.ch.SendRequest("exec", true, ssh.Marshal(&execReqPayload{Command: rendered}))
	if err != nil {
		return err
	}
	if !ok {
		return domi18n.EF(ports.ErrUnsupported, domi18n.KeyCommonNotSupported, domi18n.Str("feature", "ssh_exec"))
	}
	return nil
}

func (s *Session) requestShellStart() error {
	if s.ch == nil {
		return s.sshSess.Shell()
	}
	ok, err := s.ch.SendRequest("shell", true, nil)
	if err != nil {
		return err
	}
	if !ok {
		return domi18n.EF(ports.ErrUnsupported, domi18n.KeyCommonNotSupported, domi18n.Str("feature", "ssh_shell"))
	}
	return nil
}

func (s *Session) requestSubsystemStart(subsystem string) error {
	ok, err := s.sendChannelRequest("subsystem", true, ssh.Marshal(&subsystemReqPayload{Subsystem: subsystem}))
	if err != nil {
		return err
	}
	if !ok {
		return domi18n.EF(ports.ErrUnsupported, domi18n.KeyDialSubsystemUnsupported, domi18n.BoundStr("subsystem", subsystem))
	}
	if s.ch == nil {
		s.mu.Lock()
		s.subsystemLegacy = true
		s.mu.Unlock()
	}
	return nil
}

func (s *Session) requestPTY(ptyReq ports.PTYRequest) error {
	sz := ptyReq.Size()
	if s.ch == nil {
		return s.sshSess.RequestPty(ptyReq.Term(), int(sz.Rows()), int(sz.Cols()), defaultPTYModes())
	}
	payload := ptyReqPayload{
		Term:     ptyReq.Term(),
		Columns:  uint32(sz.Cols()),
		Rows:     uint32(sz.Rows()),
		Width:    uint32(sz.Cols()) * 8,
		Height:   uint32(sz.Rows()) * 8,
		Modelist: encodePTYModes(defaultPTYModes()),
	}
	ok, err := s.ch.SendRequest("pty-req", true, ssh.Marshal(&payload))
	if err != nil {
		return err
	}
	if !ok {
		return domi18n.EF(ports.ErrUnsupported, domi18n.KeyCommonNotSupported, domi18n.Str("feature", "ssh_pty_req"))
	}
	return nil
}

func (s *Session) sendChannelRequest(name string, wantReply bool, payload []byte) (bool, error) {
	if s.ch != nil {
		return s.ch.SendRequest(name, wantReply, payload)
	}
	return s.sshSess.SendRequest(name, wantReply, payload)
}

func (s *Session) closeUnderlying() {
	if s.ch != nil {
		_ = s.ch.Close()
		return
	}
	if s.sshSess != nil {
		_ = s.sshSess.Close()
	}
}

// setAgentRevoke 在 s.mu 保护下登记会话 ForwardAgent 撤权回调：
// 若会话在并发取消/关闭竞态中已置 closed，则在锁外立即执行撤权回调并返回 false，杜绝孤立 epoch 泄漏。
func (s *Session) setAgentRevoke(fn func()) bool {
	if fn == nil {
		return true
	}
	s.mu.Lock()
	if s.closed.Load() {
		s.mu.Unlock()
		fn()
		return false
	}
	prev := s.agentRevoke
	s.agentRevoke = fn
	s.mu.Unlock()
	if prev != nil {
		prev()
	}
	return true
}

func (s *Session) revokeAgentEpoch() {
	s.mu.Lock()
	fn := s.agentRevoke
	s.agentRevoke = nil
	s.mu.Unlock()
	if fn != nil {
		fn()
	}
}

func (s *Session) emitDiag(ctx context.Context, level uint8, msg string) {
	if s != nil && s.hooks.OnDiag != nil {
		s.hooks.OnDiag(ctx, level, msg)
	}
}

func defaultPTYModes() ssh.TerminalModes {
	return ssh.TerminalModes{
		ssh.ECHO:          1,
		ssh.TTY_OP_ISPEED: 14400,
		ssh.TTY_OP_OSPEED: 14400,
	}
}

func encodePTYModes(modes ssh.TerminalModes) string {
	const ttyOpEnd = 0
	keys := slices.Sorted(maps.Keys(modes))
	buf := make([]byte, 0, len(keys)*5+1)
	for _, k := range keys {
		buf = append(buf, k)
		buf = binary.BigEndian.AppendUint32(buf, modes[k])
	}
	buf = append(buf, ttyOpEnd)
	return string(buf)
}
