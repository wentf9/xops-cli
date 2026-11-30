package session

import (
	"context"
	"io"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/internal/usecase/session/internal/sessplan"
	"github.com/wentf9/xops-cli/core/internal/usecase/session/internal/sessrt"
	"github.com/wentf9/xops-cli/core/ports"
)

type (
	sessionStarter   = sessrt.SessionStarter
	rawSessionConfig = sessrt.RawSessionConfig
)

// runRawTerminalSession 委托 sessrt.RunRawTerminalSession 执行原始终端中继与 ADR-019 C1/D3 Q1 时序编排。
func runRawTerminalSession(
	ctx context.Context,
	channels ports.ActiveChannelSnapshotProvider,
	sess ports.RemoteSession,
	termPort ports.TerminalPort,
	starter sessionStarter,
	cfg rawSessionConfig,
) (execution.ExecutionOutcome, error) {
	return sessrt.RunRawTerminalSession(ctx, channels, sess, termPort, starter, cfg)
}

// runStreamSession 委托 sessrt.RunStreamSession 执行非原始终端流会话（含无头 -tt 对 DirectTTY 的提前失败关闭）。
func runStreamSession(
	ctx context.Context,
	sess ports.RemoteSession,
	starter sessionStarter,
	termName string,
	sendEnv map[string]string,
	forwardAgent algebraic.Option[inventory.AgentSpec],
	stdin io.Reader,
	stdout, stderr io.Writer,
	emitter *sessplan.OperationEmitter,
	wantPTY bool,
	onStarted func() error,
) (execution.ExecutionOutcome, error) {
	return sessrt.RunStreamSession(ctx, sess, starter, termName, sendEnv, forwardAgent, stdin, stdout, stderr, emitter, wantPTY, onStarted)
}
