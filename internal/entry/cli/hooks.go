package cli

import (
	"context"
	"io"

	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/entry/cli/cmdssh"
	"github.com/wentf9/xops-cli/internal/entry/internal/sshlaunch"
	"github.com/wentf9/xops-cli/internal/i18n"
)

type SessionRunner interface {
	RunSSH(ctx context.Context, req engine.RunSSHRequest) (execution.ExecutionOutcome, error)
}

type (
	EngineClients     = clikit.EngineClients
	EngineInitOptions = clikit.EngineInitOptions
	EngineHandle      = clikit.EngineHandle
	EngineFactory     = clikit.EngineFactory

	TUIStartRequest = clikit.TUIStartRequest
	TUIRunner       = clikit.TUIRunner

	DefaultOverwriteMode  = clikit.DefaultOverwriteMode
	SFTPShellStartRequest = clikit.SFTPShellStartRequest
	SFTPShellRunner       = clikit.SFTPShellRunner

	MCPStartRequest = clikit.MCPStartRequest
	MCPRunner       = clikit.MCPRunner

	MuxDaemonStartRequest = clikit.MuxDaemonStartRequest
	MuxDaemonRunner       = clikit.MuxDaemonRunner

	DetachedMuxSpawnRequest  = clikit.DetachedMuxSpawnRequest
	DetachedMuxForwardResult = clikit.DetachedMuxForwardResult
	DetachedMuxSpawnResult   = clikit.DetachedMuxSpawnResult
	DetachedMuxSpawner       = clikit.DetachedMuxSpawner

	AuditQueryRequest = clikit.AuditQueryRequest
	AuditRecordView   = clikit.AuditRecordView
	AuditQueryResult  = clikit.AuditQueryResult
	AuditLogReader    = clikit.AuditLogReader

	OperatorFileReader = clikit.OperatorFileReader
	OperatorFileWriter = clikit.OperatorFileWriter
	ConfigInitRequest  = clikit.ConfigInitRequest
	ConfigInitResult   = clikit.ConfigInitResult
	ConfigInitializer  = clikit.ConfigInitializer
	UpgradeRequest     = clikit.UpgradeRequest
	UpgradeResult      = clikit.UpgradeResult
	UpgradeRunner      = clikit.UpgradeRunner
	WorkDirResolver    = clikit.WorkDirResolver
	HomeDirResolver    = clikit.HomeDirResolver

	SSHCommandArgs = cmdssh.SSHCommandArgs
)

func ParseSSHArgs(args []string) (SSHCommandArgs, error) {
	return cmdssh.ParseSSHArgs(args)
}

func NewEngineHandle(eng *engine.Engine) EngineHandle {
	return clikit.NewEngineHandle(eng)
}

func RunInteractiveSSHTakeover(
	ctx context.Context,
	eng *engine.Engine,
	targetSpec, nodeID string,
	stdin io.Reader,
	stdout, stderr io.Writer,
	loc *i18n.Localizer,
) (execution.ExecutionOutcome, error) {
	var client sshlaunch.InteractiveSessionClient
	if eng != nil {
		client = eng.Session()
	}
	return sshlaunch.RunInteractiveTakeover(ctx, client, sshlaunch.InteractiveTakeoverInput{
		TargetSpec: targetSpec,
		NodeID:     nodeID,
		Stdin:      stdin,
		Stdout:     stdout,
		Stderr:     stderr,
		Localizer:  loc,
	})
}
