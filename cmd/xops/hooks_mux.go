package main

import (
	"context"
	"errors"
	"strings"

	"github.com/wentf9/xops-cli/internal/entry/cli"
	"github.com/wentf9/xops-cli/internal/entry/muxdaemon"
)

// runMuxDaemonSubEntry 装配完整 CLI 运行期并启动受 Nursery 监督的 ControlMaster/ControlPersist 守护进程。
// 后台守护进程无交互标准输入，因此传入空 Reader；若策略要求 ControlMaster=ask/autoask 将自动失败关闭。
func runMuxDaemonSubEntry(ctx context.Context, req cli.MuxDaemonStartRequest) (retErr error) {
	rt, err := wireRuntime(ctx, req.InitOptions, runtimeModeCLI, strings.NewReader(""), req.Stdout)
	if err != nil {
		return err
	}
	defer func() { retErr = errors.Join(retErr, rt.Close(ctx)) }()

	return muxdaemon.Run(ctx, muxdaemon.Config{
		Client:     rt.engine,
		TargetSpec: req.TargetSpec,
		CLIOptions: req.CLIOptions,
		SocketPath: req.SocketPath,
		Forwards:   req.Forwards,
		Stdout:     req.Stdout,
		Stderr:     req.Stderr,
	})
}
