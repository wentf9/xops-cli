// Command xops 是 XOps v2 主可执行入口，按运行模式隔离装配宿主适配器并按 LIFO 逆序停机。
package main

import (
	"context"
	"fmt"
	"io"
	"os"

	"github.com/wentf9/xops-cli/internal/entry/cli"
	"github.com/wentf9/xops-cli/internal/host/sys"
	sysvaultagent "github.com/wentf9/xops-cli/internal/host/sys/vaultagent"
	"github.com/wentf9/xops-cli/internal/host/vault/helper"
	"github.com/wentf9/xops-cli/internal/i18n"
	"github.com/wentf9/xops-cli/internal/termstyle"
)

func main() {
	os.Exit(runProcess(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

func runProcess(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	return runWithProcessSignals(context.Background(), func(ctx context.Context, sigRouter *sigIntRouter) int {
		return runProcessWithSignals(ctx, sigRouter, args, stdin, stdout, stderr)
	})
}

func runKDFHelperSubEntry(stdin io.Reader, stdout, stderr io.Writer) int {
	if err := helper.ServeArgon2idWorker(stdin, stdout); err != nil {
		if stderr != nil {
			_, _ = fmt.Fprintf(stderr, "xops: %v\n", err)
		}
		return 1
	}
	return 0
}

func runProcessWithContext(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	return runProcessWithSignals(ctx, nil, args, stdin, stdout, stderr)
}

func runProcessWithSignals(ctx context.Context, sigRouter *sigIntRouter, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 1 && args[0] == "--kdf-helper" {
		return runKDFHelperSubEntry(stdin, stdout, stderr)
	}
	catalog, err := i18n.LoadCatalog()
	if err != nil {
		if stderr != nil {
			_, _ = fmt.Fprintf(stderr, "xops: %v\n", err)
		}
		return 1
	}
	env := sys.NewHomeAwareEnv(sys.NewSystemEnv())
	defaultLocale := sys.DetectLocale(env)
	if sockPath, ok := sysvaultagent.ParseHandshakeArg(args); ok {
		return runVaultAgentSubEntry(ctx, sockPath, catalog, defaultLocale, stderr)
	}
	if sockPath, ok := parseDetachedHandshakeArg(args); ok {
		if err := runDetachedHandshakeSubEntry(ctx, sockPath, catalog, defaultLocale); err != nil {
			if stderr != nil {
				_, _ = fmt.Fprintf(stderr, "xops: %s\n", catalog.For(defaultLocale).RenderError(err))
			}
			return 1
		}
		return 0
	}
	hostColor, restoreColor := sys.PrepareConsoleColor(env, stdout, stderr)
	defer restoreColor()
	buildInfo := currentBuildInfo()
	spawnerMgr := newProcessSpawnerManager(env)
	defer spawnerMgr.Close()

	app, err := cli.NewApp(cli.AppConfig{
		BuildInfo:     buildInfo,
		Catalog:       catalog,
		DefaultLocale: defaultLocale,
		EngineFactory: func(callCtx context.Context, opts cli.EngineInitOptions) (cli.EngineHandle, error) {
			return wireEngineWithColor(callCtx, opts, stdin, stdout, stderr, catalog, defaultLocale, hostColor)
		},
		RunTUI: func(callCtx context.Context, req cli.TUIStartRequest) error {
			return runTUISubEntry(callCtx, req, catalog, defaultLocale, hostColor)
		},
		RunSFTPShell: func(callCtx context.Context, req cli.SFTPShellStartRequest) error {
			return runSFTPShellSubEntryWithColor(callCtx, sigRouter, req, catalog, defaultLocale, hostColor)
		},
		RunMCP: func(callCtx context.Context, req cli.MCPStartRequest) error {
			return runMCPSubEntry(callCtx, req, buildInfo, catalog, defaultLocale)
		},
		RunMuxDaemon: func(callCtx context.Context, req cli.MuxDaemonStartRequest) error {
			return runMuxDaemonSubEntry(callCtx, req, catalog, defaultLocale)
		},
		SpawnDetachedMux:  spawnerMgr.Spawn,
		ReadAuditLog:      readAuditLogHook,
		ReadOperatorFile:  readOperatorFileHook,
		WriteOperatorFile: writeOperatorFileHook,
		InitConfig: func(callCtx context.Context, req cli.ConfigInitRequest) (cli.ConfigInitResult, error) {
			return initConfigHook(callCtx, req, catalog, defaultLocale, hostColor)
		},
		RunUpgrade:     buildUpgradeHook(buildInfo, env),
		ResolveWorkDir: resolveWorkDir,
		ResolveHomeDir: newHomeDirResolver(env),
		StdinIsTTY:     func() bool { return sys.IsStreamTTY(stdin) },
		StdoutIsTTY:    func() bool { return hostColor.Stdout.IsTTY },
		StderrIsTTY:    func() bool { return hostColor.Stderr.IsTTY },
		HostColor:      hostColor,
		Stdin:          stdin,
		Stdout:         stdout,
		Stderr:         stderr,
	})
	if err != nil {
		if stderr != nil {
			prefix := termstyle.Policy{Host: hostColor}.StderrStyler().ErrorStrong("xops:")
			_, _ = fmt.Fprintf(stderr, "%s %s\n", prefix, catalog.For(defaultLocale).RenderError(err))
		}
		return 1
	}
	return app.Run(ctx, args)
}
