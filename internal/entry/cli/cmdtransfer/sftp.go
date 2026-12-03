package cmdtransfer

import (
	"bytes"
	"context"
	"io"
	"io/fs"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/entry/cli/clispec"
	"github.com/wentf9/xops-cli/internal/i18n"
)

type sftpArgs struct {
	sub            string
	common         clikit.CommonFlags
	diag           clikit.DiagnosticFlags
	cliOpts        option.OptionLayer
	initialDir     string
	followSymlinks bool
	noClobber      bool
	createParents  bool
	replaceAll     bool
	prune          bool
	recursive      bool
	preserve       bool
	resume         bool
	noProgress     bool
	noHistory      bool
	maxBytes       int64
	chunkSize      int64
	concurrency    int
	maxFiles       int
	perm           algebraic.Option[fs.FileMode]
	localRoot      algebraic.Option[pathalg.LocalDir]
	filePath       string
	symlinkPolicy  pathalg.SymlinkPolicy
	expectedDigest algebraic.Option[security.Digest]
	oldText        string
	newText        string
	priv           clikit.PrivilegeFlags
	remember       clikit.RememberFlags
	pos            []string
}

// RunSFTP 执行 `xops sftp`：支持交互式 SFTP Shell（经 AppConfig.RunSFTPShell 回调注入）及全部单步远端 SFTP 子命令（ADR-022）。
func RunSFTP(ctx context.Context, rt *clikit.Runtime, args []string) int {
	parsed, err := parseSFTPArgs(args)
	if err != nil {
		return rt.Fail(clikit.ExitUsage, rt.EffectiveJSONForSpec(clispec.SFTP(), args), err)
	}
	rt = rt.WithCommon(parsed.common)
	if parsed.common.ShowHelp {
		_, _ = io.WriteString(rt.Stdout, SFTPHelpText(rt.Loc()))
		return clikit.ExitOK
	}
	jsonOut := rt.EffectiveJSONFromCommon(parsed.common)
	if parsed.sub == "" {
		return runSFTPInteractive(ctx, rt, parsed, jsonOut)
	}
	initOpts := rt.EffectiveInitOptionsFromCommon(parsed.common)
	return rt.WithEngineDiagnostic(ctx, initOpts, parsed.diag, clikit.ExitSSHError, jsonOut, func(scopedRT *clikit.Runtime, runner clikit.SessionRunner) int {
		return runSFTPSubcommandWithRemember(ctx, scopedRT, runner, parsed, jsonOut)
	})
}

func runSFTPSubcommandWithRemember(ctx context.Context, scopedRT *clikit.Runtime, runner clikit.SessionRunner, parsed sftpArgs, jsonOut bool) int {
	client, err := requireTransferClient(runner)
	if err != nil {
		return scopedRT.Fail(clikit.ExitGeneral, jsonOut, err)
	}
	wantRemember := parsed.remember.Enabled && len(parsed.pos) > 0 && parsed.sub != "recover"
	dispatchRT := scopedRT
	var bufferedJSON bytes.Buffer
	bufferJSON := jsonOut && wantRemember
	if bufferJSON {
		copied := *scopedRT
		copied.Stdout = &bufferedJSON
		dispatchRT = &copied
	}
	code := dispatchSFTPOp(ctx, dispatchRT, runner, client, parsed, jsonOut)
	if code == clikit.ExitOK && wantRemember {
		if _, remErr := clikit.RememberConnectedTarget(ctx, scopedRT, runner, parsed.pos[0], parsed.cliOpts, parsed.remember, jsonOut); remErr != nil {
			return scopedRT.Fail(clikit.ExitGeneral, jsonOut, remErr)
		}
	}
	if bufferJSON && bufferedJSON.Len() > 0 {
		_, _ = scopedRT.Stdout.Write(bufferedJSON.Bytes())
	}
	return code
}

func runSFTPInteractive(ctx context.Context, rt *clikit.Runtime, parsed sftpArgs, jsonOut bool) int {
	if jsonOut {
		return rt.Fail(clikit.ExitUsage, true, i18n.EF(clikit.ErrUsage, i18n.KeyCLIInteractiveNoJSON, i18n.Str("mode", "sftp")))
	}
	if len(parsed.pos) != 1 || strings.TrimSpace(parsed.pos[0]) == "" {
		return rt.Fail(clikit.ExitUsage, jsonOut, i18n.EF(clikit.ErrUsage, i18n.KeyCLIArgCountExact, i18n.Str("cmd", "sftp"), i18n.Int("count", 1), i18n.Str("usage", "<target>")))
	}
	if rt.Hooks.RunSFTPShell == nil {
		return rt.Fail(clikit.ExitGeneral, jsonOut, i18n.EF(clikit.ErrNotConfigured, i18n.KeyCLIHookNotConfigured, i18n.Str("hook", "RunSFTPShell")))
	}
	targetSpec, splitDir, splitErr := splitSFTPTargetSpec(parsed.pos[0])
	if splitErr != nil {
		return rt.Fail(clikit.ExitUsage, jsonOut, splitErr)
	}
	initialDir := parsed.initialDir
	if initialDir == "" && splitDir != "" {
		initialDir = splitDir
	}
	return rt.WithDiagnosticSink(ctx, parsed.diag, clikit.ExitSSHError, jsonOut, func(scopedRT *clikit.Runtime, sink engine.DiagnosticSink) int {
		initOpts := scopedRT.EffectiveInitOptionsFromCommon(parsed.common)
		initOpts.DiagnosticSink = sink
		initOpts.Quiet = parsed.diag.Quiet
		req := buildSFTPInteractiveRequest(scopedRT, initOpts, parsed, targetSpec, initialDir)
		if err := scopedRT.Hooks.RunSFTPShell(ctx, req); err != nil {
			return scopedRT.Fail(clikit.ExitSSHError, jsonOut, err)
		}
		if parsed.remember.Enabled {
			return rememberInteractiveSFTPTarget(ctx, scopedRT, initOpts, targetSpec, parsed, jsonOut)
		}
		return clikit.ExitOK
	})
}

func buildSFTPInteractiveRequest(
	scopedRT *clikit.Runtime,
	initOpts clikit.EngineInitOptions,
	parsed sftpArgs,
	targetSpec, initialDir string,
) clikit.SFTPShellStartRequest {
	privOpts := parsed.transferPriv()
	return clikit.SFTPShellStartRequest{
		InitOptions:    initOpts,
		Locale:         scopedRT.EffectiveLocale(),
		TargetSpec:     targetSpec,
		CLIOptions:     parsed.cliOpts,
		InitialDir:     initialDir,
		Privilege:      privOpts,
		SFTPServerPath: privOpts.SFTPServerPath,
		NoHistory:      parsed.noHistory,
		NoProgress:     parsed.noProgress || parsed.diag.Quiet,
		Stdin:          scopedRT.Stdin,
		Stdout:         scopedRT.Stdout,
		Stderr:         scopedRT.Stderr,
	}
}

func rememberInteractiveSFTPTarget(
	ctx context.Context,
	scopedRT *clikit.Runtime,
	initOpts clikit.EngineInitOptions,
	targetSpec string,
	parsed sftpArgs,
	jsonOut bool,
) int {
	return scopedRT.WithEngine(ctx, initOpts, clikit.ExitGeneral, jsonOut, func(runner clikit.SessionRunner) int {
		if _, remErr := clikit.RememberConnectedTarget(ctx, scopedRT, runner, targetSpec, parsed.cliOpts, parsed.remember, jsonOut); remErr != nil {
			return scopedRT.Fail(clikit.ExitGeneral, jsonOut, remErr)
		}
		return clikit.ExitOK
	})
}

func sftpRemoteCall(target string, cliOpts option.OptionLayer) engine.RemoteCall {
	return engine.RemoteCall{
		TargetInput: engine.TargetInput{
			TargetSpec:      target,
			CLIOptions:      cliOpts,
			AllowDNSResolve: true,
			AllowAdHocRules: true,
		},
	}
}
