package cmdtransfer

import (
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
	"github.com/wentf9/xops-cli/internal/entry/cli/cmdtransfer/internal/xferfmt"
	"github.com/wentf9/xops-cli/internal/i18n"
)

type sftpArgs struct {
	sub            string
	common         clikit.CommonFlags
	diag           clikit.DiagnosticFlags
	cliOpts        option.OptionLayer
	initialDir     string
	followSymlinks bool
	force          bool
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

func RunSFTP(ctx context.Context, rt *clikit.Runtime, args []string) int {
	parsed, err := parseSFTPArgs(args)
	if err != nil {
		return rt.Fail(clikit.ExitUsage, rt.EffectiveJSONForSpec(clispec.SFTP(), args), err)
	}
	rt = rt.WithCommon(parsed.common)
	if parsed.common.ShowHelp {
		_, _ = io.WriteString(rt.Stdout, SFTPSubcommandHelpText(rt.Loc(), parsed.sub))
		return clikit.ExitOK
	}
	jsonOut := rt.EffectiveJSONFromCommon(parsed.common)
	if parsed.sub == "" {
		return runSFTPInteractive(ctx, rt, parsed, jsonOut)
	}
	initOpts := rt.EffectiveInitOptionsFromCommon(parsed.common)
	return rt.WithEngineDiagnostic(ctx, initOpts, parsed.diag, clikit.ExitSSHError, jsonOut, func(scopedRT *clikit.Runtime, clients clikit.EngineClients) int {
		return dispatchSFTPOp(ctx, scopedRT, clients, parsed, jsonOut)
	})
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
	targetSpec, splitDir, splitErr := xferfmt.SplitSFTPTargetSpec(parsed.pos[0])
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
			return scopedRT.Fail(clikit.EngineFactoryFailCode(err, clikit.ExitSSHError), jsonOut, err)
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
	remCall := clikit.RememberCallOptions(parsed.remember)
	return clikit.SFTPShellStartRequest{
		InitOptions:                 initOpts,
		Locale:                      scopedRT.EffectiveLocale(),
		ColorMode:                   scopedRT.EffectiveColorMode(),
		TargetSpec:                  targetSpec,
		CLIOptions:                  parsed.cliOpts,
		InitialDir:                  initialDir,
		Privilege:                   privOpts,
		SFTPServerPath:              privOpts.SFTPServerPath,
		SymlinkPolicy:               parsed.symlinkPolicy,
		NoHistory:                   parsed.noHistory,
		NoProgress:                  parsed.noProgress || parsed.diag.Quiet,
		DefaultOverwrite:            resolveSFTPDefaultOverwrite(parsed.force, parsed.noClobber),
		DefaultConcurrency:          parsed.concurrency,
		DefaultChunkSize:            parsed.chunkSize,
		DefaultPreserve:             parsed.preserve,
		DefaultResume:               parsed.resume,
		DefaultRecursive:            parsed.recursive,
		RememberMode:                remCall.Mode,
		RememberAllowNonInteractive: remCall.AllowNonInteractive,
		RememberAlias:               remCall.Alias,
		Stdin:                       scopedRT.Stdin,
		Stdout:                      scopedRT.Stdout,
		Stderr:                      scopedRT.Stderr,
		BindPromptPause:             scopedRT.PromptPauseBinder(),
	}
}

func resolveSFTPDefaultOverwrite(force, noClobber bool) clikit.DefaultOverwriteMode {
	if force {
		return clikit.DefaultOverwriteForce
	}
	if noClobber {
		return clikit.DefaultOverwriteNoClobber
	}
	return clikit.DefaultOverwriteAsk
}

func sftpRemoteCall(rt *clikit.Runtime, target string, cliOpts option.OptionLayer, remFlags clikit.RememberFlags) engine.RemoteCall {
	return engine.RemoteCall{
		TargetInput: engine.TargetInput{
			TargetSpec:      target,
			CLIOptions:      cliOpts,
			AllowDNSResolve: true,
			AllowAdHocRules: true,
		},
		CallOptions: clikit.RememberCallOptionsForRuntime(rt, remFlags).CallOptions(),
	}
}
