package main

import (
	"context"
	"errors"
	"io"
	"os"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/osfs"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/host/sys"
	"github.com/wentf9/xops-cli/internal/host/sys/interact"
	"github.com/wentf9/xops-cli/internal/i18n"
	"github.com/wentf9/xops-cli/internal/migrate/apply"
	"github.com/wentf9/xops-cli/internal/migrate/legacyschema"
	"github.com/wentf9/xops-cli/internal/migrate/wizard"
)

const (
	envXopsHome         = "XOPS_HOME"
	envXopsConfigDir    = "XOPS_CONFIG_DIR"
	envXopsConfigPath   = "XOPS_CONFIG_PATH"
	defaultStateDirName = ".xops"
)

func resolveEnvPort(explicit ports.EnvPort) ports.EnvPort {
	if explicit != nil {
		return sys.NewHomeAwareEnv(explicit)
	}
	return sys.NewHomeAwareEnv(sys.NewSystemEnv())
}

func (rt *cliRuntime) scopedFS() ports.ScopedRootFS {
	if rt.deps.ScopedFS != nil {
		return rt.deps.ScopedFS
	}
	return osfs.NewScopedRootFS()
}

func (rt *cliRuntime) clock() ports.Clock {
	if rt.deps.Clock != nil {
		return rt.deps.Clock
	}
	return sys.NewSystemClock()
}

func (rt *cliRuntime) entropy() ports.Entropy {
	if rt.deps.Entropy != nil {
		return rt.deps.Entropy
	}
	return sys.NewCryptoEntropy()
}

func (rt *cliRuntime) process() ports.ProcessPort {
	if rt.deps.Process != nil {
		return rt.deps.Process
	}
	return sys.NewSystemProcess()
}

func (rt *cliRuntime) resolveWorkDir() (pathalg.LocalDir, error) {
	if rt.deps.WorkDir.IsValid() {
		return rt.deps.WorkDir, nil
	}
	dir, err := sys.WorkingDir()
	if err != nil {
		return algebraic.Zero[pathalg.LocalDir](), i18n.Wrap(err, i18n.KeyCmdResolveDirFailed, i18n.Msg("target", i18n.NewMessage(i18n.KeyCmdTargetWorkingDir)))
	}
	return dir, nil
}

func (rt *cliRuntime) resolveHostDirs(workDir pathalg.LocalDir) (homeDir, defaultStateDir pathalg.LocalDir, err error) {
	id, idErr := rt.env.LookupLocalIdentity()
	if idErr != nil {
		return homeDir, defaultStateDir, i18n.Wrap(idErr, i18n.KeyCmdResolveDirFailed, i18n.Msg("target", i18n.NewMessage(i18n.KeyCmdTargetLocalIdentity)))
	}
	homeDir, err = pathalg.ParseLocalDir(id.HomeDir())
	if err != nil {
		return homeDir, defaultStateDir, i18n.Wrap(err, i18n.KeyCmdInvalidDirPath, i18n.Msg("target", i18n.NewMessage(i18n.KeyCmdTargetHomeDir)), i18n.BoundStr("path", id.HomeDir()))
	}
	if rawHome, ok := rt.env.LookupEnv(envXopsHome); ok && strings.TrimSpace(rawHome) != "" {
		defaultStateDir, err = resolveDirPath(rawHome, workDir, homeDir)
		if err != nil {
			return homeDir, defaultStateDir, i18n.Wrap(err, i18n.KeyCmdInvalidDirPath, i18n.Str("target", envXopsHome), i18n.BoundStr("path", rawHome))
		}
		return homeDir, defaultStateDir, nil
	}
	defaultStateDir, err = homeDir.JoinComponent(defaultStateDirName)
	if err != nil {
		return homeDir, defaultStateDir, i18n.Wrap(err, i18n.KeyCmdResolveDirFailed, i18n.Msg("target", i18n.NewMessage(i18n.KeyCmdTargetDefaultStateDir)))
	}
	return homeDir, defaultStateDir, nil
}

func resolveDirPath(raw string, baseDir, homeDir pathalg.LocalDir) (pathalg.LocalDir, error) {
	absPath, err := apply.ResolvePathUnderBase(raw, baseDir, homeDir)
	if err != nil {
		return algebraic.Zero[pathalg.LocalDir](), err
	}
	return pathalg.ParseLocalDir(absPath)
}

func buildSourcePathResolver(sourceDir, homeDir pathalg.LocalDir) func(rawPath string) (string, error) {
	return func(rawPath string) (string, error) {
		return apply.ResolvePathUnderBase(rawPath, sourceDir, homeDir)
	}
}

func joinLocalDirDest(dir pathalg.LocalDir, dest pathalg.LocalRootedDest) string {
	if joined, err := dir.JoinDest(dest); err == nil {
		return joined.String()
	}
	return strings.TrimRight(dir.String(), "/") + "/" + dest.String()
}

func (rt *cliRuntime) resolveLegacySourceLocation(
	flags configCmdFlags,
	workDir, homeDir, defaultStateDir pathalg.LocalDir,
) (sourceDir pathalg.LocalDir, sourceFile pathalg.LocalRootedDest, displayPath string, err error) {
	explicitPath := strings.TrimSpace(flags.sourcePath)
	if explicitPath == "" {
		explicitPath = strings.TrimSpace(flags.configPath)
	}
	baseDir := workDir
	if strings.TrimSpace(flags.sourceDir) != "" {
		baseDir, err = resolveDirPath(flags.sourceDir, workDir, homeDir)
		if err != nil {
			return sourceDir, sourceFile, "", i18n.WrapS(errCLIUsage, err, i18n.KeyMigrateCLIInvalidFlagValue, i18n.Str("flag", "--source-dir"), i18n.BoundStr("value", flags.sourceDir))
		}
	}
	if explicitPath != "" {
		return splitDisplayPath(explicitPath, baseDir, homeDir, "--source")
	}
	if strings.TrimSpace(flags.sourceDir) != "" {
		return defaultConfigInDir(baseDir)
	}
	return rt.resolveDefaultLegacySource(workDir, homeDir, defaultStateDir)
}

func (rt *cliRuntime) resolveDefaultLegacySource(
	workDir, homeDir, defaultStateDir pathalg.LocalDir,
) (pathalg.LocalDir, pathalg.LocalRootedDest, string, error) {
	if cfgPath, ok := rt.env.LookupEnv(envXopsConfigPath); ok && strings.TrimSpace(cfgPath) != "" {
		return splitDisplayPath(strings.TrimSpace(cfgPath), workDir, homeDir, envXopsConfigPath)
	}
	if cfgDirRaw, ok := rt.env.LookupEnv(envXopsConfigDir); ok && strings.TrimSpace(cfgDirRaw) != "" {
		cfgDir, err := resolveDirPath(cfgDirRaw, workDir, homeDir)
		if err != nil {
			return algebraic.Zero[pathalg.LocalDir](), algebraic.Zero[pathalg.LocalRootedDest](), "", err
		}
		return defaultConfigInDir(cfgDir)
	}
	return defaultConfigInDir(defaultStateDir)
}

func splitDisplayPath(raw string, baseDir, homeDir pathalg.LocalDir, flagLabel string) (pathalg.LocalDir, pathalg.LocalRootedDest, string, error) {
	dir, file, err := apply.SplitScopedFilePath(raw, baseDir, homeDir)
	if err != nil {
		return algebraic.Zero[pathalg.LocalDir](), algebraic.Zero[pathalg.LocalRootedDest](), "", i18n.WrapS(
			errCLIUsage,
			err,
			i18n.KeyMigrateCLIInvalidFlagValue,
			i18n.BoundStr("flag", flagLabel),
			i18n.BoundStr("value", raw),
		)
	}
	return dir, file, joinLocalDirDest(dir, file), nil
}

func defaultConfigInDir(dir pathalg.LocalDir) (pathalg.LocalDir, pathalg.LocalRootedDest, string, error) {
	file, err := pathalg.ParseLocalRootedDest(legacyschema.LegacyConfigFileName)
	if err != nil {
		return algebraic.Zero[pathalg.LocalDir](), algebraic.Zero[pathalg.LocalRootedDest](), "", err
	}
	return dir, file, joinLocalDirDest(dir, file), nil
}

func resolveTargetDir(raw string, workDir, homeDir, defaultStateDir pathalg.LocalDir) (pathalg.LocalDir, error) {
	if strings.TrimSpace(raw) == "" {
		return defaultStateDir, nil
	}
	dir, err := resolveDirPath(raw, workDir, homeDir)
	if err != nil {
		return algebraic.Zero[pathalg.LocalDir](), i18n.WrapS(errCLIUsage, err, i18n.KeyMigrateCLIInvalidFlagValue, i18n.Str("flag", "--target-dir"), i18n.BoundStr("value", raw))
	}
	return dir, nil
}

func readScopedRegularFileBounded(
	ctx context.Context,
	scopedFS ports.ScopedRootFS,
	dir pathalg.LocalDir,
	file pathalg.LocalRootedDest,
	maxBytes int64,
	displayPath string,
) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	limits, err := ports.NewReadLimits(maxBytes)
	if err != nil {
		return nil, err
	}
	var raw []byte
	ioErr := scopedFS.WithRoot(dir, func(root ports.RootHandle) error {
		info, sErr := root.Lstat(file)
		if sErr != nil {
			return sErr
		}
		if info.IsSymlink() || !info.IsRegular() {
			return i18n.EF(ports.ErrSymlinkRejected, i18n.KeyMigrateSchemaSymlinkRejected,
				i18n.BoundStr("artifact", file.String()), i18n.BoundStr("dir", dir.String()))
		}
		if info.Size() > maxBytes {
			return i18n.EF(ports.ErrLimitExceeded, i18n.KeyMigrateCLIIOTooLarge,
				i18n.BoundStr("path", displayPath), i18n.Int64("max", maxBytes))
		}
		raw, sErr = root.ReadAllBounded(file, limits)
		return sErr
	})
	if ioErr != nil {
		if errors.Is(ioErr, ports.ErrNotFound) {
			return nil, i18n.EF(ports.ErrNotFound, i18n.KeyMigrateCLISourceNotFound, i18n.BoundStr("path", displayPath))
		}
		if errors.Is(ioErr, ports.ErrLimitExceeded) {
			return nil, i18n.EF(ports.ErrLimitExceeded, i18n.KeyMigrateCLIIOTooLarge,
				i18n.BoundStr("path", displayPath), i18n.Int64("max", maxBytes))
		}
		return nil, ioErr
	}
	return raw, nil
}

func (rt *cliRuntime) buildInteraction(jsonOut bool) (ports.InteractionPort, error) {
	if rt.deps.Interaction != nil {
		return rt.deps.Interaction, nil
	}
	ui, err := buildDefaultInteraction(rt.stdin, rt.stderr, rt.deps.IsTTY, rt.loc)
	if err != nil {
		return nil, err
	}
	ui.SetColorPolicy(rt.colorPolicy(jsonOut))
	return ui, nil
}

func (rt *cliRuntime) prompterStreamTTY() bool {
	if rt.deps.IsTTY != nil {
		return *rt.deps.IsTTY
	}
	if rt.deps.Prompter != nil {
		return rt.deps.Prompter.IsInteractive()
	}
	return sys.IsStreamTTY(rt.stdin) && sys.IsStreamTTY(rt.stderr)
}

func buildDefaultInteraction(in io.Reader, out io.Writer, forceTTY *bool, loc *i18n.Localizer) (*interact.Interaction, error) {
	if forceTTY != nil {
		return interact.NewStreamInteraction(interact.StreamSpec{
			In:          in,
			Out:         out,
			Interactive: *forceTTY,
			Localizer:   loc,
		})
	}
	inFile, inOK := in.(*os.File)
	outFile, outOK := out.(*os.File)
	if inOK && outOK && inFile != nil && outFile != nil {
		if inFile == os.Stdin {
			ui := interact.NewTTYInteractionWithOut(outFile)
			ui.SetLocalizer(loc)
			return ui, nil
		}
		ui, err := interact.NewFileInteraction(inFile, outFile)
		if err != nil {
			return nil, err
		}
		ui.SetLocalizer(loc)
		return ui, nil
	}
	return interact.NewStreamInteraction(interact.StreamSpec{
		In:          in,
		Out:         out,
		Interactive: false,
		Localizer:   loc,
	})
}

func (rt *cliRuntime) buildPrompter(isTTY bool) wizard.Prompter {
	if rt.deps.Prompter != nil {
		return rt.deps.Prompter
	}
	fallback := wizard.NewLinePrompter(rt.stdin, rt.stderr, isTTY).WithLocalizer(rt.loc)
	term := buildCancelableStdinTerminal(rt.stdin, rt.stderr)
	if term == nil {
		return fallback
	}
	return &cancelableLinePrompter{
		term:     term,
		in:       rt.stdin,
		out:      rt.stderr,
		isTTY:    isTTY,
		loc:      rt.loc,
		fallback: fallback,
	}
}

func buildCancelableStdinTerminal(in io.Reader, out io.Writer) *sys.Terminal {
	inFile, ok := in.(*os.File)
	if !ok || inFile == nil {
		return nil
	}
	if inFile == os.Stdin {
		return sys.NewSystemTerminal()
	}
	outFile, outOK := out.(*os.File)
	if !outOK || outFile == nil {
		outFile = inFile
	}
	term, err := sys.NewFileTerminal(inFile, outFile)
	if err != nil {
		return nil
	}
	return term
}

var _ wizard.Prompter = (*cancelableLinePrompter)(nil)

type cancelableLinePrompter struct {
	term     *sys.Terminal
	in       io.Reader
	out      io.Writer
	isTTY    bool
	loc      *i18n.Localizer
	fallback *wizard.LinePrompter
}

func (p *cancelableLinePrompter) IsInteractive() bool {
	return p != nil && p.isTTY && p.in != nil && p.out != nil
}

func (p *cancelableLinePrompter) Confirm(ctx context.Context, prompt string, defaultYes bool) (bool, error) {
	var ans bool
	err := p.withPrompter(ctx, func(inner wizard.Prompter) error {
		var cErr error
		ans, cErr = inner.Confirm(ctx, prompt, defaultYes)
		return cErr
	})
	return ans, err
}

func (p *cancelableLinePrompter) Choose(ctx context.Context, prompt string, options []string) (int, error) {
	idx := -1
	err := p.withPrompter(ctx, func(inner wizard.Prompter) error {
		var cErr error
		idx, cErr = inner.Choose(ctx, prompt, options)
		return cErr
	})
	return idx, err
}

func (p *cancelableLinePrompter) InputLine(ctx context.Context, prompt string) (string, error) {
	var line string
	err := p.withPrompter(ctx, func(inner wizard.Prompter) error {
		var cErr error
		line, cErr = inner.InputLine(ctx, prompt)
		return cErr
	})
	return line, err
}

func (p *cancelableLinePrompter) withPrompter(ctx context.Context, fn func(wizard.Prompter) error) error {
	if ctx == nil {
		return fn(p.fallback)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if !p.IsInteractive() {
		return wizard.ErrNonInteractiveBlocked
	}
	return p.term.WrapCancelableStdin(ctx, p.in, func(stdin io.Reader) error {
		if _, ok := stdin.(ports.ContextReader); ok {
			return fn(wizard.NewLinePrompter(stdin, p.out, p.isTTY).WithLocalizer(p.loc))
		}
		return fn(p.fallback)
	})
}
