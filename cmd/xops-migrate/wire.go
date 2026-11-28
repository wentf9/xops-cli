package main

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"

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

var _ ports.EnvPort = (*homeAwareEnv)(nil)

// homeAwareEnv 包装基础 EnvPort，使 HOME（Unix）或 USERPROFILE/HOME（Windows）覆盖生效于 LookupLocalIdentity().HomeDir()。
//
//xops:opaque
//xops:failclosed
type homeAwareEnv struct {
	base  ports.EnvPort
	valid bool
}

func newHomeAwareEnv(base ports.EnvPort) *homeAwareEnv {
	if base == nil {
		return &homeAwareEnv{}
	}
	return &homeAwareEnv{base: base, valid: true}
}

func (e *homeAwareEnv) LookupEnv(key string) (string, bool) {
	if e == nil || !e.valid {
		return "", false
	}
	return e.base.LookupEnv(key)
}

func (e *homeAwareEnv) Environ() map[string]string {
	if e == nil || !e.valid {
		return nil
	}
	return e.base.Environ()
}

func (e *homeAwareEnv) LookupLocalIdentity() (ports.LocalIdentityInfo, error) {
	if e == nil || !e.valid {
		return zeroVal[ports.LocalIdentityInfo](), i18n.EF(ports.ErrInvalidArgument, i18n.KeyCmdEnvNotInitialized)
	}
	id, err := e.base.LookupLocalIdentity()
	if err != nil {
		return zeroVal[ports.LocalIdentityInfo](), err
	}
	envHome := lookupHomeDirOverride(e.base)
	if envHome == "" || envHome == id.HomeDir() {
		return id, nil
	}
	return ports.NewLocalIdentityInfo(ports.LocalIdentityInfoSpec{
		LocalHost: id.LocalHost(),
		LocalUser: id.LocalUser(),
		LocalUID:  id.LocalUID(),
		HomeDir:   envHome,
	})
}

func resolveEnvPort(explicit ports.EnvPort) ports.EnvPort {
	if explicit != nil {
		return newHomeAwareEnv(explicit)
	}
	return newHomeAwareEnv(sys.NewSystemEnv())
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
	abs, err := filepath.Abs(".")
	if err != nil {
		return zeroVal[pathalg.LocalDir](), i18n.Wrap(err, i18n.KeyCmdResolveDirFailed, i18n.Msg("target", i18n.NewMessage(i18n.KeyCmdTargetWorkingDir)))
	}
	return pathalg.ParseLocalDir(abs)
}

func (rt *cliRuntime) resolveHostDirs() (homeDir, defaultStateDir pathalg.LocalDir, err error) {
	id, idErr := rt.env.LookupLocalIdentity()
	if idErr != nil {
		return homeDir, defaultStateDir, i18n.Wrap(idErr, i18n.KeyCmdResolveDirFailed, i18n.Msg("target", i18n.NewMessage(i18n.KeyCmdTargetLocalIdentity)))
	}
	homeDir, err = pathalg.ParseLocalDir(id.HomeDir())
	if err != nil {
		return homeDir, defaultStateDir, i18n.Wrap(err, i18n.KeyCmdInvalidDirPath, i18n.Msg("target", i18n.NewMessage(i18n.KeyCmdTargetHomeDir)), i18n.BoundStr("path", id.HomeDir()))
	}
	if rawHome, ok := rt.env.LookupEnv(envXopsHome); ok && strings.TrimSpace(rawHome) != "" {
		expanded := expandTildePrefix(strings.TrimSpace(rawHome), homeDir)
		defaultStateDir, err = pathalg.ParseLocalDir(expanded)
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
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return zeroVal[pathalg.LocalDir](), pathalg.ErrInvalidLocalDir
	}
	expanded := expandTildePrefix(trimmed, homeDir)
	if filepath.IsAbs(expanded) {
		return pathalg.ParseLocalDir(expanded)
	}
	if rel, err := pathalg.ParseLocalRootedDest(expanded); err == nil && baseDir.IsValid() {
		return joinLocalDirSegments(baseDir, rel.Segments())
	}
	if baseDir.IsValid() {
		cleaned := filepath.Clean(filepath.Join(baseDir.String(), expanded))
		return pathalg.ParseLocalDir(cleaned)
	}
	return pathalg.ParseLocalDir(expanded)
}

func joinLocalDirSegments(base pathalg.LocalDir, segs []string) (pathalg.LocalDir, error) {
	cur := base
	for _, seg := range segs {
		var err error
		cur, err = cur.JoinComponent(seg)
		if err != nil {
			return zeroVal[pathalg.LocalDir](), err
		}
	}
	return cur, nil
}

func expandTildePrefix(raw string, homeDir pathalg.LocalDir) string {
	if !homeDir.IsValid() {
		return raw
	}
	if raw == "~" {
		return homeDir.String()
	}
	if strings.HasPrefix(raw, "~/") || strings.HasPrefix(raw, `~\`) {
		return strings.TrimRight(homeDir.String(), `/\`) + "/" + raw[2:]
	}
	return raw
}

func joinLocalDirDest(dir pathalg.LocalDir, dest pathalg.LocalRootedDest) string {
	if joined, err := dir.JoinDest(dest); err == nil {
		return joined.String()
	}
	return strings.TrimRight(dir.String(), "/") + "/" + dest.String()
}

// resolveLegacySourceLocation 按显式参数 -> XOPS_CONFIG_PATH -> XOPS_CONFIG_DIR -> XOPS_HOME/~/.xops 解析旧配置路径。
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
			return zeroVal[pathalg.LocalDir](), zeroVal[pathalg.LocalRootedDest](), "", err
		}
		return defaultConfigInDir(cfgDir)
	}
	return defaultConfigInDir(defaultStateDir)
}

func splitDisplayPath(raw string, baseDir, homeDir pathalg.LocalDir, flagLabel string) (pathalg.LocalDir, pathalg.LocalRootedDest, string, error) {
	dir, file, err := apply.SplitScopedFilePath(raw, baseDir, homeDir)
	if err != nil {
		return zeroVal[pathalg.LocalDir](), zeroVal[pathalg.LocalRootedDest](), "", i18n.WrapS(errCLIUsage, err, i18n.KeyMigrateCLIInvalidFlagValue, i18n.BoundStr("flag", flagLabel), i18n.BoundStr("value", raw))
	}
	return dir, file, joinLocalDirDest(dir, file), nil
}

func defaultConfigInDir(dir pathalg.LocalDir) (pathalg.LocalDir, pathalg.LocalRootedDest, string, error) {
	file, err := pathalg.ParseLocalRootedDest(legacyschema.LegacyConfigFileName)
	if err != nil {
		return zeroVal[pathalg.LocalDir](), zeroVal[pathalg.LocalRootedDest](), "", err
	}
	return dir, file, joinLocalDirDest(dir, file), nil
}

func resolveTargetDir(raw string, workDir, homeDir, defaultStateDir pathalg.LocalDir) (pathalg.LocalDir, error) {
	if strings.TrimSpace(raw) == "" {
		return defaultStateDir, nil
	}
	dir, err := resolveDirPath(raw, workDir, homeDir)
	if err != nil {
		return zeroVal[pathalg.LocalDir](), i18n.WrapS(errCLIUsage, err, i18n.KeyMigrateCLIInvalidFlagValue, i18n.Str("flag", "--target-dir"), i18n.BoundStr("value", raw))
	}
	return dir, nil
}

// readScopedRegularFileBounded 经 ScopedRootFS 严格只读检查常规文件（拒符号链接）并有界读取字节。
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

func (rt *cliRuntime) buildInteraction() (ports.InteractionPort, bool, error) {
	if rt.deps.Interaction != nil {
		isTTY := rt.deps.Interaction.CanInteract()
		if rt.deps.IsTTY != nil {
			isTTY = *rt.deps.IsTTY
		}
		return rt.deps.Interaction, isTTY, nil
	}
	ui, err := buildDefaultInteraction(rt.stdin, rt.stderr, rt.deps.IsTTY, rt.loc)
	if err != nil {
		return nil, false, err
	}
	isTTY := ui.CanInteract()
	if rt.deps.IsTTY != nil {
		isTTY = *rt.deps.IsTTY
	}
	return ui, isTTY, nil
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
			ui := interact.NewTTYInteraction()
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
	return wizard.NewLinePrompter(rt.stdin, rt.stderr, isTTY).WithLocalizer(rt.loc)
}
