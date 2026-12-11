package main

import (
	"context"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/osfs"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/entry/cli"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/host/sys"
	"github.com/wentf9/xops-cli/internal/host/sys/updater"
	"github.com/wentf9/xops-cli/internal/i18n"
)

func buildUpgradeHook(buildInfo cli.BuildInfo, env ports.EnvPort) cli.UpgradeRunner {
	return func(ctx context.Context, req cli.UpgradeRequest) (cli.UpgradeResult, error) {
		return runUpgradeWithDeps(ctx, req, buildInfo, env, updater.Config{})
	}
}

func runUpgradeWithDeps(
	ctx context.Context,
	req cli.UpgradeRequest,
	buildInfo cli.BuildInfo,
	env ports.EnvPort,
	overrides updater.Config,
) (cli.UpgradeResult, error) {
	if ctx == nil {
		return cli.UpgradeResult{}, ports.ErrNilContext
	}
	if err := ctx.Err(); err != nil {
		return cli.UpgradeResult{}, err
	}
	if err := validateUpgradeRequestUsage(req); err != nil {
		return cli.UpgradeResult{}, err
	}
	if env == nil {
		env = sys.NewHomeAwareEnv(sys.NewSystemEnv())
	}
	homeDir, stateDir, _, err := resolveHostDirs(env)
	if err != nil {
		return cli.UpgradeResult{}, err
	}
	cfg := fillUpgradeConfigDefaults(overrides, buildInfo.Normalized(), env, homeDir, stateDir)
	up, err := updater.NewUpgrader(cfg)
	if err != nil {
		return cli.UpgradeResult{}, err
	}
	res, runErr := up.Run(ctx, updater.Request{
		CheckOnly: req.CheckOnly,
		Version:   req.Version,
		Repo:      req.Repo,
		Force:     req.Force,
	})
	return projectUpgradeResult(res), runErr
}

func validateUpgradeRequestUsage(req cli.UpgradeRequest) error {
	if rawRepo := strings.TrimSpace(req.Repo); rawRepo != "" {
		if _, err := updater.ValidateRepo(rawRepo); err != nil {
			return i18n.EF(clikit.ErrUsage, i18n.KeyHostUpdaterInvalidRepo, i18n.BoundStr("repo", rawRepo))
		}
	}
	if rawVer := strings.TrimSpace(req.Version); rawVer != "" {
		if _, err := updater.NormalizeTag(rawVer); err != nil {
			return i18n.EF(clikit.ErrUsage, i18n.KeyHostUpdaterInvalidVersion, i18n.BoundStr("version", rawVer))
		}
	}
	return nil
}

func fillUpgradeConfigDefaults(
	cfg updater.Config,
	normBuild cli.BuildInfo,
	env ports.EnvPort,
	homeDir, stateDir pathalg.LocalDir,
) updater.Config {
	if cfg.CurrentVersion == "" {
		cfg.CurrentVersion = normBuild.Version
	}
	if cfg.CurrentCommit == "" {
		cfg.CurrentCommit = normBuild.Commit
	}
	if cfg.ScopedFS == nil {
		cfg.ScopedFS = osfs.NewScopedRootFS()
	}
	if cfg.Env == nil {
		cfg.Env = env
	}
	if cfg.Clock == nil {
		cfg.Clock = sys.NewSystemClock()
	}
	if cfg.Entropy == nil {
		cfg.Entropy = sys.NewCryptoEntropy()
	}
	if !cfg.HomeDir.IsValid() {
		cfg.HomeDir = homeDir
	}
	if !cfg.StateDir.IsValid() {
		cfg.StateDir = stateDir
	}
	return cfg
}

func projectUpgradeResult(res updater.Result) cli.UpgradeResult {
	return cli.UpgradeResult{
		Action:                res.Action,
		Channel:               res.Channel.String(),
		CurrentVersion:        res.CurrentVersion,
		TargetVersion:         res.TargetVersion,
		UpdateAvailable:       res.UpdateAvailable,
		Repo:                  res.Repo,
		BinaryPath:            res.BinaryPath,
		AssetName:             res.AssetName,
		SHA256:                res.SHA256,
		ReleaseURL:            res.ReleaseURL,
		PackageManagerCommand: res.PackageManagerCommand,
	}
}
