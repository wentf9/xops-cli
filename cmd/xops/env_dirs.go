package main

import (
	"strings"

	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/host/pathwire"
	"github.com/wentf9/xops-cli/internal/i18n"
)

const (
	xopsHomeEnvKey       = "XOPS_HOME"
	xopsConfigDirEnvKey  = "XOPS_CONFIG_DIR"
	defaultStateDirName  = ".xops"
	legacyConfigFileName = "xops_config.yaml"
)

func resolveHostDirs(env ports.EnvPort) (homeDir, stateDir pathalg.LocalDir, localID ports.LocalIdentityInfo, err error) {
	localID, err = env.LookupLocalIdentity()
	if err != nil {
		return homeDir, stateDir, localID, i18n.Wrap(err, i18n.KeyCmdResolveDirFailed, i18n.Msg("target", i18n.NewMessage(i18n.KeyCmdTargetLocalIdentity)))
	}
	homeDir, err = pathalg.ParseLocalDir(localID.HomeDir())
	if err != nil {
		return homeDir, stateDir, localID, i18n.Wrap(err, i18n.KeyCmdInvalidDirPath, i18n.Msg("target", i18n.NewMessage(i18n.KeyCmdTargetHomeDir)), i18n.BoundStr("path", localID.HomeDir()))
	}
	if rawHome, ok := env.LookupEnv(xopsHomeEnvKey); ok && strings.TrimSpace(rawHome) != "" {
		workDir, _ := resolveWorkDir()
		stateDir, err = pathwire.ResolveDirUnderBase(rawHome, "", workDir, homeDir)
		if err != nil {
			return homeDir, stateDir, localID, i18n.Wrap(err, i18n.KeyCmdInvalidDirPath, i18n.Str("target", xopsHomeEnvKey), i18n.BoundStr("path", rawHome))
		}
		return homeDir, stateDir, localID, nil
	}
	stateDir, err = homeDir.JoinComponent(defaultStateDirName)
	if err != nil {
		return homeDir, stateDir, localID, i18n.Wrap(err, i18n.KeyCmdResolveDirFailed, i18n.Msg("target", i18n.NewMessage(i18n.KeyCmdTargetDefaultStateDir)))
	}
	return homeDir, stateDir, localID, nil
}

func detectLegacyConfigPath(
	scopedFS ports.ScopedRootFS,
	env ports.EnvPort,
	stateDir, homeDir pathalg.LocalDir,
) string {
	if p, err := statLegacyConfigInDir(scopedFS, stateDir); err == nil && p != "" {
		return p
	}
	if env == nil {
		return ""
	}
	rawCfgDir, ok := env.LookupEnv(xopsConfigDirEnvKey)
	if !ok || strings.TrimSpace(rawCfgDir) == "" {
		return ""
	}
	workDir, _ := resolveWorkDir()
	cfgDir, err := pathwire.ResolveDirUnderBase(rawCfgDir, "", workDir, homeDir)
	if err != nil || cfgDir.Equal(stateDir) {
		return ""
	}
	if p, err := statLegacyConfigInDir(scopedFS, cfgDir); err == nil && p != "" {
		return p
	}
	return ""
}

func statLegacyConfigInDir(scopedFS ports.ScopedRootFS, dir pathalg.LocalDir) (string, error) {
	if scopedFS == nil || !dir.IsValid() {
		return "", nil
	}
	legacyDest, err := pathalg.ParseLocalRootedDest(legacyConfigFileName)
	if err != nil {
		return "", err
	}
	found := false
	statErr := scopedFS.WithRoot(dir, func(root ports.RootHandle) error {
		info, sErr := root.Lstat(legacyDest)
		if sErr != nil {
			return sErr
		}
		found = info.IsValid() && info.Mode().IsRegular()
		return nil
	})
	if statErr != nil {
		return "", statErr
	}
	if !found {
		return "", nil
	}
	return pathwire.JoinLocalDirDestString(dir, legacyDest), nil
}
