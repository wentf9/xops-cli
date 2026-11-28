package main

import (
	"context"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/host/openssh"
	"github.com/wentf9/xops-cli/internal/i18n"
)

const (
	xopsHomeEnvKey       = "XOPS_HOME"
	xopsConfigDirEnvKey  = "XOPS_CONFIG_DIR"
	defaultStateDirName  = ".xops"
	defaultSSHDirName    = ".ssh"
	defaultSSHConfigName = "config"
	legacyConfigFileName = "xops_config.yaml"
)

// 编译期契约断言：确保组合根内的环境包装器完整满足 ports.EnvPort。
var _ ports.EnvPort = (*homeAwareEnv)(nil)

// homeAwareEnv 包装 sys.SystemEnv，在进程环境显式提供 HOME（Unix）或 USERPROFILE/HOME（Windows）时
// 同步修正 LookupLocalIdentity().HomeDir()，确保 ~/.ssh、known_hosts 与 ~ 模板展开与用户会话环境一致。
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

func zeroVal[T any]() (z T) { return z }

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
		stateDir, err = pathalg.ParseLocalDir(strings.TrimSpace(rawHome))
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

func buildOpenSSHSource(
	ctx context.Context,
	overridePath string,
	homeDir pathalg.LocalDir,
	localID ports.LocalIdentityInfo,
	scopedFS ports.ScopedRootFS,
	readFS ports.OperatorReadFS,
) (ports.OpenSSHConfigSource, error) {
	trimmed := strings.TrimSpace(overridePath)
	if strings.EqualFold(trimmed, "none") {
		return nil, nil
	}
	cfgPath, err := resolveOpenSSHConfigPath(trimmed, homeDir)
	if err != nil {
		return nil, err
	}
	if trimmed != "" {
		// 显式 `-F <configfile>` 严格失败关闭：文件不存在、为目录或不可读时立即拒绝，
		// 绝不静默退化为忽略安全选项（默认 ~/.ssh/config 仍保持可选）。
		if err := readFS.WithOperatorRead(ctx, cfgPath, pathalg.SymlinkFollowOperatorSource, func(ports.BoundedReadHandle, int64) error {
			return nil
		}); err != nil {
			return nil, i18n.Wrap(err, i18n.KeyCmdOpenSSHConfigUnreadable, i18n.BoundStr("path", overridePath))
		}
	}
	return openssh.NewConfigSource(openssh.SourceSpec{
		ConfigPath:    cfgPath,
		HomeDir:       homeDir.String(),
		LocalIdentity: algebraic.Some(localID),
		Reader:        readFS,
		ScopedFS:      scopedFS,
		SymlinkPolicy: pathalg.SymlinkFollowOperatorSource,
	})
}

func resolveOpenSSHConfigPath(override string, homeDir pathalg.LocalDir) (pathalg.LocalSourcePath, error) {
	if override == "" {
		sshDir, err := homeDir.JoinComponent(defaultSSHDirName)
		if err != nil {
			return zeroVal[pathalg.LocalSourcePath](), i18n.Wrap(err, i18n.KeyCmdResolveDirFailed, i18n.Msg("target", i18n.NewMessage(i18n.KeyCmdTargetDefaultSSHDir)))
		}
		joined, err := sshDir.JoinComponent(defaultSSHConfigName)
		if err != nil {
			return zeroVal[pathalg.LocalSourcePath](), i18n.Wrap(err, i18n.KeyCmdResolveDirFailed, i18n.Msg("target", i18n.NewMessage(i18n.KeyCmdTargetDefaultSSHConfig)))
		}
		return pathalg.ParseLocalSourcePath(joined.String())
	}
	expanded := expandTildePrefix(override, homeDir)
	p, err := pathalg.ParseLocalSourcePath(expanded)
	if err != nil {
		return zeroVal[pathalg.LocalSourcePath](), i18n.Wrap(err, i18n.KeyCmdInvalidDirPath, i18n.Msg("target", i18n.NewMessage(i18n.KeyCmdTargetOpenSSHConfig)), i18n.BoundStr("path", override))
	}
	return p, nil
}

// detectLegacyConfigPath 经 ScopedRootFS 对 XOPS_HOME（stateDir）与旧环境变量 XOPS_CONFIG_DIR（若设置且合法）
// 下的 xops_config.yaml 执行文件名级只读 Lstat 探测（ADR-018 §4，仅接受常规文件，拒绝目录与符号链接）：
// 绝不调用 Open、绝不读取任何字节、绝不解析旧 YAML、绝不创建目录或旁路锁文件。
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
	cfgDir, err := pathalg.ParseLocalDir(expandTildePrefix(strings.TrimSpace(rawCfgDir), homeDir))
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
	return joinLocalDirDestString(dir, legacyDest), nil
}
