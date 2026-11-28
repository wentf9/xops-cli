package legacyschema

import (
	"context"
	"errors"

	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/i18n"
)

// DetectLegacySchemaV1 仅通过 ports.ScopedRootFS 在指定目录 dir 内执行文件名级只读 Lstat，
// 按确定性顺序检测旧版 Schema v1 遗留文件（secret.key、xops_passwords.json）：
//   - 若目标目录不存在，返回 (false, "", nil)；
//   - 若存在常规文件 secret.key 或 xops_passwords.json，返回 (true, 文件名, nil)；
//   - 若任一遗留文件名为符号链接或非常规文件（如目录），严格失败关闭并返回包装
//     ErrLegacySchemaV1Unsupported 的错误；
//   - 全程不调用 Open/Read 且不产生任何 .lock 旁路锁文件。
func DetectLegacySchemaV1(ctx context.Context, scopedFS ports.ScopedRootFS, dir pathalg.LocalDir) (bool, string, error) {
	if ctx == nil {
		return false, "", i18n.EF(ErrInvalidLegacyConfig, i18n.KeyMigrateSchemaNilContext)
	}
	if err := ctx.Err(); err != nil {
		return false, "", err
	}
	if scopedFS == nil {
		return false, "", i18n.EF(ErrInvalidLegacyConfig, i18n.KeyMigrateSchemaNilFS)
	}
	if !dir.IsValid() {
		return false, "", i18n.EF(ErrInvalidLegacyConfig, i18n.KeyMigrateSchemaInvalidField,
			i18n.Str("field", "dir"), i18n.Str("section", "detect"))
	}

	var detected bool
	var artifact string
	err := scopedFS.WithRoot(dir, func(root ports.RootHandle) error {
		found, name, probeErr := probeLegacyV1Artifacts(ctx, root, dir.String())
		if probeErr != nil {
			return probeErr
		}
		detected = found
		artifact = name
		return nil
	})
	if err != nil {
		if errors.Is(err, ports.ErrNotFound) {
			return false, "", nil
		}
		if errors.Is(err, ErrLegacySchemaV1Unsupported) || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return false, "", err
		}
		return false, "", i18n.Wrap(err, i18n.KeyMigrateSchemaDetectFailed, i18n.BoundStr("dir", dir.String()))
	}
	return detected, artifact, nil
}

func probeLegacyV1Artifacts(ctx context.Context, root ports.RootHandle, dirText string) (bool, string, error) {
	artifacts := [2]string{LegacySchemaV1KeyFile, LegacySchemaV1PasswordsFile}
	for _, name := range artifacts {
		if err := ctx.Err(); err != nil {
			return false, "", err
		}
		dest, parseErr := pathalg.ParseLocalRootedDest(name)
		if parseErr != nil {
			return false, "", i18n.Wrap(parseErr, i18n.KeyMigrateSchemaDetectFailed, i18n.BoundStr("dir", dirText))
		}
		info, statErr := root.Lstat(dest)
		if errors.Is(statErr, ports.ErrNotFound) {
			continue
		}
		if statErr != nil {
			return false, "", i18n.Wrap(statErr, i18n.KeyMigrateSchemaDetectFailed, i18n.BoundStr("dir", dirText))
		}
		if info.IsSymlink() || !info.IsRegular() {
			return false, "", i18n.EF(ErrLegacySchemaV1Unsupported, i18n.KeyMigrateSchemaSymlinkRejected,
				i18n.Str("artifact", name), i18n.BoundStr("dir", dirText))
		}
		return true, name, nil
	}
	return false, "", nil
}
