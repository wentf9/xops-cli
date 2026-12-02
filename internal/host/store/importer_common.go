package store

import (
	"context"
	"errors"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/i18n"
)

func validateOptionalBoundedLimit64(val, maxVal int64, label string) error {
	if val == 0 {
		return nil
	}
	if val < 0 || val > maxVal {
		return i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostLimitOutOfRange,
			i18n.Str("field", label), i18n.Int64("value", val), i18n.Int64("max", maxVal))
	}
	return nil
}

func validateOptionalBoundedLimitInt(val, maxVal int, label string) error {
	if val == 0 {
		return nil
	}
	if val < 0 || val > maxVal {
		return i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostLimitOutOfRange,
			i18n.Str("field", label), i18n.Int("value", val), i18n.Int("max", maxVal))
	}
	return nil
}

// validateImportFileArgs 执行 FileFormatImporter.ImportFile 的统一前置守卫：
// 依次核验上下文与组件就绪、路径有效、FileImportOptions 有效以及已注入 OperatorReadFS（未注入时失败关闭返回 ports.ErrUnsupported）。
func validateImportFileArgs(
	ctx context.Context,
	valid bool,
	component, format string,
	readFS ports.OperatorReadFS,
	path pathalg.LocalSourcePath,
	opts ports.FileImportOptions,
) error {
	if err := checkCtxReady(ctx, valid, component); err != nil {
		return err
	}
	if !path.IsValid() {
		return i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostInvalidField, i18n.Str("field", "path"))
	}
	if !opts.IsValid() {
		return i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostInvalidField, i18n.Str("field", "file_import_options"))
	}
	if readFS == nil {
		return i18n.EF(ports.ErrUnsupported, i18n.KeyHostStoreImportFileUnsupported, i18n.Str("format", format))
	}
	return nil
}

// resolveStreamSyncSourceKey 校验流式导入的 sourceName：
// 空串表示无作用域（返回 "" 且不附带 SyncSource）；非空串经 inventory.NewSyncScope 严格校验并归一化返回规范 SourceKey。
func resolveStreamSyncSourceKey(format, sourceName string) (string, error) {
	if sourceName == "" {
		return "", nil
	}
	scope, err := inventory.NewSyncScope(format, sourceName)
	if err != nil {
		return "", domi18n.WrapSentinel(ports.ErrInvalidArgument, err)
	}
	return scope.SourceKey(), nil
}

// resolveFileSyncSourceKey 计算离线文件导入的规范根同步作用域键：优先采用显式 opts.SyncSourceKey()，否则回退规范根文件路径。
func resolveFileSyncSourceKey(path pathalg.LocalSourcePath, opts ports.FileImportOptions) string {
	if k := opts.SyncSourceKey(); k != "" {
		return k
	}
	return path.String()
}

// buildOptionalSyncSource 在 sourceKey 非空时构造不可变 SyncSource；空串返回 None。
func buildOptionalSyncSource(format, sourceKey, externalID, originFile string) (algebraic.Option[inventory.SyncSource], error) {
	if sourceKey == "" {
		return algebraic.None[inventory.SyncSource](), nil
	}
	ss, err := inventory.NewSyncSource(inventory.SyncSourceSpec{
		Format:     format,
		SourceKey:  sourceKey,
		ExternalID: externalID,
		OriginFile: originFile,
	})
	if err != nil {
		return algebraic.None[inventory.SyncSource](), err
	}
	return algebraic.Some(ss), nil
}

func buildImportedHostIdentity(
	nid inventory.NodeID,
	ep netaddr.Endpoint,
	user option.Username,
	auth inventory.AuthMethod,
	syncSrc algebraic.Option[inventory.SyncSource],
) (h inventory.Host, id inventory.Identity, err error) {
	hid, err := inventory.ParseHostID(deriveScopedEntityID("host-", nid))
	if err != nil {
		return h, id, err
	}
	iid, err := inventory.ParseIdentityID(deriveScopedEntityID("ident-", nid))
	if err != nil {
		return h, id, err
	}
	if h, err = inventory.NewHost(inventory.HostSpec{ID: hid, Endpoint: ep, SyncSource: syncSrc}); err != nil {
		return h, id, err
	}
	id, err = inventory.NewIdentity(inventory.IdentitySpec{ID: iid, User: user, Auth: auth, SyncSource: syncSrc})
	return h, id, err
}

// readBoundedOperatorFile 通过 ports.OperatorReadFS 有界只读读取操作员本地源文件；
// 根文件缺失时返回包装 ports.ErrNotFound 的结构化 KeyHostPathNotFound 错误。
func readBoundedOperatorFile(
	ctx context.Context,
	readFS ports.OperatorReadFS,
	path pathalg.LocalSourcePath,
	policy pathalg.SymlinkPolicy,
	maxBytes int64,
) ([]byte, error) {
	var data []byte
	err := readFS.WithOperatorRead(ctx, path, policy, func(r ports.BoundedReadHandle, size int64) error {
		if size > maxBytes {
			return i18n.EF(ports.ErrLimitExceeded, i18n.KeyHostSizeExceedsLimit, i18n.Int64("max", maxBytes))
		}
		buf, rErr := readBoundedStream(r, maxBytes)
		if rErr != nil {
			return rErr
		}
		data = buf
		return nil
	})
	if errors.Is(err, ports.ErrNotFound) {
		return nil, i18n.EF(ports.ErrNotFound, i18n.KeyHostPathNotFound, i18n.BoundStr("path", path.String()))
	}
	if err != nil {
		return nil, err
	}
	return data, nil
}

func appendImportWarning(spec *inventory.ImportBundleSpec, code, subject, msg string) {
	if w, err := inventory.NewImportWarning(code, subject, msg); err == nil {
		spec.Warnings = append(spec.Warnings, w)
	}
}

func appendLocalizedImportWarning(spec *inventory.ImportBundleSpec, code, subject string, msg domi18n.Message) {
	if w, err := inventory.NewLocalizedImportWarning(code, subject, msg); err == nil {
		spec.Warnings = append(spec.Warnings, w)
	}
}
