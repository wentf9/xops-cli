package vault

import (
	"context"

	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/ports"
)

// disabledVault 对应 YAML vNext vault.stores.<name>.kind="none" 的显式禁用存储槽位，
// 零状态、零副作用，对全部合法读写删请求均严格失败关闭返回 ports.ErrUnsupported。
type disabledVault struct{}

var _ ports.SecretVault = disabledVault{}

// NewDisabledVault 返回零配置禁用凭据库占位后端（对应 vault.stores.<name>.kind="none"）：
// 对合法入参的 WithSecret / PutAndVerify / Delete 均失败关闭返回 ports.ErrUnsupported。
func NewDisabledVault() ports.SecretVault {
	return disabledVault{}
}

// WithSecret 校验上下文、回调与凭据引用后严格失败关闭返回 ports.ErrUnsupported。
//
//xops:syncclosure
//xops:borrowed
func (disabledVault) WithSecret(ctx context.Context, ref secret.Ref, fn func(box *secret.SecretBox) error) error {
	if ctx == nil {
		return ports.ErrNilContext
	}
	if fn == nil {
		return ports.ErrNilCallback
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if !ref.IsValid() {
		return ports.ErrInvalidArgument
	}
	return ports.ErrUnsupported
}

// PutAndVerify 校验上下文、凭据引用与 SecretBox 后严格失败关闭返回 ports.ErrUnsupported。
func (disabledVault) PutAndVerify(
	ctx context.Context,
	ref secret.Ref,
	//xops:borrowed
	box *secret.SecretBox,
) error {
	if ctx == nil {
		return ports.ErrNilContext
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if !ref.IsValid() || !box.IsValid() {
		return ports.ErrInvalidArgument
	}
	return ports.ErrUnsupported
}

// Delete 校验上下文与凭据引用后严格失败关闭返回 ports.ErrUnsupported。
func (disabledVault) Delete(ctx context.Context, ref secret.Ref) error {
	if ctx == nil {
		return ports.ErrNilContext
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if !ref.IsValid() {
		return ports.ErrInvalidArgument
	}
	return ports.ErrUnsupported
}
