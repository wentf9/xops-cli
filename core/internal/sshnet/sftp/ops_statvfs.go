package sftp

import (
	"context"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/ports"
)

func (c *Client) StatVFS(ctx context.Context, p pathalg.RemotePath) (ports.RemoteStatVFS, error) {
	if err := c.checkPathOp(ctx, p); err != nil {
		return algebraic.Zero[ports.RemoteStatVFS](), err
	}
	if !c.hasStatVFS {
		return algebraic.Zero[ports.RemoteStatVFS](), ports.ErrUnsupported
	}
	_, wirePath, err := c.resolveWirePath(ctx, p)
	if err != nil {
		return algebraic.Zero[ports.RemoteStatVFS](), err
	}
	body := appendWireString(appendWireString(nil, extStatVFS), wirePath)
	respType, respBody, err := c.roundTrip(ctx, fxpExtended, body)
	if err != nil {
		return algebraic.Zero[ports.RemoteStatVFS](), err
	}
	if respType == fxpStatus {
		if statusErr := decodeStatus(respBody); statusErr != nil {
			return algebraic.Zero[ports.RemoteStatVFS](), statusErr
		}
		// 服务端对 statvfs 误回 SSH_FX_OK 属协议违例，拒绝返回无效零值。
		return algebraic.Zero[ports.RemoteStatVFS](), domi18n.EF(
			ports.ErrCorruptData,
			domi18n.KeySFTPUnexpectedPacket,
			domi18n.Uint64("actual", uint64(respType)),
			domi18n.Str("expected", "SSH_FXP_EXTENDED_REPLY"),
		)
	}
	if respType != fxpExtendedReply {
		return algebraic.Zero[ports.RemoteStatVFS](), domi18n.EF(
			ports.ErrCorruptData,
			domi18n.KeySFTPUnexpectedPacket,
			domi18n.Uint64("actual", uint64(respType)),
			domi18n.Str("expected", "SSH_FXP_EXTENDED_REPLY"),
		)
	}
	return decodeStatVFSReply(respBody)
}
