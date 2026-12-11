// Package sftp 实现基于纯 Go SFTP v3 与 OpenSSH 扩展的远端文件系统及提权 SFTP 适配器。
package sftp

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"io"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/internal/sshnet/dial"
	"github.com/wentf9/xops-cli/core/ports"
)

const (
	defaultChunkBytes = 32 * 1024
	minChunkBytes     = 4 * 1024
	maxChunkBytes     = 256 * 1024
)

type Config struct {
	MaxPacketSize int
	Entropy       ports.Entropy
	WaitDone      <-chan struct{}
}

func Open(ctx context.Context, conn *dial.TransportConn) (ports.RemoteFSPort, error) {
	if ctx == nil {
		return nil, ports.ErrNilContext
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if conn == nil || !conn.IsAlive() {
		return nil, ports.ErrClosed
	}
	wc, err := conn.OpenSubsystem(ctx, "sftp")
	if err != nil {
		return nil, err
	}
	client, err := OpenStream(ctx, wc, Config{WaitDone: conn.WaitDone()})
	if err != nil {
		_ = wc.Close()
		return nil, err
	}
	return client, nil
}

func OpenStream(ctx context.Context, rw io.ReadWriteCloser, cfg Config) (*Client, error) {
	if ctx == nil {
		return nil, ports.ErrNilContext
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if rw == nil {
		return nil, domi18n.EF(ports.ErrInvalidArgument, domi18n.KeyCommonFieldNil, domi18n.Str("field", "sftp_stream"))
	}
	return newClient(ctx, rw, cfg)
}

func randomTempSuffix(entropy ports.Entropy) (string, error) {
	src := rand.Reader
	if entropy != nil {
		src = entropy
	}
	var raw [8]byte
	if _, err := io.ReadFull(src, raw[:]); err != nil {
		return "", domi18n.WrapS(ports.ErrEntropyShortRead, err, domi18n.KeySFTPTempSuffixFailed)
	}
	return ".xops-tmp-" + hex.EncodeToString(raw[:]), nil
}

func clampChunkSize(n int) int {
	if n <= 0 {
		return defaultChunkBytes
	}
	if n < minChunkBytes {
		return minChunkBytes
	}
	if n > maxChunkBytes {
		return maxChunkBytes
	}
	return n
}
