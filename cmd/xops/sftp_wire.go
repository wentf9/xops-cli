package main

import (
	"context"
	"io"

	"github.com/wentf9/xops-cli/cmd/xops/internal/cmdwire"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/entry/sftpshell"
	"github.com/wentf9/xops-cli/internal/host/sys"
)

const (
	sftpHomeHistoryFileName  = ".xops_sftp_history"
	sftpStateHistoryFileName = "sftp_history"
	sftpHistoryMaxLines      = 500
)

// sftpRawTermBridge 将 cmdwire.SFTPRawTerminalAdapter 桥接为 sftpshell.RawTerminal，
// 保持 //xops:syncclosure 与 //xops:borrowed 单行作用域不变量零逃逸。
type sftpRawTermBridge struct {
	inner *cmdwire.SFTPRawTerminalAdapter
}

func newSFTPRawTermBridge(term ports.TerminalPort, in io.Reader, out io.Writer) sftpshell.RawTerminal {
	if term == nil || in == nil || out == nil {
		return nil
	}
	return &sftpRawTermBridge{
		inner: cmdwire.NewSFTPRawTerminalAdapter(term, in, out),
	}
}

func (b *sftpRawTermBridge) IsTTY() bool {
	return b != nil && b.inner != nil && b.inner.IsTTY()
}

//xops:syncclosure
//xops:borrowed
func (b *sftpRawTermBridge) WithRaw(ctx context.Context, fn func(term sftpshell.RawTermHandle) error) error {
	if b == nil || b.inner == nil {
		return ports.ErrInvalidArgument
	}
	if fn == nil {
		return ports.ErrNilCallback
	}
	return b.inner.WithRaw(ctx, func(term cmdwire.SFTPRawTermHandle) error {
		return fn(term)
	})
}

// newSFTPHistoryStore 按 ADR-020 v1.2 优先基于 homeDir/.xops_sftp_history 构造 500 行 0600 旁路锁历史持久化适配器；
// 仅当 homeDir 无效时回退至 stateDir/sftp_history。
func newSFTPHistoryStore(scopedFS ports.ScopedRootFS, homeDir, stateDir pathalg.LocalDir, noHistory bool) sftpshell.HistoryStore {
	if noHistory || scopedFS == nil {
		return nil
	}
	rootDir := homeDir
	fileName := sftpHomeHistoryFileName
	if !rootDir.IsValid() {
		rootDir = stateDir
		fileName = sftpStateHistoryFileName
	}
	if !rootDir.IsValid() {
		return nil
	}
	dest, err := pathalg.ParseLocalRootedDest(fileName)
	if err != nil {
		return nil
	}
	store, err := cmdwire.NewSFTPHistoryStoreAdapter(scopedFS, rootDir, dest, sftpHistoryMaxLines)
	if err != nil {
		return nil
	}
	return store
}

func isSFTPStderrTTY(stderr io.Writer) bool {
	return sys.IsStreamTTY(stderr)
}
