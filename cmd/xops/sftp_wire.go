package main

import (
	"io"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/entry/sftpshell"
)

const (
	sftpHomeHistoryFileName  = ".xops_sftp_history"
	sftpStateHistoryFileName = "sftp_history"
	sftpHistoryMaxLines      = 500
)

func newSFTPRawTerminal(term ports.TerminalPort, in io.Reader, out io.Writer) sftpshell.RawTerminal {
	if term == nil || in == nil || out == nil {
		return nil
	}
	return newSFTPRawTerminalAdapter(term, in, out)
}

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
	store, err := newSFTPHistoryStoreAdapter(scopedFS, rootDir, dest, sftpHistoryMaxLines)
	if err != nil {
		return nil
	}
	return store
}

func lookupSFTPLocalShellEnv(env ports.EnvPort) string {
	if env == nil {
		return ""
	}
	if v, ok := env.LookupEnv("SHELL"); ok {
		return strings.TrimSpace(v)
	}
	return ""
}
