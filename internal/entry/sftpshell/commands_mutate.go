package sftpshell

import (
	"context"
	"fmt"
	"io/fs"
	"strings"
	"time"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/i18n"
)

// cmdCat 读取受限字节数上限内的远端文件内容并输出至标准输出。
func (s *Shell) cmdCat(ctx context.Context, args []string) error {
	if len(args) != 1 {
		return i18n.EF(ErrSyntax, i18n.KeySFTPUsage, i18n.Str("usage", "cat <remote-path>"))
	}
	target, err := resolveRemotePath(s.remoteDir, args[0])
	if err != nil {
		return err
	}
	res, err := s.eng.ReadRemoteFile(ctx, engine.RemoteFileReadRequest{
		RemoteCall: s.remoteCall(nil),
		Path:       target,
		MaxBytes:   defaultMaxReadBytes,
	})
	if err != nil {
		return err
	}
	_, _ = s.stdout.Write(res.Content)
	if len(res.Content) > 0 && res.Content[len(res.Content)-1] != '\n' {
		_, _ = s.stdout.Write([]byte("\n"))
	}
	return nil
}

// cmdWrite 将命令行参数拼接为正文内容并原子写入远端文件。
func (s *Shell) cmdWrite(ctx context.Context, args []string) error {
	noClobber, createParents, positional, err := parseWriteArgs(args)
	if err != nil {
		return err
	}
	if len(positional) < 2 {
		return i18n.EF(ErrSyntax, i18n.KeySFTPUsage, i18n.Str("usage", "write [-n] [-p] [--] <remote-path> <content>"))
	}
	target, err := resolveRemotePath(s.remoteDir, positional[0])
	if err != nil {
		return err
	}
	content := strings.Join(positional[1:], " ")
	res, err := s.eng.WriteRemoteFile(ctx, engine.RemoteFileWriteRequest{
		RemoteCall:    s.remoteCall(nil),
		Path:          target,
		Content:       []byte(content),
		NoClobber:     noClobber,
		CreateParents: createParents,
	})
	if err != nil {
		return err
	}
	_, _ = fmt.Fprintf(s.stdout, "%s\n", s.loc.T(i18n.KeySFTPOutputWrote,
		i18n.BoundStr("path", target.String()),
		i18n.Int64("bytes", res.BytesWritten),
	))
	return nil
}

// parseWriteArgs 仅在遇到首个位置参数或 "--" 之前解析 -n/-p 选项，避免正文内容中的 "-n"/"-p" 被误删。
func parseWriteArgs(args []string) (noClobber, createParents bool, positional []string, err error) {
	parsingFlags := true
	for _, arg := range args {
		if !parsingFlags {
			positional = append(positional, arg)
			continue
		}
		switch arg {
		case "--":
			parsingFlags = false
		case "-n", "--no-clobber":
			noClobber = true
		case "-p", "--parents":
			createParents = true
		default:
			if strings.HasPrefix(arg, "-") {
				return false, false, nil, i18n.EF(ErrSyntax, i18n.KeySFTPUnknownOption,
					i18n.Str("cmd", "write"),
					i18n.BoundStr("option", arg),
				)
			}
			parsingFlags = false
			positional = append(positional, arg)
		}
	}
	return noClobber, createParents, positional, nil
}

// cmdRename 执行远端文件重命名或移动，支持 -n 防覆盖语义。
func (s *Shell) cmdRename(ctx context.Context, args []string) error {
	noClobber := false
	var positional []string
	for _, arg := range args {
		switch arg {
		case "-n", "--no-clobber":
			noClobber = true
		default:
			if strings.HasPrefix(arg, "-") {
				return i18n.EF(ErrSyntax, i18n.KeySFTPUnknownOption,
					i18n.Str("cmd", "mv/rename"),
					i18n.BoundStr("option", arg),
				)
			}
			positional = append(positional, arg)
		}
	}
	if len(positional) != 2 {
		return i18n.EF(ErrSyntax, i18n.KeySFTPUsage, i18n.Str("usage", "mv [-n] <old-path> <new-path>"))
	}
	oldPath, err := resolveRemotePath(s.remoteDir, positional[0])
	if err != nil {
		return err
	}
	newPath, err := resolveRemotePath(s.remoteDir, positional[1])
	if err != nil {
		return err
	}
	return s.eng.RenameRemoteFile(ctx, engine.RemoteRenameRequest{
		RemoteCall: s.remoteCall(nil),
		OldPath:    oldPath,
		NewPath:    newPath,
		NoClobber:  noClobber,
	})
}

// cmdMkdir 在远端递归创建目录，支持 -m/--mode 指定八进制权限。
func (s *Shell) cmdMkdir(ctx context.Context, args []string) error {
	var perm algebraic.Option[fs.FileMode]
	var positional []string
	for i := 0; i < len(args); i++ {
		if args[i] == "-m" || args[i] == "--mode" {
			if i+1 >= len(args) {
				return i18n.EF(ErrSyntax, i18n.KeySFTPMkdirMissingMode)
			}
			i++
			p, err := parseOctalPerm(args[i])
			if err != nil {
				return err
			}
			perm = algebraic.Some(p)
			continue
		}
		if strings.HasPrefix(args[i], "-") {
			return i18n.EF(ErrSyntax, i18n.KeySFTPUnknownOption,
				i18n.Str("cmd", "mkdir"),
				i18n.BoundStr("option", args[i]),
			)
		}
		positional = append(positional, args[i])
	}
	if len(positional) != 1 {
		return i18n.EF(ErrSyntax, i18n.KeySFTPUsage, i18n.Str("usage", "mkdir [-m <octal>] <remote-path>"))
	}
	target, err := resolveRemotePath(s.remoteDir, positional[0])
	if err != nil {
		return err
	}
	return s.eng.MkdirRemoteAll(ctx, engine.RemotePathOpRequest{
		RemoteCall: s.remoteCall(nil),
		Path:       target,
		Perm:       perm,
	})
}

// cmdRemove 删除单个远端文件。
func (s *Shell) cmdRemove(ctx context.Context, args []string) error {
	if len(args) != 1 {
		return i18n.EF(ErrSyntax, i18n.KeySFTPUsage, i18n.Str("usage", "rm <remote-path>"))
	}
	target, err := resolveRemotePath(s.remoteDir, args[0])
	if err != nil {
		return err
	}
	return s.eng.RemoveRemoteFile(ctx, engine.RemotePathOpRequest{
		RemoteCall: s.remoteCall(nil),
		Path:       target,
	})
}

// cmdRemoveDir 删除单个远端空目录。
func (s *Shell) cmdRemoveDir(ctx context.Context, args []string) error {
	if len(args) != 1 {
		return i18n.EF(ErrSyntax, i18n.KeySFTPUsage, i18n.Str("usage", "rmdir <remote-path>"))
	}
	target, err := resolveRemotePath(s.remoteDir, args[0])
	if err != nil {
		return err
	}
	return s.eng.RemoveRemoteDir(ctx, engine.RemotePathOpRequest{
		RemoteCall: s.remoteCall(nil),
		Path:       target,
	})
}

// cmdChmod 修改远端路径的 POSIX 八进制权限。
func (s *Shell) cmdChmod(ctx context.Context, args []string) error {
	if len(args) != 2 {
		return i18n.EF(ErrSyntax, i18n.KeySFTPUsage, i18n.Str("usage", "chmod <octal-mode> <remote-path>"))
	}
	perm, err := parseOctalPerm(args[0])
	if err != nil {
		return err
	}
	target, err := resolveRemotePath(s.remoteDir, args[1])
	if err != nil {
		return err
	}
	return s.eng.ChmodRemote(ctx, engine.RemotePathOpRequest{
		RemoteCall: s.remoteCall(nil),
		Path:       target,
		Perm:       algebraic.Some(perm),
	})
}

// cmdChtimes 修改远端路径的访问时间与修改时间。
func (s *Shell) cmdChtimes(ctx context.Context, args []string) error {
	var atime, mtime time.Time
	var pathRaw string
	switch len(args) {
	case 2:
		t, err := parseTimestamp(args[0])
		if err != nil {
			return err
		}
		atime, mtime, pathRaw = t, t, args[1]
	case 3:
		var err error
		if atime, err = parseTimestamp(args[0]); err != nil {
			return err
		}
		if mtime, err = parseTimestamp(args[1]); err != nil {
			return err
		}
		pathRaw = args[2]
	default:
		return i18n.EF(ErrSyntax, i18n.KeySFTPUsage, i18n.Str("usage", "chtimes <mtime> <remote-path> | chtimes <atime> <mtime> <remote-path>"))
	}
	target, err := resolveRemotePath(s.remoteDir, pathRaw)
	if err != nil {
		return err
	}
	return s.eng.ChtimesRemote(ctx, engine.RemotePathOpRequest{
		RemoteCall: s.remoteCall(nil),
		Path:       target,
		Atime:      atime,
		Mtime:      mtime,
	})
}
