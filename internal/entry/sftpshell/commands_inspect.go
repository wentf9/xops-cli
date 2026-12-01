package sftpshell

import (
	"context"
	"fmt"
	"io"
	"strings"

	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/sftpshell/internal/lineedit"
	"github.com/wentf9/xops-cli/internal/entry/sftpshell/internal/sftpparse"
	"github.com/wentf9/xops-cli/internal/i18n"
)

// cmdStat 查询远端文件或符号链接的元数据与 dev/ino 锚点信息。
func (s *Shell) cmdStat(ctx context.Context, args []string, followDefault bool) error {
	follow := followDefault
	var positional []string
	for _, arg := range args {
		switch arg {
		case "-L", "--follow":
			follow = true
		default:
			if strings.HasPrefix(arg, "-") {
				return i18n.EF(ErrSyntax, i18n.KeySFTPUnknownOption,
					i18n.Str("cmd", "stat"),
					i18n.BoundStr("option", arg),
				)
			}
			positional = append(positional, arg)
		}
	}
	if len(positional) != 1 {
		return i18n.EF(ErrSyntax, i18n.KeySFTPUsage, i18n.Str("usage", "stat [-L] <remote-path>"))
	}
	target, err := resolveRemotePath(s.remoteDir, positional[0])
	if err != nil {
		return err
	}
	st, err := s.eng.StatRemoteFile(ctx, engine.RemoteStatRequest{
		RemoteCall:     s.remoteCall(nil),
		Privilege:      s.privilege,
		Path:           target,
		FollowSymlinks: follow,
	})
	if err != nil {
		return err
	}
	anchor := st.Anchor()
	anchorStr := anchor.FileType().String()
	if anchor.HasDevIno() {
		anchorStr = fmt.Sprintf("%s(dev=%d,ino=%d)", anchor.FileType().String(), anchor.Dev(), anchor.Ino())
	}
	_, _ = fmt.Fprintf(s.stdout, "%s\n", s.loc.T(i18n.KeySFTPOutputStat,
		i18n.BoundStr("path", lineedit.SanitizeDisplay(st.Path().String())),
		i18n.Str("type", st.FileType().String()),
		i18n.Str("mode", st.Mode().String()),
		i18n.Str("perm", fmt.Sprintf("%#04o", st.Perm())),
		i18n.Int64("size", st.Size()),
		i18n.Str("mtime", sftpparse.FormatMTime(st.ModTime())),
		i18n.BoundStr("anchor", anchorStr),
	))
	return nil
}

// cmdRealPath 解析远端路径的规范绝对路径。
func (s *Shell) cmdRealPath(ctx context.Context, args []string) error {
	if len(args) != 1 {
		return i18n.EF(ErrSyntax, i18n.KeySFTPUsage, i18n.Str("usage", "realpath <remote-path>"))
	}
	target, err := resolveRemotePath(s.remoteDir, args[0])
	if err != nil {
		return err
	}
	resolved, err := s.eng.RealPathRemote(ctx, engine.RemotePathOpRequest{
		RemoteCall: s.remoteCall(nil),
		Privilege:  s.privilege,
		Path:       target,
	})
	if err != nil {
		return err
	}
	_, _ = fmt.Fprintf(s.stdout, "%s\n", lineedit.SanitizeDisplay(resolved.String()))
	return nil
}

// cmdReadLink 读取远端符号链接的指向目标。
func (s *Shell) cmdReadLink(ctx context.Context, args []string) error {
	if len(args) != 1 {
		return i18n.EF(ErrSyntax, i18n.KeySFTPUsage, i18n.Str("usage", "readlink <remote-path>"))
	}
	target, err := resolveRemotePath(s.remoteDir, args[0])
	if err != nil {
		return err
	}
	linkTarget, err := s.eng.ReadLinkRemote(ctx, engine.RemotePathOpRequest{
		RemoteCall: s.remoteCall(nil),
		Privilege:  s.privilege,
		Path:       target,
	})
	if err != nil {
		return err
	}
	_, _ = fmt.Fprintf(s.stdout, "%s\n", lineedit.SanitizeDisplay(linkTarget))
	return nil
}

// cmdHelp 输出交互式 SFTP Shell 总览帮助或单个子命令的本地化用法说明。
func (s *Shell) cmdHelp(args []string) error {
	if len(args) == 0 {
		_, _ = io.WriteString(s.stdout, s.loc.T(i18n.KeySFTPHelpSummary))
		return nil
	}
	if detail, ok := s.shellHelpTopic(strings.ToLower(args[0])); ok {
		_, _ = fmt.Fprintf(s.stdout, "%s\n", detail)
		return nil
	}
	return i18n.EF(ErrSyntax, i18n.KeySFTPUnknownHelpTopic, i18n.BoundStr("topic", args[0]))
}

func (s *Shell) shellHelpTopic(topic string) (string, bool) {
	switch topic {
	case "put":
		return s.loc.T(i18n.KeySFTPHelpPut), true
	case "get":
		return s.loc.T(i18n.KeySFTPHelpGet), true
	case "cp":
		return s.loc.T(i18n.KeySFTPHelpCP), true
	case "ll":
		return s.loc.T(i18n.KeySFTPHelpLL), true
	case "glob":
		return s.loc.T(i18n.KeySFTPHelpGlob), true
	case "lmkdir", "lrm", "lcp", "lmv":
		return s.loc.T(i18n.KeySFTPHelpLocalOps), true
	case "!", "lexec":
		return s.loc.T(i18n.KeySFTPHelpLocalExec), true
	case "shell":
		return s.loc.T(i18n.KeySFTPHelpShell), true
	case "exec":
		return s.loc.T(i18n.KeySFTPHelpExec), true
	case "mv", "rename":
		return s.loc.T(i18n.KeySFTPHelpMV), true
	case "chmod":
		return s.loc.T(i18n.KeySFTPHelpChmod), true
	case "chtimes":
		return s.loc.T(i18n.KeySFTPHelpChtimes), true
	case "write":
		return s.loc.T(i18n.KeySFTPHelpWrite), true
	case "stat":
		return s.loc.T(i18n.KeySFTPHelpStat), true
	case "lstat":
		return s.loc.T(i18n.KeySFTPHelpLstat), true
	case "cd", "pwd", "ls", "lpwd", "lcd", "lls", "mkdir", "rm", "rmdir", "cat", "realpath", "readlink", "exit", "quit", "bye":
		return s.loc.T(i18n.KeySFTPHelpGeneric, i18n.BoundStr("cmd", topic)), true
	default:
		return "", false
	}
}
