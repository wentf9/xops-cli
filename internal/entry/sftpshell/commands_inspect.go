package sftpshell

import (
	"context"
	"fmt"
	"io"
	"strings"

	"github.com/wentf9/xops-cli/internal/entry/sftpshell/internal/lineedit"
	"github.com/wentf9/xops-cli/internal/entry/sftpshell/internal/sftpparse"
	"github.com/wentf9/xops-cli/internal/entry/sftpshell/internal/sftpxfer"
	"github.com/wentf9/xops-cli/internal/i18n"
)

func (s *Shell) cmdStat(ctx context.Context, args []string, followDefault bool) error {
	follow, rawPath, err := sftpparse.ParseStatArgs(args, followDefault, ErrSyntax)
	if err != nil {
		return err
	}
	target, err := sftpparse.ResolveRemotePath(s.currentRemoteDir(), rawPath, ErrSyntax)
	if err != nil {
		return err
	}
	st, err := s.sess.Stat(ctx, target, follow)
	if err != nil {
		return sftpparse.WrapRemotePathErr(rawPath, err)
	}
	_, _ = fmt.Fprintf(s.stdout, "%s\n", sftpxfer.StyleCardLabels(sftpparse.FormatStatOutput(s.loc, st), s.stdoutStyle))
	return nil
}

func (s *Shell) cmdRealPath(ctx context.Context, args []string) error {
	if len(args) != 1 {
		return i18n.EF(ErrSyntax, i18n.KeySFTPUsage, i18n.Str("usage", "realpath <remote-path>"))
	}
	target, err := sftpparse.ResolveRemotePath(s.currentRemoteDir(), args[0], ErrSyntax)
	if err != nil {
		return err
	}
	resolved, err := s.sess.RealPath(ctx, target)
	if err != nil {
		return sftpparse.WrapRemotePathErr(args[0], err)
	}
	_, _ = fmt.Fprintf(s.stdout, "%s\n", lineedit.SanitizeDisplay(resolved.String()))
	return nil
}

func (s *Shell) cmdReadLink(ctx context.Context, args []string) error {
	if len(args) != 1 {
		return i18n.EF(ErrSyntax, i18n.KeySFTPUsage, i18n.Str("usage", "readlink <remote-path>"))
	}
	target, err := sftpparse.ResolveRemotePath(s.currentRemoteDir(), args[0], ErrSyntax)
	if err != nil {
		return err
	}
	linkTarget, err := s.sess.ReadLink(ctx, target)
	if err != nil {
		return sftpparse.WrapRemotePathErr(args[0], err)
	}
	_, _ = fmt.Fprintf(s.stdout, "%s\n", lineedit.SanitizeDisplay(linkTarget))
	return nil
}

func (s *Shell) cmdSet(args []string) error {
	val, updated, err := sftpparse.ParseSetSymlinkPolicy(args, s.currentSymlinkPolicy(), s.scopedLocalOnly, ErrSyntax)
	if err != nil {
		return err
	}
	if updated {
		s.setSymlinkPolicy(val)
	}
	_, _ = fmt.Fprintln(s.stdout, s.loc.T(i18n.KeySFTPOutputSetOption,
		i18n.Str("key", s.stdoutStyle.Label("symlink-policy")),
		i18n.Str("value", s.stdoutStyle.Accent(val.String())),
	))
	return nil
}

func (s *Shell) cmdHelp(args []string) error {
	if len(args) == 0 {
		_, _ = io.WriteString(s.stdout, s.loc.T(i18n.KeySFTPHelpSummary))
		return nil
	}
	if detail, ok := sftpparse.FormatHelpTopic(s.loc, strings.ToLower(args[0])); ok {
		_, _ = fmt.Fprintf(s.stdout, "%s\n", detail)
		return nil
	}
	return i18n.EF(ErrSyntax, i18n.KeySFTPUnknownHelpTopic, i18n.BoundStr("topic", args[0]))
}
