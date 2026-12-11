package sftpparse

import (
	"strings"
	"time"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/internal/i18n"
)

type OpDefaults struct {
	Force       bool
	NoClobber   bool
	Concurrency int
	ChunkSize   int64
	Preserve    bool
	Resume      bool
	Recursive   bool
}

type EffectiveOpFlags struct {
	Recursive bool
	Force     bool
	NoClobber bool
	Preserve  bool
	Resume    bool
}

func ResolveOpFlags(
	cmd string,
	defaults OpDefaults,
	inheritRecursive, cmdRec, cmdForce, cmdNoClobber, cmdPreserve, cmdResume bool,
	errSyntax error,
) (EffectiveOpFlags, error) {
	if cmdForce && cmdNoClobber {
		return EffectiveOpFlags{}, i18n.EF(errSyntax, i18n.KeySFTPConflictingFlags, i18n.Str("cmd", cmd))
	}
	eff := EffectiveOpFlags{
		Recursive: cmdRec || (inheritRecursive && defaults.Recursive),
		Preserve:  cmdPreserve || defaults.Preserve,
		Resume:    cmdResume || defaults.Resume,
	}
	switch {
	case cmdForce:
		eff.Force = true
	case cmdNoClobber:
		eff.NoClobber = true
	default:
		eff.Force = defaults.Force
		eff.NoClobber = defaults.NoClobber
	}
	return eff, nil
}

func ResolveRemoteTargetIntoDir(dst, src pathalg.RemotePath, intoDir bool, errSyntax error) (pathalg.RemotePath, error) {
	if !intoDir {
		return dst, nil
	}
	base, ok := src.Base()
	if !ok {
		return algebraic.Zero[pathalg.RemotePath](), i18n.EF(errSyntax, i18n.KeySFTPCannotInferLocalName, i18n.BoundStr("path", src.String()))
	}
	return dst.Join(base)
}

func JoinLocalDestIntoDir(dstDirRaw, srcRaw string) string {
	normSrc := strings.TrimRight(strings.ReplaceAll(srcRaw, `\`, "/"), "/")
	base := normSrc
	if idx := strings.LastIndexByte(normSrc, '/'); idx >= 0 {
		base = normSrc[idx+1:]
	}
	if base == "" {
		return dstDirRaw
	}
	if strings.HasSuffix(dstDirRaw, "/") || strings.HasSuffix(dstDirRaw, `\`) {
		return dstDirRaw + base
	}
	return dstDirRaw + "/" + base
}

func ParseStatArgs(args []string, followDefault bool, errSyntax error) (follow bool, rawPath string, err error) {
	follow = followDefault
	var positional []string
	for _, arg := range args {
		if arg == "-L" || arg == "--follow" {
			follow = true
			continue
		}
		if strings.HasPrefix(arg, "-") {
			return false, "", i18n.EF(errSyntax, i18n.KeySFTPUnknownOption, i18n.Str("cmd", "stat"), i18n.BoundStr("option", arg))
		}
		positional = append(positional, arg)
	}
	if len(positional) != 1 {
		return false, "", i18n.EF(errSyntax, i18n.KeySFTPUsage, i18n.Str("usage", "stat [-L] <remote-path>"))
	}
	return follow, positional[0], nil
}

func ParseChtimesArgs(args []string, errSyntax error) (atime, mtime time.Time, rawPath string, err error) {
	switch len(args) {
	case 2:
		t, pErr := ParseTimestamp(args[0], errSyntax)
		if pErr != nil {
			return time.Time{}, time.Time{}, "", pErr
		}
		return t, t, args[1], nil
	case 3:
		at, pErr := ParseTimestamp(args[0], errSyntax)
		if pErr != nil {
			return time.Time{}, time.Time{}, "", pErr
		}
		mt, pErr := ParseTimestamp(args[1], errSyntax)
		if pErr != nil {
			return time.Time{}, time.Time{}, "", pErr
		}
		return at, mt, args[2], nil
	default:
		return time.Time{}, time.Time{}, "", i18n.EF(errSyntax, i18n.KeySFTPUsage, i18n.Str("usage", "chtimes <mtime> <remote-path> | chtimes <atime> <mtime> <remote-path>"))
	}
}

func ParseSetSymlinkPolicy(args []string, current pathalg.SymlinkPolicy, scopedLocalOnly bool, errSyntax error) (val pathalg.SymlinkPolicy, updated bool, err error) {
	if len(args) == 0 {
		return current, false, nil
	}
	if len(args) > 2 {
		return pathalg.SymlinkReject, false, i18n.EF(errSyntax, i18n.KeySFTPUsage, i18n.Str("usage", "set [symlink-policy <reject|skip|follow|contained_relative|follow_operator_source>]"))
	}
	if strings.ToLower(strings.TrimSpace(args[0])) != "symlink-policy" {
		return pathalg.SymlinkReject, false, i18n.EF(errSyntax, i18n.KeySFTPUnknownSetOption, i18n.BoundStr("option", args[0]))
	}
	if len(args) == 1 {
		return current, false, nil
	}
	pol, pErr := pathalg.ParseSymlinkPolicy(args[1])
	if pErr != nil {
		allowed := "reject|skip|follow|contained_relative|follow_operator_source"
		if scopedLocalOnly {
			allowed = "reject|skip|follow|contained_relative"
		}
		return pathalg.SymlinkReject, false, i18n.WrapS(errSyntax, pErr, i18n.KeySFTPInvalidSymlinkPolicy, i18n.Str("cmd", "set"), i18n.BoundStr("value", args[1]), i18n.Str("allowed", allowed))
	}
	if scopedLocalOnly && pol == pathalg.SymlinkFollowOperatorSource {
		return pathalg.SymlinkReject, false, i18n.EF(errSyntax, i18n.KeySFTPConfigScopedSymlink)
	}
	return pol, true, nil
}
