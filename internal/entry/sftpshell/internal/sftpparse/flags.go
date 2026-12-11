package sftpparse

import (
	"io/fs"
	"strings"
	"time"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/i18n"
)

type TransferFlags struct {
	Recursive     bool
	NoClobber     bool
	Force         bool
	Resume        bool
	Preserve      bool
	SymlinkPolicy algebraic.Option[pathalg.SymlinkPolicy]
	Args          []ParsedToken
}

func ParseTransferFlags(cmd string, args []ParsedToken, defaultRecursive, scopedLocalOnly bool, errSyntax error) (TransferFlags, error) {
	var f TransferFlags
	var badRaw string
	var badErr error
	stopFlags := false
	for i := 0; i < len(args); i++ {
		tok := args[i]
		arg := tok.Literal()
		if stopFlags || !strings.HasPrefix(arg, "-") || arg == "-" {
			f.Args = append(f.Args, tok)
			continue
		}
		if arg == "--" {
			stopFlags = true
			continue
		}
		nextIdx, err := applyTransferFlagAt(cmd, args, i, &f, &badRaw, &badErr, errSyntax)
		if err != nil {
			return TransferFlags{}, err
		}
		i = nextIdx
	}
	if badErr != nil {
		allowed := transferSymlinkAllowed(cmd, f.Recursive || defaultRecursive, scopedLocalOnly)
		return TransferFlags{}, i18n.WrapS(errSyntax, badErr, i18n.KeySFTPInvalidSymlinkPolicy, i18n.Str("cmd", cmd), i18n.BoundStr("value", badRaw), i18n.Str("allowed", allowed))
	}
	return f, nil
}

func applyTransferFlagAt(cmd string, args []ParsedToken, i int, f *TransferFlags, badRaw *string, badErr *error, errSyntax error) (int, error) {
	arg := args[i].Literal()
	if arg == "--symlink-policy" {
		if i+1 >= len(args) {
			return i, i18n.EF(errSyntax, i18n.KeySFTPMissingOptionValue, i18n.Str("cmd", cmd), i18n.Str("option", arg))
		}
		applyTransferSymlinkPolicy(args[i+1].Literal(), f, badRaw, badErr)
		return i + 1, nil
	}
	if rawVal, ok := strings.CutPrefix(arg, "--symlink-policy="); ok {
		applyTransferSymlinkPolicy(rawVal, f, badRaw, badErr)
		return i, nil
	}
	return i, applyTransferFlag(cmd, arg, f, errSyntax)
}

func applyTransferSymlinkPolicy(raw string, f *TransferFlags, badRaw *string, badErr *error) {
	p, err := pathalg.ParseSymlinkPolicy(raw)
	if err != nil {
		if *badErr == nil {
			*badRaw, *badErr = raw, err
		}
		return
	}
	f.SymlinkPolicy = algebraic.Some(p)
}

func transferSymlinkAllowed(cmd string, recursive, scopedLocalOnly bool) string {
	if cmd == "get" {
		return "reject|skip|follow|contained_relative"
	}
	if recursive || scopedLocalOnly {
		return "reject|skip"
	}
	return "reject|skip|follow_operator_source"
}

func applyTransferFlag(cmd, arg string, f *TransferFlags, errSyntax error) error {
	switch arg {
	case "--recursive":
		f.Recursive = true
	case "--no-clobber":
		f.NoClobber = true
	case "--force":
		f.Force = true
	case "--resume":
		f.Resume = true
	case "--preserve":
		f.Preserve = true
	default:
		if strings.HasPrefix(arg, "--") {
			return i18n.EF(errSyntax, i18n.KeySFTPUnknownOption, i18n.Str("cmd", cmd), i18n.BoundStr("option", arg))
		}
		return applyTransferShortCluster(cmd, arg[1:], f, errSyntax)
	}
	return nil
}

func applyTransferShortCluster(cmd, cluster string, f *TransferFlags, errSyntax error) error {
	for _, ch := range cluster {
		switch ch {
		case 'r', 'R':
			f.Recursive = true
		case 'f':
			f.Force = true
		case 'n':
			f.NoClobber = true
		case 'p':
			f.Preserve = true
		case 'L':
			if cmd == "get" {
				f.SymlinkPolicy = algebraic.Some(pathalg.SymlinkFollow)
			} else {
				f.SymlinkPolicy = algebraic.Some(pathalg.SymlinkFollowOperatorSource)
			}
		default:
			return i18n.EF(errSyntax, i18n.KeySFTPUnknownOption, i18n.Str("cmd", cmd), i18n.BoundStr("option", "-"+string(ch)))
		}
	}
	return nil
}

type ListFlags struct {
	Long    bool
	ShowAll bool
	OneCol  bool
	Human   bool
	Paths   []ParsedToken
}

func ParseListFlags(cmd string, args []ParsedToken, errSyntax error) (ListFlags, error) {
	var out ListFlags
	stopFlags := false
	for _, tok := range args {
		arg := tok.Literal()
		if !stopFlags && arg == "--" {
			stopFlags = true
			continue
		}
		if !stopFlags && strings.HasPrefix(arg, "-") && len(arg) > 1 {
			if err := parseListCluster(cmd, arg[1:], &out, errSyntax); err != nil {
				return ListFlags{}, err
			}
			continue
		}
		out.Paths = append(out.Paths, tok)
	}
	return out, nil
}

func parseListCluster(cmd, cluster string, out *ListFlags, errSyntax error) error {
	for _, ch := range cluster {
		switch ch {
		case 'l':
			out.Long = true
		case 'a':
			out.ShowAll = true
		case '1':
			out.OneCol = true
		case 'h':
			out.Human = true
		default:
			return i18n.EF(errSyntax, i18n.KeySFTPUnknownOption, i18n.Str("cmd", cmd), i18n.BoundStr("option", "-"+string(ch)))
		}
	}
	return nil
}

func ParseWriteArgs(args []string, errSyntax error) (force, noClobber, createParents bool, positional []string, err error) {
	parsingFlags := true
	for _, arg := range args {
		if !parsingFlags {
			positional = append(positional, arg)
			continue
		}
		if arg == "--" {
			parsingFlags = false
			continue
		}
		if !strings.HasPrefix(arg, "-") {
			parsingFlags = false
			positional = append(positional, arg)
			continue
		}
		if err = applyWriteFlag(arg, &force, &noClobber, &createParents, errSyntax); err != nil {
			return false, false, false, nil, err
		}
	}
	if force && noClobber {
		return false, false, false, nil, i18n.EF(errSyntax, i18n.KeySFTPConflictingFlags, i18n.Str("cmd", "write"))
	}
	return force, noClobber, createParents, positional, nil
}

func applyWriteFlag(arg string, force, noClobber, createParents *bool, errSyntax error) error {
	switch arg {
	case "--force":
		*force = true
		return nil
	case "--no-clobber":
		*noClobber = true
		return nil
	case "--parents":
		*createParents = true
		return nil
	}
	if strings.HasPrefix(arg, "--") || len(arg) <= 1 {
		return i18n.EF(errSyntax, i18n.KeySFTPUnknownOption, i18n.Str("cmd", "write"), i18n.BoundStr("option", arg))
	}
	for _, ch := range arg[1:] {
		switch ch {
		case 'f':
			*force = true
		case 'n':
			*noClobber = true
		case 'p':
			*createParents = true
		default:
			return i18n.EF(errSyntax, i18n.KeySFTPUnknownOption, i18n.Str("cmd", "write"), i18n.BoundStr("option", "-"+string(ch)))
		}
	}
	return nil
}

func ParseMkdirFlags(cmd string, args []string, errSyntax error) (algebraic.Option[fs.FileMode], []string, error) {
	var perm algebraic.Option[fs.FileMode]
	var positional []string
	for i := 0; i < len(args); i++ {
		if args[i] == "-p" || args[i] == "--parents" {
			continue
		}
		if args[i] == "-m" || args[i] == "--mode" {
			if i+1 >= len(args) {
				return perm, nil, i18n.EF(errSyntax, i18n.KeySFTPMkdirMissingMode)
			}
			i++
			p, err := ParseOctalPerm(args[i], errSyntax)
			if err != nil {
				return perm, nil, err
			}
			perm = algebraic.Some(p)
			continue
		}
		if strings.HasPrefix(args[i], "-") {
			return perm, nil, i18n.EF(errSyntax, i18n.KeySFTPUnknownOption, i18n.Str("cmd", cmd), i18n.BoundStr("option", args[i]))
		}
		positional = append(positional, args[i])
	}
	return perm, positional, nil
}

func ParseOpFlags(cmd string, allowR, allowF, allowN, allowP bool, args []ParsedToken, errSyntax error) (rec, force, noClobber, preserve bool, pos []ParsedToken, err error) {
	stopFlags := false
	for _, tok := range args {
		arg := tok.Literal()
		if stopFlags || !strings.HasPrefix(arg, "-") || arg == "-" {
			pos = append(pos, tok)
			continue
		}
		if arg == "--" {
			stopFlags = true
			continue
		}
		if err = applyOpFlag(cmd, arg, allowR, allowF, allowN, allowP, &rec, &force, &noClobber, &preserve, errSyntax); err != nil {
			return false, false, false, false, nil, err
		}
	}
	return rec, force, noClobber, preserve, pos, nil
}

func applyOpFlag(cmd, arg string, allowR, allowF, allowN, allowP bool, rec, force, noClobber, preserve *bool, errSyntax error) error {
	switch {
	case allowR && arg == "--recursive":
		*rec = true
	case allowF && arg == "--force":
		*force = true
	case allowN && arg == "--no-clobber":
		*noClobber = true
	case allowP && arg == "--preserve":
		*preserve = true
	case strings.HasPrefix(arg, "--"):
		return i18n.EF(errSyntax, i18n.KeySFTPUnknownOption, i18n.Str("cmd", cmd), i18n.BoundStr("option", arg))
	default:
		return applyOpShortCluster(cmd, arg[1:], allowR, allowF, allowN, allowP, rec, force, noClobber, preserve, errSyntax)
	}
	return nil
}

func applyOpShortCluster(cmd, cluster string, allowR, allowF, allowN, allowP bool, rec, force, noClobber, preserve *bool, errSyntax error) error {
	for _, ch := range cluster {
		switch {
		case allowR && (ch == 'r' || ch == 'R'):
			*rec = true
		case allowF && ch == 'f':
			*force = true
		case allowN && ch == 'n':
			*noClobber = true
		case allowP && ch == 'p':
			*preserve = true
		default:
			return i18n.EF(errSyntax, i18n.KeySFTPUnknownOption, i18n.Str("cmd", cmd), i18n.BoundStr("option", "-"+string(ch)))
		}
	}
	return nil
}

func ExtractRawShellTail(trimmed string) (cmd, tail string, ok bool) {
	for _, kw := range []string{"lexec", "exec"} {
		if strings.EqualFold(trimmed, kw) {
			return kw, "", true
		}
		if len(trimmed) > len(kw) && strings.EqualFold(trimmed[:len(kw)], kw) && (trimmed[len(kw)] == ' ' || trimmed[len(kw)] == '\t') {
			return kw, strings.TrimSpace(trimmed[len(kw)+1:]), true
		}
	}
	return "", "", false
}

func FormatMTime(t time.Time) string {
	if t.IsZero() {
		return "-"
	}
	return t.UTC().Format(time.RFC3339)
}

func CheckRemoteOutcome(out execution.ExecutionOutcome) error {
	switch v := out.(type) {
	case *execution.OutcomeCompleted:
		if !v.IsValid() {
			return engine.ErrOutcomeUnknown
		}
		return CheckExitStatus(v.Status(), false)
	case *execution.OutcomeNotStarted:
		if !v.IsValid() {
			return engine.ErrOutcomeUnknown
		}
		return i18n.E(i18n.KeySFTPRemoteExecNotStarted,
			i18n.BoundStr("phase", v.Phase().String()),
			i18n.BoundStr("code", v.Code()),
		)
	case *execution.OutcomeUnknown:
		return engine.ErrOutcomeUnknown
	default:
		return engine.ErrOutcomeUnknown
	}
}

func CheckExitStatus(st execution.ExitStatus, isLocal bool) error {
	switch v := st.(type) {
	case *execution.ExitCode:
		code, ok := v.Code()
		if !ok {
			return engine.ErrOutcomeUnknown
		}
		if code == 0 {
			return nil
		}
		if isLocal {
			return i18n.E(i18n.KeySFTPLocalExecExitCode, i18n.Int("code", int(code)))
		}
		return i18n.E(i18n.KeySFTPRemoteExecExitCode, i18n.Int("code", int(code)))
	case *execution.ExitSignal:
		if !v.IsValid() {
			return engine.ErrOutcomeUnknown
		}
		if isLocal {
			return i18n.E(i18n.KeySFTPLocalExecSignal, i18n.BoundStr("signal", v.Signal()))
		}
		return i18n.E(i18n.KeySFTPRemoteExecSignal, i18n.BoundStr("signal", v.Signal()))
	case *execution.ExitUnknown:
		return engine.ErrOutcomeUnknown
	default:
		return engine.ErrOutcomeUnknown
	}
}
