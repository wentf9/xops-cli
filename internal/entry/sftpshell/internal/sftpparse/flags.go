package sftpparse

import (
	"io/fs"
	"strings"
	"time"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/sftpshell/internal/lineedit"
	"github.com/wentf9/xops-cli/internal/i18n"
)

// TransferFlags 保存 put/get 命令解析后的共享传输标志与位置参数。
type TransferFlags struct {
	Recursive bool
	NoClobber bool
	Force     bool
	Resume    bool
	Preserve  bool
	Args      []string
}

// ParseTransferFlags 解析 put/get 共享的递归、强覆写、防覆盖、续传与保留属性标志。
func ParseTransferFlags(cmd string, args []string, errSyntax error) (TransferFlags, error) {
	var f TransferFlags
	for _, arg := range args {
		switch arg {
		case "-r", "-R", "--recursive":
			f.Recursive = true
		case "-n", "--no-clobber":
			f.NoClobber = true
		case "-f", "--force":
			f.Force = true
		case "--resume":
			f.Resume = true
		case "-p", "--preserve":
			f.Preserve = true
		default:
			if strings.HasPrefix(arg, "-") {
				return TransferFlags{}, i18n.EF(errSyntax, i18n.KeySFTPUnknownOption, i18n.Str("cmd", cmd), i18n.BoundStr("option", arg))
			}
			f.Args = append(f.Args, arg)
		}
	}
	return f, nil
}

// ParseListFlags 解析 ls/ll/lls 的 -l/-a/-1 短标志簇及单个可选路径参数。
func ParseListFlags(cmd string, args []string, errSyntax error) (longFmt, showAll, oneCol bool, pathArg string, err error) {
	for _, arg := range args {
		if strings.HasPrefix(arg, "-") && len(arg) > 1 {
			if err = parseListCluster(cmd, arg[1:], &longFmt, &showAll, &oneCol, errSyntax); err != nil {
				return false, false, false, "", err
			}
			continue
		}
		if pathArg != "" {
			return false, false, false, "", i18n.EF(errSyntax, i18n.KeySFTPListTooManyPaths)
		}
		pathArg = arg
	}
	return longFmt, showAll, oneCol, pathArg, nil
}

func parseListCluster(cmd, cluster string, longFmt, showAll, oneCol *bool, errSyntax error) error {
	for _, ch := range cluster {
		switch ch {
		case 'l':
			*longFmt = true
		case 'a':
			*showAll = true
		case '1':
			*oneCol = true
		default:
			return i18n.EF(errSyntax, i18n.KeySFTPUnknownOption, i18n.Str("cmd", cmd), i18n.BoundStr("option", "-"+string(ch)))
		}
	}
	return nil
}

// ParseWriteArgs 仅在遇到首个位置参数或 "--" 之前解析 write 的 -n/-p 选项。
func ParseWriteArgs(args []string, errSyntax error) (noClobber, createParents bool, positional []string, err error) {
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
				return false, false, nil, i18n.EF(errSyntax, i18n.KeySFTPUnknownOption, i18n.Str("cmd", "write"), i18n.BoundStr("option", arg))
			}
			parsingFlags = false
			positional = append(positional, arg)
		}
	}
	return noClobber, createParents, positional, nil
}

// ParseMkdirFlags 解析 mkdir/lmkdir 的 -p/--parents（无操作兼容）与 -m/--mode 八进制权限选项及位置参数。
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

// ParseOpFlags 通用解析 -r/-f/-n/-p 标志组合（供 cp/mv/lcp/lmv/lrm 复用）。
func ParseOpFlags(cmd string, allowR, allowF, allowN, allowP bool, args []string, errSyntax error) (rec, force, noClobber, preserve bool, pos []string, err error) {
	for _, arg := range args {
		switch {
		case allowR && (arg == "-r" || arg == "-R" || arg == "--recursive"):
			rec = true
		case allowF && (arg == "-f" || arg == "--force"):
			force = true
		case allowN && (arg == "-n" || arg == "--no-clobber"):
			noClobber = true
		case allowP && (arg == "-p" || arg == "--preserve"):
			preserve = true
		case strings.HasPrefix(arg, "-"):
			return false, false, false, false, nil, i18n.EF(errSyntax, i18n.KeySFTPUnknownOption, i18n.Str("cmd", cmd), i18n.BoundStr("option", arg))
		default:
			pos = append(pos, arg)
		}
	}
	return rec, force, noClobber, preserve, pos, nil
}

// ExtractRawShellTail 对 lexec 与 exec 保留关键字之后的原始参数文本。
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

// FormatRemoteEntryMode 格式化远端目录条目的 POSIX 权限字符串。
func FormatRemoteEntryMode(e engine.RemoteDirEntry) string {
	if e.Mode() != 0 {
		return e.Mode().String()
	}
	switch e.FileType() {
	case engine.RemoteFileDir:
		return "drwxr-xr-x"
	case engine.RemoteFileSymlink:
		return "lrwxrwxrwx"
	default:
		return "-rw-r--r--"
	}
}

// FormatRemoteEntryName 清洗远端条目显示名并按类型追加 / 或 @ 后缀。
func FormatRemoteEntryName(e engine.RemoteDirEntry) string {
	name := lineedit.SanitizeDisplay(e.Name().String())
	switch e.FileType() {
	case engine.RemoteFileDir:
		return name + "/"
	case engine.RemoteFileSymlink:
		return name + "@"
	default:
		return name
	}
}

// FormatMTime 归一化输出 UTC RFC3339 时间戳（零值输出 "-"）。
func FormatMTime(t time.Time) string {
	if t.IsZero() {
		return "-"
	}
	return t.UTC().Format(time.RFC3339)
}

// CheckRemoteOutcome 穷尽核验远端执行三态结果并将非零退出或未知态映射为结构化错误。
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

// CheckExitStatus 穷尽核验 ExitStatus（退出码 / 信号 / 未知），仅退出码 0 返回 nil。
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
