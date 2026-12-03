package cmdtransfer

import (
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/internal/entry/cli/cliflag"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/entry/cli/clispec"
	"github.com/wentf9/xops-cli/internal/i18n"
)

// parseSFTPArgs 委托 cliflag.Parse(clispec.SFTP(), args) 解析 `xops sftp` 可选子命令（17 动作词与内置 help）、
// 通用标志、10 项 OpenSSH 长别名、诊断（-q 与 --quiet 合一）、提权、首连记忆与文件传输选项（ADR-022）：
//   - 命中独立 `-h`/`--help` 或 `help` 子命令时，于业务 Occurrences 回放前经 clikit.ResolveHelpCommon 补扫并校验 `--lang`/`--json`（R-N7）；
//   - 无子命令、无位置参数、无 `--` 且仅含通用标志时直接输出帮助（对齐 `xops sftp --lang zh`）；
//   - 显式 `--` 之后不触发子命令跃迁（如 `sftp -- help`、`sftp -- ls` 按目标主机保留），且单次跃迁禁重入（`sftp ls ls /etc`）；
//   - 单步子命令携带位置参数时，于解析期对首位置 `<target>` 去空白归一化并拒绝空串/空白目标（保护 0 参 `sftp recover`，R-M17）。
func parseSFTPArgs(args []string) (sftpArgs, error) {
	spec := clispec.SFTP()
	parsed, err := cliflag.Parse(spec, args)
	if err != nil {
		return sftpArgs{}, err
	}
	if parsed.ShowHelp || parsed.Subcommand == "help" {
		helpCommon, hErr := clikit.ResolveHelpCommon(spec, args, clikit.CommonFlags{})
		if hErr != nil {
			return sftpArgs{}, hErr
		}
		return sftpArgs{common: helpCommon}, nil
	}
	out := sftpArgs{
		sub:           parsed.Subcommand,
		cliOpts:       option.UnsetOptionLayer(),
		symlinkPolicy: pathalg.SymlinkReject,
		pos:           parsed.Positionals,
	}
	hasNonCommon := false
	for _, occ := range parsed.Occurrences {
		nonCommon, applyErr := applySFTPOccurrence(occ, &out)
		if applyErr != nil {
			return sftpArgs{}, applyErr
		}
		if nonCommon {
			hasNonCommon = true
		}
	}
	if out.sub == "" && len(out.pos) == 0 && !parsed.HasDash && !hasNonCommon {
		out.common.ShowHelp = true
		return out, nil
	}
	return finalizeSFTPArgs(out)
}

func finalizeSFTPArgs(out sftpArgs) (sftpArgs, error) {
	// 单步子命令首位置参数为远端目标主机：去空白归一化并在空串/纯空白时解析期零触盘拒绝，
	// 显式保护 0 参 `sftp recover` 全量恢复入口（R-M17）。
	if out.sub != "" && len(out.pos) > 0 {
		trimmed := strings.TrimSpace(out.pos[0])
		if trimmed == "" {
			return sftpArgs{}, invalidTargetErr(out.pos[0])
		}
		out.pos[0] = trimmed
	}
	priv, err := clikit.FinalizePrivilegeFlags(out.priv)
	if err != nil {
		return sftpArgs{}, err
	}
	out.priv = priv
	rem, err := clikit.FinalizeRememberFlags(out.remember)
	if err != nil {
		return sftpArgs{}, err
	}
	if rem.Enabled && out.sub == "recover" {
		return sftpArgs{}, i18n.EF(clikit.ErrUsage, i18n.KeyCLIRememberConflictFlag, i18n.Str("flag", "recover"))
	}
	out.remember = rem
	if err := out.cliOpts.Validate(); err != nil {
		return sftpArgs{}, i18n.WrapS(clikit.ErrUsage, err, i18n.KeyCLIInvalidOptionLayer)
	}
	return out, nil
}

func applySFTPOccurrence(occ cliflag.Occurrence, out *sftpArgs) (bool, error) {
	if handled, err := clikit.ApplyCommonOccurrence(occ, &out.common); handled || err != nil {
		return false, err
	}
	if handled, err := clikit.ApplyCommonSSHOccurrence(occ, &out.cliOpts); handled || err != nil {
		return true, err
	}
	if clikit.ApplyDiagOccurrence(occ, &out.diag) {
		return true, nil
	}
	if handled, err := clikit.ApplyPrivilegeOccurrence(occ, &out.priv, true); handled || err != nil {
		return true, err
	}
	if clikit.ApplyRememberOccurrence(occ, &out.remember) {
		return true, nil
	}
	if applySFTPBoolOccurrence(occ, out) {
		return true, nil
	}
	return true, applySFTPValueOccurrence(occ, out)
}

func applySFTPBoolOccurrence(occ cliflag.Occurrence, out *sftpArgs) bool {
	switch occ.ID {
	case "follow-symlinks":
		out.followSymlinks = occ.BoolVal
	case "no-clobber":
		out.noClobber = occ.BoolVal
	case "create-parents":
		out.createParents = occ.BoolVal
	case "all":
		out.replaceAll = occ.BoolVal
	case "prune":
		out.prune = occ.BoolVal
	case "recursive":
		out.recursive = occ.BoolVal
	case "preserve":
		out.preserve = occ.BoolVal
	case "resume":
		out.resume = occ.BoolVal
	case "no-progress":
		out.noProgress = occ.BoolVal
	case "no-history":
		out.noHistory = occ.BoolVal
	default:
		return false
	}
	return true
}

func applySFTPValueOccurrence(occ cliflag.Occurrence, out *sftpArgs) (err error) {
	switch occ.ID {
	case "dir":
		out.initialDir = occ.Value
	case "max-bytes":
		out.maxBytes, err = clikit.ParseNonNegInt64("--max-bytes", occ.Value)
	case "perm":
		mode, mErr := clikit.ParseOctalPerm("--perm", occ.Value)
		if mErr != nil {
			return mErr
		}
		out.perm = algebraic.Some(mode)
	case "local-root":
		out.localRoot, err = parseTransferLocalRootFlag(occ.Value)
	case "file":
		out.filePath = occ.Value
	case "symlink-policy":
		out.symlinkPolicy, err = parseTransferSymlinkPolicyFlag(occ.Value)
	case "old":
		out.oldText = occ.Value
	case "new":
		out.newText = occ.Value
	case "chunk-size":
		out.chunkSize, err = clikit.ParseNonNegInt64("--chunk-size", occ.Value)
	case "concurrency":
		out.concurrency, err = clikit.ParsePositiveInt("--concurrency", occ.Value)
	case "max-files":
		out.maxFiles, err = clikit.ParsePositiveInt("--max-files", occ.Value)
	case "expected-digest":
		out.expectedDigest, err = parseTransferExpectedDigestFlag(occ.Value)
	default:
		return i18n.EF(clikit.ErrUsage, i18n.KeyCLIUnknownLongFlag, i18n.BoundStr("flag", clikit.OccFlagLabel(occ)))
	}
	return err
}
