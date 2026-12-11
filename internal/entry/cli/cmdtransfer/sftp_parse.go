package cmdtransfer

import (
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/internal/cliflag"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/entry/cli/clispec"
	"github.com/wentf9/xops-cli/internal/entry/cli/cmdtransfer/internal/xferfmt"
	"github.com/wentf9/xops-cli/internal/i18n"
)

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
		return sftpArgs{sub: resolveSFTPHelpSubcommand(spec, parsed), common: helpCommon}, nil
	}
	out := sftpArgs{
		sub:           parsed.Subcommand,
		cliOpts:       option.UnsetOptionLayer(),
		symlinkPolicy: pathalg.SymlinkReject,
		pos:           parsed.Positionals,
	}
	hasNonCommon := false
	var rawPriv clikit.RawPrivilegeFlags
	for _, occ := range parsed.Occurrences {
		nonCommon, applyErr := applySFTPOccurrence(occ, &out, &rawPriv)
		if applyErr != nil {
			return sftpArgs{}, applyErr
		}
		if nonCommon {
			hasNonCommon = true
		}
	}
	if out.sub == "" && len(out.pos) == 0 && parsed.DashPos.IsNone() && !hasNonCommon {
		out.common.ShowHelp = true
		return out, nil
	}
	return finalizeSFTPArgs(out, rawPriv)
}

func resolveSFTPHelpSubcommand(spec cliflag.CommandSpec, parsed cliflag.Parsed) string {
	if parsed.Subcommand != "help" {
		return parsed.Subcommand
	}
	if len(parsed.Positionals) != 1 {
		return ""
	}
	if matched, ok := cliflag.FindSubcommand(spec, parsed.Positionals[0]); ok && matched.Name != "help" {
		return matched.Name
	}
	return ""
}

func finalizeSFTPArgs(out sftpArgs, rawPriv clikit.RawPrivilegeFlags) (sftpArgs, error) {
	if out.force && out.noClobber {
		return sftpArgs{}, i18n.EF(clikit.ErrUsage, i18n.KeyCLIMutuallyExclusiveFlags, i18n.Str("flag_a", "--force"), i18n.Str("flag_b", "--no-clobber"))
	}
	if out.sub != "" && len(out.pos) > 0 {
		trimmed := strings.TrimSpace(out.pos[0])
		if trimmed == "" {
			return sftpArgs{}, xferfmt.InvalidTargetErr(out.pos[0])
		}
		out.pos[0] = trimmed
	}
	if out.sub == "recover" && rawPriv.HasAnyInput() {
		return sftpArgs{}, i18n.EF(clikit.ErrUsage, i18n.KeyCLIMutuallyExclusiveFlags, i18n.Str("flag_a", "sftp recover"), i18n.Str("flag_b", "--privilege"))
	}
	priv, err := clikit.FinalizePrivilegeFlags(rawPriv)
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

func applySFTPOccurrence(occ cliflag.Occurrence, out *sftpArgs, rawPriv *clikit.RawPrivilegeFlags) (bool, error) {
	if handled, err := clikit.ApplyCommonOccurrence(occ, &out.common); handled || err != nil {
		return false, err
	}
	if handled, err := clikit.ApplyCommonSSHOccurrence(occ, &out.cliOpts); handled || err != nil {
		return true, err
	}
	if clikit.ApplyDiagOccurrence(occ, &out.diag) {
		return true, nil
	}
	if handled, err := clikit.ApplyPrivilegeOccurrence(occ, rawPriv, true); handled || err != nil {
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
	case "force":
		out.force = occ.BoolVal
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
