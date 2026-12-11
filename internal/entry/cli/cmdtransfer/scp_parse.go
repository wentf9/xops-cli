package cmdtransfer

import (
	"io/fs"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/cliflag"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/entry/cli/clispec"
	"github.com/wentf9/xops-cli/internal/entry/cli/cmdtransfer/internal/xferfmt"
	"github.com/wentf9/xops-cli/internal/i18n"
)

type scpArgs struct {
	common         clikit.CommonFlags
	diag           clikit.DiagnosticFlags
	cliOpts        option.OptionLayer
	srcRaw         string
	dstRaw         string
	recursive      bool
	preserve       bool
	force          bool
	expandIntoDir  bool
	noClobber      bool
	resume         bool
	noProgress     bool
	allNodes       bool
	nodes          []string
	tags           []inventory.Tag
	targets        []string
	excludeNodes   []string
	excludeTags    []inventory.Tag
	failFast       bool
	symlinkPolicy  pathalg.SymlinkPolicy
	localRoot      algebraic.Option[pathalg.LocalDir]
	perm           algebraic.Option[fs.FileMode]
	chunkSize      int64
	concurrency    int
	maxFiles       int
	maxTotalBytes  uint64
	expectedDigest algebraic.Option[security.Digest]
	priv           clikit.PrivilegeFlags
	remember       clikit.RememberFlags
	srcPrivKind    algebraic.Option[inventory.PrivilegePolicyKind]
	dstPrivKind    algebraic.Option[inventory.PrivilegePolicyKind]
}

func (a scpArgs) isBatch() bool {
	return a.allNodes || len(a.nodes) > 0 || len(a.tags) > 0 || len(a.targets) > 0
}

func (a scpArgs) hasExclusions() bool {
	return len(a.excludeNodes) > 0 || len(a.excludeTags) > 0
}

func (a scpArgs) isQuiet() bool {
	return a.diag.Quiet
}

type scpRoute struct {
	srcHost     string
	srcRemote   string
	dstHost     string
	dstRemote   string
	srcIsRemote bool
	dstIsRemote bool
}

func resolveSCPRoute(parsed scpArgs) (scpRoute, error) {
	srcHost, srcRemote, srcIsRemote, err := splitSCPEndpoint(parsed.srcRaw)
	if err != nil {
		return scpRoute{}, err
	}
	dstHost, dstRemote, dstIsRemote, err := splitSCPEndpoint(parsed.dstRaw)
	if err != nil {
		return scpRoute{}, err
	}
	if err := validateSCPRoute(parsed, srcIsRemote, dstIsRemote); err != nil {
		return scpRoute{}, err
	}
	return scpRoute{
		srcHost:     srcHost,
		srcRemote:   srcRemote,
		dstHost:     dstHost,
		dstRemote:   dstRemote,
		srcIsRemote: srcIsRemote,
		dstIsRemote: dstIsRemote,
	}, nil
}

// splitSCPEndpoint 保护 Windows 盘符路径（含 C:foo 与大写 C:/）不被误判为远端主机，同时放行小写单字母别名（如 a:/tmp）与 OpenSSH 空路径 `host:`（规约 `.`）。
func splitSCPEndpoint(raw string) (host, remotePath string, isRemote bool, err error) {
	trimmed := strings.TrimSpace(raw)
	if isExplicitLocalSCPPath(trimmed) || firstPathSepBeforeColonOrBracket(trimmed) {
		return "", "", false, nil
	}
	nsPrefix, body := stripSCPNamespacePrefix(trimmed)
	userPrefix, afterUser := xferfmt.SplitSFTPUserPrefix(body)
	prefix := nsPrefix + userPrefix
	if strings.HasPrefix(afterUser, "[") {
		return splitSCPBracketedEndpoint(trimmed, nsPrefix, prefix, afterUser)
	}
	return splitSCPUnbracketedEndpoint(trimmed, nsPrefix, prefix, afterUser)
}

func isExplicitLocalSCPPath(s string) bool {
	if s == "" {
		return true
	}
	if len(s) >= 2 && isASCIIAlpha(s[0]) && s[1] == ':' {
		if len(s) == 2 || s[2] != '/' || (s[0] >= 'A' && s[0] <= 'Z') {
			return true
		}
	}
	return strings.HasPrefix(s, "/") || strings.HasPrefix(s, "./") || strings.HasPrefix(s, "../") || strings.HasPrefix(s, `\`)
}

func firstPathSepBeforeColonOrBracket(s string) bool {
	for i := range len(s) {
		switch s[i] {
		case '/', '\\':
			return true
		case ':', '[':
			return false
		}
	}
	return false
}

func stripSCPNamespacePrefix(s string) (prefix, body string) {
	if rest, ok := strings.CutPrefix(s, "managed:"); ok && rest != "" && !strings.HasPrefix(rest, "/") {
		return "managed:", rest
	}
	return "", s
}

func splitSCPBracketedEndpoint(raw, nsPrefix, prefix, afterUser string) (string, string, bool, error) {
	closeIdx := strings.IndexByte(afterUser, ']')
	if closeIdx < 0 {
		if nsPrefix != "" || strings.Contains(afterUser, ":") {
			return "", "", false, xferfmt.InvalidTargetErr(raw)
		}
		return "", "", false, nil
	}
	bracketHost := afterUser[:closeIdx+1]
	tail := afterUser[closeIdx+1:]
	if strings.HasPrefix(tail, ":") {
		ch, err := netaddr.ParseCanonicalHost(bracketHost)
		if err != nil || !ch.IsIPv6() {
			return "", "", false, xferfmt.InvalidTargetErr(raw)
		}
		return prefix + bracketHost, xferfmt.NonEmptySFTPDir(tail[1:]), true, nil
	}
	if nsPrefix != "" || strings.Contains(afterUser, ":") {
		return "", "", false, xferfmt.InvalidTargetErr(raw)
	}
	return "", "", false, nil
}

func splitSCPUnbracketedEndpoint(raw, nsPrefix, prefix, afterUser string) (string, string, bool, error) {
	if xferfmt.ParseUnbracketedIPv6Opt(afterUser).IsSome() {
		return "", "", false, xferfmt.InvalidTargetErr(raw)
	}
	if err := xferfmt.RejectUnbracketedIPv6Prefix(raw, afterUser); err != nil {
		return "", "", false, err
	}
	hostPart, pathPart, hasColon := strings.Cut(afterUser, ":")
	if !hasColon {
		if nsPrefix != "" {
			return "", "", false, xferfmt.InvalidTargetErr(raw)
		}
		return "", "", false, nil
	}
	if hostPart == "" || strings.ContainsAny(hostPart, "[]/\\") {
		return "", "", false, xferfmt.InvalidTargetErr(raw)
	}
	return prefix + hostPart, xferfmt.NonEmptySFTPDir(pathPart), true, nil
}

func isASCIIAlpha(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')
}

func parseSCPArgs(args []string) (scpArgs, error) {
	spec := clispec.SCP()
	parsed, err := cliflag.Parse(spec, args)
	if err != nil {
		return scpArgs{}, err
	}
	if parsed.ShowHelp {
		helpCommon, hErr := clikit.ResolveHelpCommon(spec, args, clikit.CommonFlags{})
		if hErr != nil {
			return scpArgs{}, hErr
		}
		return scpArgs{common: helpCommon}, nil
	}
	out := scpArgs{
		cliOpts:       option.UnsetOptionLayer(),
		expandIntoDir: true, // 默认对齐 OpenSSH scp 习惯展开至远端已有目录（可经 --expand-into-dir=false 关闭）
		symlinkPolicy: pathalg.SymlinkReject,
	}
	var rawPriv clikit.RawPrivilegeFlags
	for _, occ := range parsed.Occurrences {
		if err := applySCPOccurrence(occ, &out, &rawPriv); err != nil {
			return scpArgs{}, err
		}
	}
	return finalizeSCPArgs(out, rawPriv, parsed.Positionals)
}

func finalizeSCPArgs(out scpArgs, rawPriv clikit.RawPrivilegeFlags, pos []string) (scpArgs, error) {
	if out.force && out.noClobber {
		return scpArgs{}, i18n.EF(clikit.ErrUsage, i18n.KeyCLIMutuallyExclusiveFlags, i18n.Str("flag_a", "--force"), i18n.Str("flag_b", "--no-clobber"))
	}
	if len(pos) != 2 || strings.TrimSpace(pos[0]) == "" || strings.TrimSpace(pos[1]) == "" {
		return scpArgs{}, i18n.EF(clikit.ErrUsage, i18n.KeyCLIArgCountExact, i18n.Str("cmd", "scp"), i18n.Int("count", 2), i18n.Str("usage", "<source> <dest>"))
	}
	out.srcRaw, out.dstRaw = pos[0], pos[1]
	if k, ok := out.srcPrivKind.Get(); ok && k != inventory.PrivilegePolicyNone {
		rawPriv.HasExternalMethod = true
	}
	if k, ok := out.dstPrivKind.Get(); ok && k != inventory.PrivilegePolicyNone {
		rawPriv.HasExternalMethod = true
	}
	priv, err := clikit.FinalizePrivilegeFlags(rawPriv)
	if err != nil {
		return scpArgs{}, err
	}
	out.priv = priv
	rem, err := clikit.FinalizeRememberFlags(out.remember)
	if err != nil {
		return scpArgs{}, err
	}
	out.remember = rem
	if err := out.cliOpts.Validate(); err != nil {
		return scpArgs{}, i18n.WrapS(clikit.ErrUsage, err, i18n.KeyCLIInvalidOptionLayer)
	}
	return out, nil
}

func applySCPOccurrence(occ cliflag.Occurrence, out *scpArgs, rawPriv *clikit.RawPrivilegeFlags) error {
	if handled, err := clikit.ApplyCommonOccurrence(occ, &out.common); handled || err != nil {
		return err
	}
	if handled, err := clikit.ApplyCommonSSHOccurrence(occ, &out.cliOpts); handled || err != nil {
		return err
	}
	if clikit.ApplyDiagOccurrence(occ, &out.diag) {
		return nil
	}
	if handled, err := clikit.ApplyPrivilegeOccurrence(occ, rawPriv, true); handled || err != nil {
		return err
	}
	if clikit.ApplyRememberOccurrence(occ, &out.remember) {
		return nil
	}
	return applySCPCustomOccurrence(occ, out)
}

func applySCPCustomOccurrence(occ cliflag.Occurrence, out *scpArgs) error {
	if occ.ID == "ifile" {
		return i18n.EF(clikit.ErrUsage, i18n.KeyCLISCPIFileForbidden)
	}
	if applySCPBoolOccurrence(occ, out) {
		return nil
	}
	if handled, err := applySCPSelectorOccurrence(occ, out); handled || err != nil {
		return err
	}
	return applySCPValueOccurrence(occ, out)
}

func applySCPBoolOccurrence(occ cliflag.Occurrence, out *scpArgs) bool {
	switch occ.ID {
	case "recursive":
		out.recursive = occ.BoolVal
	case "preserve":
		out.preserve = occ.BoolVal
	case "force":
		out.force = occ.BoolVal
	case "resume":
		out.resume = occ.BoolVal
	case "no-clobber":
		out.noClobber = occ.BoolVal
	case "expand-into-dir":
		out.expandIntoDir = occ.BoolVal
	case "all":
		out.allNodes = occ.BoolVal
	case "fail-fast":
		out.failFast = occ.BoolVal
	case "no-progress":
		out.noProgress = occ.BoolVal
	default:
		return false
	}
	return true
}

func applySCPSelectorOccurrence(occ cliflag.Occurrence, out *scpArgs) (bool, error) {
	switch occ.ID {
	case "nodes":
		return true, appendSCPTargetExprs("--nodes", occ.Value, &out.nodes)
	case "exclude-nodes":
		return true, appendSCPTargetExprs("--exclude-nodes", occ.Value, &out.excludeNodes)
	case "tags":
		return true, appendSCPTags("--tags", occ.Value, &out.tags)
	case "exclude-tags":
		return true, appendSCPTags("--exclude-tags", occ.Value, &out.excludeTags)
	case "target":
		return true, appendSCPTargetExprs(clikit.OccFlagLabel(occ), occ.Value, &out.targets)
	case "src-privilege":
		return true, parseSCPRelayPrivKind("--src-privilege", occ.Value, &out.srcPrivKind)
	case "dst-privilege":
		return true, parseSCPRelayPrivKind("--dst-privilege", occ.Value, &out.dstPrivKind)
	default:
		return false, nil
	}
}

func parseSCPRelayPrivKind(flagName, raw string, dst *algebraic.Option[inventory.PrivilegePolicyKind]) error {
	k, err := inventory.ParsePrivilegePolicyKind(raw)
	if err != nil {
		return i18n.WrapS(clikit.ErrUsage, err, i18n.KeyCLIInvalidFlagValueEnum, i18n.BoundStr("flag", flagName), i18n.Str("allowed", "none|sudo|su|doas|auto"), i18n.BoundStr("value", raw))
	}
	*dst = algebraic.Some(k)
	return nil
}

func appendSCPTargetExprs(flagName, raw string, dst *[]string) error {
	items, err := clikit.ParseNonEmptyCSV(flagName, raw)
	if err != nil {
		return err
	}
	*dst = append(*dst, items...)
	return nil
}

func appendSCPTags(flagName, raw string, dst *[]inventory.Tag) error {
	items, err := clikit.ParseNonEmptyCSV(flagName, raw)
	if err != nil {
		return err
	}
	for _, item := range items {
		tag, err := inventory.ParseTag(item)
		if err != nil {
			return i18n.WrapS(clikit.ErrUsage, err, i18n.KeyCLIInvalidFlagValue, i18n.BoundStr("flag", flagName), i18n.BoundStr("value", item))
		}
		*dst = append(*dst, tag)
	}
	return nil
}

func applySCPValueOccurrence(occ cliflag.Occurrence, out *scpArgs) (err error) {
	switch occ.ID {
	case "symlink-policy":
		out.symlinkPolicy, err = parseTransferSymlinkPolicyFlag(occ.Value)
	case "local-root":
		out.localRoot, err = parseTransferLocalRootFlag(occ.Value)
	case "perm":
		mode, mErr := clikit.ParseOctalPerm("--perm", occ.Value)
		if mErr != nil {
			return mErr
		}
		out.perm = algebraic.Some(mode)
	case "chunk-size":
		out.chunkSize, err = clikit.ParseNonNegInt64("--chunk-size", occ.Value)
	case "concurrency":
		out.concurrency, err = clikit.ParsePositiveInt("--concurrency", occ.Value)
	case "max-files":
		out.maxFiles, err = clikit.ParsePositiveInt("--max-files", occ.Value)
	case "max-bytes":
		out.maxTotalBytes, err = clikit.ParseNonNegUint64("--max-bytes", occ.Value)
	case "expected-digest":
		out.expectedDigest, err = parseTransferExpectedDigestFlag(occ.Value)
	default:
		return i18n.EF(clikit.ErrUsage, i18n.KeyCLIUnknownLongFlag, i18n.BoundStr("flag", clikit.OccFlagLabel(occ)))
	}
	return err
}

func parseTransferSymlinkPolicyFlag(raw string) (pathalg.SymlinkPolicy, error) {
	p, err := pathalg.ParseSymlinkPolicy(raw)
	if err != nil {
		return pathalg.SymlinkReject, i18n.WrapS(clikit.ErrUsage, err, i18n.KeyCLIInvalidFlagValue, i18n.Str("flag", "--symlink-policy"), i18n.BoundStr("value", raw))
	}
	return p, nil
}

func parseTransferLocalRootFlag(raw string) (algebraic.Option[pathalg.LocalDir], error) {
	d, err := pathalg.ParseLocalDirFor(raw, engine.HostLocalPathFlavor())
	if err != nil {
		return algebraic.None[pathalg.LocalDir](), i18n.WrapS(clikit.ErrUsage, err, i18n.KeyCLIInvalidFlagValue, i18n.Str("flag", "--local-root"), i18n.BoundStr("value", raw))
	}
	return algebraic.Some(d), nil
}

func parseTransferExpectedDigestFlag(raw string) (algebraic.Option[security.Digest], error) {
	dig, err := security.ParseDigest(raw)
	if err != nil {
		return algebraic.None[security.Digest](), i18n.WrapS(clikit.ErrUsage, err, i18n.KeyCLIInvalidFlagValue, i18n.Str("flag", "--expected-digest"), i18n.BoundStr("value", raw))
	}
	return algebraic.Some(dig), nil
}
