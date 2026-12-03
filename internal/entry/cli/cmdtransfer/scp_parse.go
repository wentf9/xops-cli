package cmdtransfer

import (
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/internal/entry/cli/cliflag"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/entry/cli/clispec"
	"github.com/wentf9/xops-cli/internal/i18n"
)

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

// splitSCPEndpoint 区分远端 `[managed:][user@]host:[path]` 与本地路径，并严格拦截畸形/歧义远端规格：
//   - 保护 Windows 盘符路径（`C:\...`、盘符相对 `C:foo` 与大写 `C:/...`）及显式本地前缀（`/`、`./`、`../`、`\`）不被误判为远端主机；
//   - 允许小写单字母别名搭配远端绝对路径（如 `a:/tmp/file`）按远端主机解析；
//   - 复用同包无括号 IPv6 与方括号校验，失败关闭返回 ErrUsage 拦截 `2001:db8::1:/tmp/a`、`2001:db8::/tmp/a`、`[::1:/tmp`、`[10.0.0.1]:/tmp`、`[::1]/tmp`、`user@:/tmp`；
//   - 支持 OpenSSH 标准空路径写法 `user@host:` 与 `[::1]:`（自动规约为远端家目录相对路径 "."）。
func splitSCPEndpoint(raw string) (host, remotePath string, isRemote bool, err error) {
	trimmed := strings.TrimSpace(raw)
	if isExplicitLocalSCPPath(trimmed) || firstPathSepBeforeColonOrBracket(trimmed) {
		return "", "", false, nil
	}
	nsPrefix, body := stripSCPNamespacePrefix(trimmed)
	userPrefix, afterUser := splitSFTPUserPrefix(body)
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

// firstPathSepBeforeColonOrBracket 报告 s 是否在任何 ':' 或 '[' 之前先出现路径分隔符 '/' 或 '\'（即明确为相对本地路径）。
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
			return "", "", false, invalidTargetErr(raw)
		}
		return "", "", false, nil
	}
	bracketHost := afterUser[:closeIdx+1]
	tail := afterUser[closeIdx+1:]
	if strings.HasPrefix(tail, ":") {
		ch, err := netaddr.ParseCanonicalHost(bracketHost)
		if err != nil || !ch.IsIPv6() {
			return "", "", false, invalidTargetErr(raw)
		}
		return prefix + bracketHost, nonEmptySFTPDir(tail[1:]), true, nil
	}
	if nsPrefix != "" || strings.Contains(afterUser, ":") {
		return "", "", false, invalidTargetErr(raw)
	}
	return "", "", false, nil
}

func splitSCPUnbracketedEndpoint(raw, nsPrefix, prefix, afterUser string) (string, string, bool, error) {
	if parseUnbracketedIPv6Opt(afterUser).IsSome() {
		return "", "", false, invalidTargetErr(raw)
	}
	if err := rejectUnbracketedIPv6Prefix(raw, afterUser); err != nil {
		return "", "", false, err
	}
	hostPart, pathPart, hasColon := strings.Cut(afterUser, ":")
	if !hasColon {
		if nsPrefix != "" {
			return "", "", false, invalidTargetErr(raw)
		}
		return "", "", false, nil
	}
	if hostPart == "" || strings.ContainsAny(hostPart, "[]/\\") {
		return "", "", false, invalidTargetErr(raw)
	}
	return prefix + hostPart, nonEmptySFTPDir(pathPart), true, nil
}

func isASCIIAlpha(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')
}

// parseSCPArgs 委托 cliflag.Parse(clispec.SCP(), args) 解析 `xops scp` 全部标志与位置参数（ADR-022）：
//   - 命中独立 `-h`/`--help` 时于业务 Occurrences 回放前委托 clikit.ResolveHelpCommon 补扫并校验 `--lang`/`--json`（R-N7）；
//   - 在单趟 Occurrences 循环中按原始顺序回放全部通用/SSH（10 项长别名）/诊断（-q 与 --quiet 合一）/批量/提权/首连记忆与传输标志（R-M4）；
//   - `-I`/`--ifile` 经 FlagValue 消费后于绑定器严格返回 KeyCLISCPIFileForbidden 拒绝，且空串/纯空白源或目标端点在解析期零触盘失败关闭（R-M17）。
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
		expandIntoDir: true, // 对齐 OpenSSH scp 习惯（单层 INV-B4 展开到远端已有目录，可通过 --expand-into-dir=false 关闭）
		symlinkPolicy: pathalg.SymlinkReject,
	}
	for _, occ := range parsed.Occurrences {
		if err := applySCPOccurrence(occ, &out); err != nil {
			return scpArgs{}, err
		}
	}
	return finalizeSCPArgs(out, parsed.Positionals)
}

func finalizeSCPArgs(out scpArgs, pos []string) (scpArgs, error) {
	if len(pos) != 2 || strings.TrimSpace(pos[0]) == "" || strings.TrimSpace(pos[1]) == "" {
		return scpArgs{}, i18n.EF(clikit.ErrUsage, i18n.KeyCLIArgCountExact, i18n.Str("cmd", "scp"), i18n.Int("count", 2), i18n.Str("usage", "<source> <dest>"))
	}
	out.srcRaw, out.dstRaw = pos[0], pos[1]
	if k, ok := out.srcPrivKind.Get(); ok && k != inventory.PrivilegePolicyNone {
		out.priv.HasExternalMethod = true
	}
	if k, ok := out.dstPrivKind.Get(); ok && k != inventory.PrivilegePolicyNone {
		out.priv.HasExternalMethod = true
	}
	priv, err := clikit.FinalizePrivilegeFlags(out.priv)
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

func applySCPOccurrence(occ cliflag.Occurrence, out *scpArgs) error {
	if handled, err := clikit.ApplyCommonOccurrence(occ, &out.common); handled || err != nil {
		return err
	}
	if handled, err := clikit.ApplyCommonSSHOccurrence(occ, &out.cliOpts); handled || err != nil {
		return err
	}
	if clikit.ApplyDiagOccurrence(occ, &out.diag) {
		return nil
	}
	if handled, err := clikit.ApplyPrivilegeOccurrence(occ, &out.priv, true); handled || err != nil {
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
	d, err := pathalg.ParseLocalDir(raw)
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
