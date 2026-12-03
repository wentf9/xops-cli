package cmdtransfer

import (
	"strings"
	"unicode/utf8"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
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

func parseSCPArgs(args []string) (scpArgs, error) {
	out := scpArgs{
		cliOpts:       option.UnsetOptionLayer(),
		expandIntoDir: true, // 对齐 OpenSSH scp 习惯（单层 INV-B4 展开到远端已有目录，可通过 --expand-into-dir=false 关闭）
		symlinkPolicy: pathalg.SymlinkReject,
	}
	cur := clikit.NewFlagCursor(args)
	var pos []string
	for cur.HasNext() {
		tok := cur.Peek()
		if tok == "--" {
			cur.Next()
			pos = append(pos, cur.Rest()...)
			break
		}
		if tok == "-h" || tok == "--help" {
			out.common.ShowHelp = true
			return out, nil
		}
		if !strings.HasPrefix(tok, "-") || tok == "-" {
			pos = append(pos, cur.Next())
			continue
		}
		if err := parseSCPFlag(cur, &out); err != nil {
			return scpArgs{}, err
		}
		if out.common.ShowHelp {
			return out, nil
		}
	}
	return finalizeSCPArgs(out, pos)
}

func finalizeSCPArgs(out scpArgs, pos []string) (scpArgs, error) {
	if len(pos) != 2 {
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

func parseSCPFlag(cur *clikit.FlagCursor, out *scpArgs) error {
	if strings.HasPrefix(cur.Peek(), "--") {
		return parseSCPLongFlag(cur, out)
	}
	tok := cur.Next()
	return parseSCPShortCluster(cur, tok[1:], out)
}

func parseSCPShortCluster(cur *clikit.FlagCursor, cluster string, out *scpArgs) error {
	for i := 0; i < len(cluster); i++ {
		ch := cluster[i]
		switch ch {
		case 'h':
			out.common.ShowHelp = true
			return nil
		case 'I':
			return i18n.EF(clikit.ErrUsage, i18n.KeyCLISCPIFileForbidden)
		case 'r':
			out.recursive = true
		case 'p':
			out.preserve = true
		case 'P':
			val, err := cur.ConsumeShortArg('P', cluster[i+1:])
			if err != nil {
				return err
			}
			return clikit.ApplyOptionKV(&out.cliOpts, "Port", val, "-P")
		case 'v', 'q':
			out.diag.ApplyShortFlag(ch)
		case 'l', 'i', 'J', 'o', 'c', '4', '6':
			_, consumedRest, err := clikit.ApplyCommonSSHShortOption(cur, ch, cluster[i+1:], &out.cliOpts)
			if err != nil {
				return err
			}
			if consumedRest {
				return nil
			}
		default:
			r, _ := utf8.DecodeRuneInString(cluster[i:])
			return i18n.EF(clikit.ErrUsage, i18n.KeyCLIUnknownShortFlag, i18n.BoundStr("flag", string(r)))
		}
	}
	return nil
}

func parseSCPLongFlag(cur *clikit.FlagCursor, out *scpArgs) error {
	if consumed, err := clikit.TryConsumeCommonLongFlag(cur, &out.common); err != nil || consumed {
		return err
	}
	tok := cur.Next()
	name, inlineVal, hasEq := clikit.SplitLongFlag(tok)
	if name == "ifile" {
		return i18n.EF(clikit.ErrUsage, i18n.KeyCLISCPIFileForbidden)
	}
	if handled, err := parseSCPBoolLongFlag(name, inlineVal, hasEq, out); handled || err != nil {
		return err
	}
	if handled, err := parseSCPSelectorLongFlag(cur, name, inlineVal, hasEq, out); handled || err != nil {
		return err
	}
	if handled, err := clikit.ParsePrivilegeLongFlag(cur, name, inlineVal, hasEq, &out.priv, true); handled || err != nil {
		return err
	}
	if handled, err := clikit.ParseRememberLongFlag(cur, name, inlineVal, hasEq, &out.remember); handled || err != nil {
		return err
	}
	return parseSCPValueLongFlag(cur, name, inlineVal, hasEq, tok, out)
}

func parseSCPBoolLongFlag(name, inlineVal string, hasEq bool, out *scpArgs) (bool, error) {
	switch name {
	case "recursive":
		v, err := clikit.ParseOptionalBool(name, inlineVal, hasEq)
		out.recursive = v
		return true, err
	case "preserve":
		v, err := clikit.ParseOptionalBool(name, inlineVal, hasEq)
		out.preserve = v
		return true, err
	case "resume":
		v, err := clikit.ParseOptionalBool(name, inlineVal, hasEq)
		out.resume = v
		return true, err
	case "no-clobber":
		v, err := clikit.ParseOptionalBool(name, inlineVal, hasEq)
		out.noClobber = v
		return true, err
	case "expand-into-dir":
		v, err := clikit.ParseOptionalBool(name, inlineVal, hasEq)
		out.expandIntoDir = v
		return true, err
	case "all":
		v, err := clikit.ParseOptionalBool(name, inlineVal, hasEq)
		out.allNodes = v
		return true, err
	case "fail-fast":
		v, err := clikit.ParseOptionalBool(name, inlineVal, hasEq)
		out.failFast = v
		return true, err
	case "no-progress":
		v, err := clikit.ParseOptionalBool(name, inlineVal, hasEq)
		out.noProgress = v
		return true, err
	case "quiet":
		v, err := clikit.ParseOptionalBool(name, inlineVal, hasEq)
		out.quiet = v
		return true, err
	default:
		return false, nil
	}
}

func parseSCPSelectorLongFlag(cur *clikit.FlagCursor, name, inlineVal string, hasEq bool, out *scpArgs) (bool, error) {
	switch name {
	case "nodes":
		return true, appendSCPTargetExprs(cur, name, inlineVal, hasEq, &out.nodes)
	case "exclude-nodes":
		return true, appendSCPTargetExprs(cur, name, inlineVal, hasEq, &out.excludeNodes)
	case "tags":
		return true, appendSCPTags(cur, name, inlineVal, hasEq, &out.tags)
	case "exclude-tags":
		return true, appendSCPTags(cur, name, inlineVal, hasEq, &out.excludeTags)
	case "target", "targets":
		return true, appendSCPTargetExprs(cur, name, inlineVal, hasEq, &out.targets)
	case "src-privilege":
		return true, parseSCPRelayPrivKind(cur, name, inlineVal, hasEq, &out.srcPrivKind)
	case "dst-privilege":
		return true, parseSCPRelayPrivKind(cur, name, inlineVal, hasEq, &out.dstPrivKind)
	default:
		return false, nil
	}
}

func parseSCPRelayPrivKind(
	cur *clikit.FlagCursor,
	name, inlineVal string,
	hasEq bool,
	dst *algebraic.Option[inventory.PrivilegePolicyKind],
) error {
	raw, err := cur.ConsumeLongValue(name, inlineVal, hasEq)
	if err != nil {
		return err
	}
	k, err := inventory.ParsePrivilegePolicyKind(raw)
	if err != nil {
		return i18n.WrapS(clikit.ErrUsage, err, i18n.KeyCLIInvalidFlagValueEnum, i18n.BoundStr("flag", "--"+name), i18n.Str("allowed", "none|sudo|su|doas|auto"), i18n.BoundStr("value", raw))
	}
	*dst = algebraic.Some(k)
	return nil
}

func appendSCPTargetExprs(cur *clikit.FlagCursor, name, inlineVal string, hasEq bool, dst *[]string) error {
	raw, err := cur.ConsumeLongValue(name, inlineVal, hasEq)
	if err != nil {
		return err
	}
	items, err := clikit.ParseNonEmptyCSV("--"+name, raw)
	if err != nil {
		return err
	}
	*dst = append(*dst, items...)
	return nil
}

func appendSCPTags(cur *clikit.FlagCursor, name, inlineVal string, hasEq bool, dst *[]inventory.Tag) error {
	raw, err := cur.ConsumeLongValue(name, inlineVal, hasEq)
	if err != nil {
		return err
	}
	items, err := clikit.ParseNonEmptyCSV("--"+name, raw)
	if err != nil {
		return err
	}
	for _, item := range items {
		tag, err := inventory.ParseTag(item)
		if err != nil {
			return i18n.WrapS(clikit.ErrUsage, err, i18n.KeyCLIInvalidFlagValue, i18n.BoundStr("flag", "--"+name), i18n.BoundStr("value", item))
		}
		*dst = append(*dst, tag)
	}
	return nil
}

func parseSCPValueLongFlag(cur *clikit.FlagCursor, name, inlineVal string, hasEq bool, rawTok string, out *scpArgs) error {
	raw, err := cur.ConsumeLongValue(name, inlineVal, hasEq)
	if err != nil {
		return err
	}
	switch name {
	case "symlink-policy":
		p, pErr := pathalg.ParseSymlinkPolicy(raw)
		if pErr != nil {
			return i18n.WrapS(clikit.ErrUsage, pErr, i18n.KeyCLIInvalidFlagValue, i18n.Str("flag", "--symlink-policy"), i18n.BoundStr("value", raw))
		}
		out.symlinkPolicy = p
	case "local-root":
		d, dErr := pathalg.ParseLocalDir(raw)
		if dErr != nil {
			return i18n.WrapS(clikit.ErrUsage, dErr, i18n.KeyCLIInvalidFlagValue, i18n.Str("flag", "--local-root"), i18n.BoundStr("value", raw))
		}
		out.localRoot = algebraic.Some(d)
	case "perm":
		mode, mErr := clikit.ParseOctalPerm("--perm", raw)
		if mErr != nil {
			return mErr
		}
		out.perm = algebraic.Some(mode)
	case "chunk-size":
		out.chunkSize, err = clikit.ParseNonNegInt64("--chunk-size", raw)
	case "concurrency":
		out.concurrency, err = clikit.ParsePositiveInt("--concurrency", raw)
	case "max-files":
		out.maxFiles, err = clikit.ParsePositiveInt("--max-files", raw)
	case "max-bytes":
		out.maxTotalBytes, err = clikit.ParseNonNegUint64("--max-bytes", raw)
	case "expected-digest":
		dig, dErr := security.ParseDigest(raw)
		if dErr != nil {
			return i18n.WrapS(clikit.ErrUsage, dErr, i18n.KeyCLIInvalidFlagValue, i18n.Str("flag", "--expected-digest"), i18n.BoundStr("value", raw))
		}
		out.expectedDigest = algebraic.Some(dig)
	default:
		return i18n.EF(clikit.ErrUsage, i18n.KeyCLIUnknownLongFlag, i18n.BoundStr("flag", rawTok))
	}
	return err
}
