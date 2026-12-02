package openssh

import (
	"context"
	"slices"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/i18n"
)

// ParseConfigStream 在 100% 零磁盘 I/O 与零 Include 文件展开的前提下，使用与 ParseConfigFile 完全同源的
// 词法解析器、Match 校验器及自上而下 ApplyParsedOption 折叠器解析单份内存 OpenSSH 配置字节流。
// 遇到 Include 指令时发射 include_skipped 非致命诊断；遇到废弃 Canonicalize* 选项或 Match canonical / exec
// 同样发射结构化非致命诊断，绝不阻断离线导入。
func ParseConfigStream(sourceName string, raw []byte, localID algebraic.Option[ports.LocalIdentityInfo]) (ParsedStreamResult, error) {
	name := strings.TrimSpace(sourceName)
	if name == "" {
		name = "ssh_config"
	}
	if id, ok := localID.Get(); ok && !id.IsValid() {
		return ParsedStreamResult{}, i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostInvalidField, i18n.Str("field", "LocalIdentity"))
	}
	st := &loadState{
		mode:         includeModeStreamSkip,
		maxFileBytes: maxAllowedFileBytes,
	}
	doc, err := st.parseBytes(context.Background(), name, raw, 0)
	if err != nil {
		return ParsedStreamResult{}, err
	}
	return buildParsedResult(doc, st.diagnostics, extractLocalUser(localID))
}

// ParseConfigFile 离线只读解析本机 OpenSSH 配置文件（ADR-021 §5.5 / R-B8）：
//   - 根文件缺失时返回包装 ports.ErrNotFound 的 KeyHostPathNotFound 错误；
//   - FollowIncludes == false 时跳过所有 Include 并发射 include_not_followed 非致命诊断；
//   - FollowIncludes == true 时经 ReadFS / ScopedFS 安全递归展开 Include（相对路径、~/、POSIX glob 排序、
//     祖先环路检测、深度/文件数/单文件字节/总字节上限），并跨全部文件聚合 []StreamDiagnostic；
//   - 产出按首次出现顺序排列的不可变 []ParsedHost，每条记录保留精确 OriginFile、声明行号、HostPatterns 与合并后 OptionLayer。
func ParseConfigFile(ctx context.Context, spec FileParseSpec) (ParsedStreamResult, error) {
	st, err := newFileLoadState(ctx, spec)
	if err != nil {
		return ParsedStreamResult{}, err
	}
	doc, _, err := st.loadFile(ctx, spec.Path, 0)
	if err != nil {
		return ParsedStreamResult{}, err
	}
	return buildParsedResult(doc, st.diagnostics, extractLocalUser(spec.LocalIdentity))
}

func newFileLoadState(ctx context.Context, spec FileParseSpec) (*loadState, error) {
	if ctx == nil {
		return nil, ports.ErrNilContext
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if !spec.Path.IsValid() {
		return nil, i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostInvalidField, i18n.Str("field", "Path"))
	}
	if spec.ReadFS == nil {
		return nil, i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostNilDependency, i18n.Str("field", "ReadFS"))
	}
	if !spec.SymlinkPolicy.IsValid() {
		return nil, i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostInvalidField, i18n.Str("field", "SymlinkPolicy"))
	}
	if id, ok := spec.LocalIdentity.Get(); ok && !id.IsValid() {
		return nil, i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostInvalidField, i18n.Str("field", "LocalIdentity"))
	}
	baseDir, err := resolveIncludeBaseDir(spec.Path, spec.IncludeBaseDir)
	if err != nil {
		return nil, err
	}
	limits, err := normalizeFileParseLimits(spec)
	if err != nil {
		return nil, err
	}
	mode := includeModeFileDisabled
	if spec.FollowIncludes {
		mode = includeModeFileFollow
	}
	return &loadState{
		readFS:           spec.ReadFS,
		scopedFS:         spec.ScopedFS,
		includeBaseDir:   baseDir,
		homeDir:          resolveHomeDir(spec.HomeDir, spec.LocalIdentity),
		symlinkPolicy:    spec.SymlinkPolicy,
		mode:             mode,
		maxFileBytes:     limits.maxFileBytes,
		maxTotalBytes:    limits.maxTotalBytes,
		maxIncludeDepth:  limits.maxIncludeDepth,
		maxIncludedFiles: limits.maxIncludedFiles,
		ancestors:        make(map[string]bool),
	}, nil
}

type normalizedFileLimits struct {
	maxFileBytes     int64
	maxTotalBytes    int64
	maxIncludeDepth  int
	maxIncludedFiles int
}

func normalizeFileParseLimits(spec FileParseSpec) (normalizedFileLimits, error) {
	maxFile, err := normalizeLimit64(spec.MaxFileBytes, defaultMaxFileBytes, maxAllowedFileBytes, "MaxFileBytes")
	if err != nil {
		return normalizedFileLimits{}, err
	}
	defaultTotal := max(defaultMaxTotalBytes, maxFile)
	maxTotal, err := normalizeLimit64(spec.MaxTotalBytes, defaultTotal, maxAllowedTotalBytes, "MaxTotalBytes")
	if err != nil {
		return normalizedFileLimits{}, err
	}
	maxDepth, err := normalizeLimitInt(spec.MaxIncludeDepth, defaultMaxIncludeDepth, maxAllowedIncludeDepth, "MaxIncludeDepth")
	if err != nil {
		return normalizedFileLimits{}, err
	}
	maxFiles, err := normalizeLimitInt(spec.MaxIncludedFiles, defaultMaxIncludedFiles, maxAllowedIncludedFiles, "MaxIncludedFiles")
	if err != nil {
		return normalizedFileLimits{}, err
	}
	return normalizedFileLimits{
		maxFileBytes:     maxFile,
		maxTotalBytes:    maxTotal,
		maxIncludeDepth:  maxDepth,
		maxIncludedFiles: maxFiles,
	}, nil
}

func normalizeLimit64(val, defVal, maxVal int64, field string) (int64, error) {
	if val == 0 {
		return defVal, nil
	}
	if val < 0 || val > maxVal {
		return 0, i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostLimitOutOfRange,
			i18n.Str("field", field), i18n.Int64("value", val), i18n.Int64("max", maxVal))
	}
	return val, nil
}

func normalizeLimitInt(val, defVal, maxVal int, field string) (int, error) {
	if val == 0 {
		return defVal, nil
	}
	if val < 0 || val > maxVal {
		return 0, i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostLimitOutOfRange,
			i18n.Str("field", field), i18n.Int("value", val), i18n.Int("max", maxVal))
	}
	return val, nil
}

func resolveIncludeBaseDir(cfgPath pathalg.LocalSourcePath, optBase algebraic.Option[pathalg.LocalDir]) (pathalg.LocalDir, error) {
	if base, ok := optBase.Get(); ok {
		if !base.IsValid() {
			return zeroVal[pathalg.LocalDir](), i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostInvalidField, i18n.Str("field", "IncludeBaseDir"))
		}
		return base, nil
	}
	dir := cfgPath.Dir()
	if !dir.IsValid() {
		return zeroVal[pathalg.LocalDir](), i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostInvalidField, i18n.Str("field", "Path.Dir"))
	}
	return dir, nil
}

func resolveHomeDir(explicit string, localID algebraic.Option[ports.LocalIdentityInfo]) string {
	if home := strings.TrimSpace(explicit); home != "" {
		return home
	}
	if id, ok := localID.Get(); ok {
		return strings.TrimSpace(id.HomeDir())
	}
	return ""
}

func extractLocalUser(localID algebraic.Option[ports.LocalIdentityInfo]) string {
	if id, ok := localID.Get(); ok {
		return id.LocalUser()
	}
	return ""
}

func buildParsedResult(doc *parsedFile, diags []StreamDiagnostic, localUser string) (ParsedStreamResult, error) {
	aliases := collectConcreteAliases(doc)
	if len(aliases) == 0 {
		return ParsedStreamResult{Diagnostics: diags}, nil
	}
	hosts := make([]ParsedHost, 0, len(aliases))
	for _, cand := range aliases {
		layer, err := evaluateParsedDocument(doc, cand.origHost, localUser)
		if err != nil {
			return ParsedStreamResult{}, err
		}
		hosts = append(hosts, ParsedHost{
			alias:        cand.alias,
			hostPatterns: slices.Clone(cand.hostPatterns),
			originFile:   cand.originFile,
			line:         cand.line,
			endpoint:     deriveHostEndpoint(cand.origHost, layer),
			layer:        layer,
			valid:        true,
		})
	}
	return ParsedStreamResult{Hosts: hosts, Diagnostics: diags}, nil
}

func deriveHostEndpoint(orig option.OriginalHostSpec, layer option.OptionLayer) algebraic.Option[netaddr.Endpoint] {
	var host netaddr.CanonicalHost
	var hasHost bool
	if hnSpec, ok := layer.HostName().Get(); ok {
		if resolved, err := hnSpec.ResolveHostFor(orig); err == nil {
			host, hasHost = resolved, true
		}
	} else if canon, ok := orig.CanonicalHost(); ok {
		host, hasHost = canon, true
	}
	if !hasHost {
		return algebraic.None[netaddr.Endpoint]()
	}
	port := layer.Port().OrElse(netaddr.DefaultSSHPort)
	ep, err := netaddr.NewEndpoint(host, port)
	if err != nil {
		return algebraic.None[netaddr.Endpoint]()
	}
	return algebraic.Some(ep)
}

func newIncludeSkippedDiag(mode includeMode, filePath string, lineNo int, pats []string) StreamDiagnostic {
	code := "include_skipped"
	msgID := i18n.KeyHostOpenSSHDiagIncludeSkip
	if mode == includeModeFileDisabled {
		code = "include_not_followed"
		msgID = i18n.KeyHostOpenSSHDiagIncludeNotFollowed
	}
	msg := i18n.NewMessage(
		msgID,
		i18n.Int("line", lineNo),
		i18n.BoundStr("patterns", strings.Join(pats, " ")),
	)
	return StreamDiagnostic{
		Code:      code,
		File:      filePath,
		Line:      lineNo,
		Subject:   pats[0],
		Message:   msg.Canonical(),
		Localized: algebraic.Some(msg),
	}
}

func newCanonicalizeOptionDiag(filePath string, lineNo int, directive string) StreamDiagnostic {
	msg := i18n.NewMessage(
		i18n.KeyHostOpenSSHDiagCanonOption,
		i18n.Int("line", lineNo),
		i18n.BoundStr("directive", directive),
	)
	return StreamDiagnostic{
		Code:      "canonicalize_option_ignored",
		File:      filePath,
		Line:      lineNo,
		Subject:   directive,
		Message:   msg.Canonical(),
		Localized: algebraic.Some(msg),
	}
}

// deprecatedCanonicalizeDirective 识别 ADR-021 移除的 5 项 OpenSSH Canonicalize* 指令，
// 返回规范大小写名称以便发射非致命告警而不阻断旧配置导入。
func deprecatedCanonicalizeDirective(key string) (string, bool) {
	switch strings.ToLower(key) {
	case "canonicalizehostname":
		return "CanonicalizeHostname", true
	case "canonicaldomains":
		return "CanonicalDomains", true
	case "canonicalizemaxdots":
		return "CanonicalizeMaxDots", true
	case "canonicalizefallbacklocal":
		return "CanonicalizeFallbackLocal", true
	case "canonicalizepermittedcnames":
		return "CanonicalizePermittedCNAMEs", true
	default:
		return "", false
	}
}

func collectMatchDiagnostics(stmt configStmt) []StreamDiagnostic {
	var diags []StreamDiagnostic
	if stmt.matchCanonical == matchCanonicalOnly {
		msg := i18n.NewMessage(i18n.KeyHostOpenSSHDiagMatchCanon, i18n.Int("line", stmt.line))
		diags = append(diags, StreamDiagnostic{
			Code:      "match_canonical_ignored",
			File:      stmt.file,
			Line:      stmt.line,
			Subject:   "canonical",
			Message:   msg.Canonical(),
			Localized: algebraic.Some(msg),
		})
	}
	if matchContainsExecCriterion(stmt.patterns) {
		msg := i18n.NewMessage(i18n.KeyHostOpenSSHDiagMatchExec, i18n.Int("line", stmt.line))
		diags = append(diags, StreamDiagnostic{
			Code:      "match_exec_ignored",
			File:      stmt.file,
			Line:      stmt.line,
			Subject:   "exec",
			Message:   msg.Canonical(),
			Localized: algebraic.Some(msg),
		})
	}
	return diags
}

func matchContainsExecCriterion(tokens []string) bool {
	for i := 0; i < len(tokens); {
		kw, _, inlineVal, hasEq := parseMatchKeyword(tokens[i])
		i++
		if kw == "all" || kw == "canonical" || kw == "final" {
			continue
		}
		if kw == "exec" {
			return true
		}
		_, nextIdx, ok := readMatchCriterionArg(tokens, i, inlineVal, hasEq)
		if !ok {
			return false
		}
		i = nextIdx
	}
	return false
}
