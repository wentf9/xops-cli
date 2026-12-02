package openssh

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/i18n"
)

type stmtKind uint8

const (
	stmtDirective stmtKind = iota + 1
	stmtHost
	stmtMatch
	stmtInclude
)

// matchCanonicalMode 表示 Match 语句中 canonical / !canonical 修饰词的三态模式。
type matchCanonicalMode uint8

const (
	matchCanonicalNone matchCanonicalMode = iota // 未声明 canonical 修饰词
	matchCanonicalOnly                           // Match canonical ...（离线解析恒失败关闭并发射诊断）
	matchCanonicalNot                            // Match !canonical ...（离线解析无规范化轮次，条件为真）
)

type includeMode uint8

const (
	includeModeStreamSkip   includeMode = iota // 纯流解析：跳过 Include 并发射 include_skipped
	includeModeFileDisabled                    // 文件解析且 FollowIncludes=false：跳过 Include 并发射 include_not_followed
	includeModeFileFollow                      // 文件解析且 FollowIncludes=true：安全递归展开并跨文件聚合诊断
)

type configStmt struct {
	kind           stmtKind
	file           string
	line           int
	key            string
	rawVal         string
	parsed         option.ParsedOption
	hasParsed      bool
	patterns       []string
	included       []*parsedFile
	matchFinal     bool
	matchCanonical matchCanonicalMode
}

type parsedFile struct {
	path     string
	stmts    []configStmt
	hasFinal bool
}

type loadState struct {
	readFS           ports.OperatorReadFS
	scopedFS         ports.ScopedRootFS
	includeBaseDir   pathalg.LocalDir
	homeDir          string
	symlinkPolicy    pathalg.SymlinkPolicy
	mode             includeMode
	maxFileBytes     int64
	maxTotalBytes    int64
	maxIncludeDepth  int
	maxIncludedFiles int
	ancestors        map[string]bool
	fileCount        int
	totalBytes       int64
	diagnostics      []StreamDiagnostic
}

func (st *loadState) loadFile(ctx context.Context, filePath pathalg.LocalSourcePath, depth int) (*parsedFile, bool, error) {
	if err := ctx.Err(); err != nil {
		return nil, false, err
	}
	if depth > st.maxIncludeDepth {
		return nil, false, i18n.EF(ErrIncludeDepthExceeded, i18n.KeyHostOpenSSHIncludeDepthAt,
			i18n.BoundStr("path", filePath.String()), i18n.Int("depth", depth))
	}
	canon := filePath.String()
	if st.ancestors[canon] {
		return nil, false, i18n.EF(ErrIncludeCycle, i18n.KeyHostOpenSSHIncludeCycleAt, i18n.BoundStr("path", canon))
	}
	st.fileCount++
	if st.fileCount > st.maxIncludedFiles {
		return nil, false, i18n.EF(ports.ErrLimitExceeded, i18n.KeyHostOpenSSHIncludeFilesExceeded, i18n.Int("max", st.maxIncludedFiles))
	}
	raw, exists, err := st.readFileBounded(ctx, filePath)
	if err != nil {
		return nil, false, err
	}
	if !exists {
		if depth == 0 {
			return nil, false, i18n.EF(ports.ErrNotFound, i18n.KeyHostPathNotFound, i18n.BoundStr("path", canon))
		}
		return nil, false, nil
	}
	st.ancestors[canon] = true
	defer delete(st.ancestors, canon)
	doc, pErr := st.parseBytes(ctx, canon, raw, depth)
	if pErr != nil {
		return nil, false, pErr
	}
	return doc, true, nil
}

func (st *loadState) readFileBounded(ctx context.Context, filePath pathalg.LocalSourcePath) ([]byte, bool, error) {
	var data []byte
	remaining := st.maxTotalBytes - st.totalBytes
	err := st.readFS.WithOperatorRead(ctx, filePath, st.symlinkPolicy, func(r ports.BoundedReadHandle, size int64) error {
		if size > st.maxFileBytes {
			return i18n.EF(ports.ErrLimitExceeded, i18n.KeyHostOpenSSHFileTooLarge,
				i18n.BoundStr("path", filePath.String()), i18n.Int64("max", st.maxFileBytes))
		}
		if size > remaining {
			return i18n.EF(ports.ErrLimitExceeded, i18n.KeyHostSizeExceedsLimit, i18n.Int64("max", st.maxTotalBytes))
		}
		readCap := min(st.maxFileBytes, remaining)
		buf, rErr := io.ReadAll(io.LimitReader(r, readCap+1))
		if rErr != nil {
			return rErr
		}
		if int64(len(buf)) > st.maxFileBytes {
			return i18n.EF(ports.ErrLimitExceeded, i18n.KeyHostOpenSSHFileTooLarge,
				i18n.BoundStr("path", filePath.String()), i18n.Int64("max", st.maxFileBytes))
		}
		if int64(len(buf)) > remaining {
			return i18n.EF(ports.ErrLimitExceeded, i18n.KeyHostSizeExceedsLimit, i18n.Int64("max", st.maxTotalBytes))
		}
		data = buf
		return nil
	})
	if errors.Is(err, ports.ErrNotFound) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	st.totalBytes += int64(len(data))
	return data, true, nil
}

func (st *loadState) parseBytes(ctx context.Context, filePath string, raw []byte, depth int) (*parsedFile, error) {
	doc := &parsedFile{path: filePath}
	sc := bufio.NewScanner(bytes.NewReader(raw))
	sc.Buffer(make([]byte, 0, 4096), int(min(max(int64(len(raw))+1024, 4096), 1<<20)))
	lineNo := 0
	for sc.Scan() {
		lineNo++
		stmt, ok, err := st.parseLine(ctx, filePath, lineNo, sc.Text(), depth)
		if err != nil {
			return nil, err
		}
		if ok {
			doc.stmts = append(doc.stmts, stmt)
			if stmt.matchFinal || anyIncludedHasFinal(stmt.included) {
				doc.hasFinal = true
			}
		}
	}
	if err := sc.Err(); err != nil {
		return nil, i18n.WrapS(ErrInvalidConfig, err, i18n.KeyHostReadFailed, i18n.BoundStr("path", filePath))
	}
	return doc, nil
}

func (st *loadState) parseLine(ctx context.Context, filePath string, lineNo int, rawLine string, depth int) (configStmt, bool, error) {
	trimmed := strings.TrimSpace(strings.TrimSuffix(rawLine, "\r"))
	if trimmed == "" || trimmed[0] == '#' {
		return configStmt{}, false, nil
	}
	key, val, err := splitConfigKeywordValue(trimmed)
	if err != nil {
		return configStmt{}, false, i18n.WrapS(ErrInvalidConfig, err, i18n.KeyHostOpenSSHLineError,
			i18n.BoundStr("file", filePath), i18n.Int("line", lineNo))
	}
	switch strings.ToLower(key) {
	case "host":
		return parseHostStmt(filePath, lineNo, key, val)
	case "match":
		stmt, ok, mErr := parseMatchStmt(filePath, lineNo, key, val)
		if mErr != nil {
			return configStmt{}, false, mErr
		}
		st.diagnostics = append(st.diagnostics, collectMatchDiagnostics(stmt)...)
		return stmt, ok, nil
	case "include":
		return st.parseIncludeStmt(ctx, filePath, lineNo, key, val, depth)
	default:
		return st.parseDirectiveStmt(filePath, lineNo, key, val)
	}
}

func parseHostStmt(filePath string, lineNo int, key, val string) (configStmt, bool, error) {
	pats, pErr := splitConfigTokens(val)
	if pErr != nil || len(pats) == 0 {
		return configStmt{}, false, i18n.EF(ErrInvalidConfig, i18n.KeyHostOpenSSHInvalidClause,
			i18n.BoundStr("file", filePath), i18n.Int("line", lineNo), i18n.Str("clause", "Host"))
	}
	for i, pat := range pats {
		pats[i] = canonicalizeHostIPv6Pattern(pat)
	}
	return configStmt{kind: stmtHost, file: filePath, line: lineNo, key: key, rawVal: val, patterns: pats}, true, nil
}

// canonicalizeHostIPv6Pattern 将 Host / Match host / Match originalhost 子句中不含通配符与方括号的裸 IPv6 字面量
// （如 2001:0db8::1 或 !2001:0DB8::1）归一化为 RFC 5952 规范形式，与 option.ParseOriginalHost 对 IPv6 目标的规范化保持单一权威对齐。
func canonicalizeHostIPv6Pattern(pat string) string {
	neg, body := strings.HasPrefix(pat, "!"), pat
	if neg {
		body = pat[1:]
	}
	if !strings.ContainsRune(body, ':') || strings.ContainsAny(body, "[]") || hasGlobMeta(body) {
		return pat
	}
	if ch, err := netaddr.ParseCanonicalHost(body); err == nil && ch.IsIPv6() {
		if neg {
			return "!" + ch.String()
		}
		return ch.String()
	}
	return pat
}

func parseMatchStmt(filePath string, lineNo int, key, val string) (configStmt, bool, error) {
	toks, mErr := splitConfigTokens(val)
	if mErr != nil || len(toks) == 0 {
		return configStmt{}, false, i18n.EF(ErrInvalidConfig, i18n.KeyHostOpenSSHInvalidClause,
			i18n.BoundStr("file", filePath), i18n.Int("line", lineNo), i18n.Str("clause", "Match"))
	}
	isFinal, canonMode, vErr := validateMatchTokens(toks)
	if vErr != nil {
		return configStmt{}, false, i18n.WrapS(ErrInvalidConfig, vErr, i18n.KeyHostOpenSSHLineError,
			i18n.BoundStr("file", filePath), i18n.Int("line", lineNo))
	}
	return configStmt{
		kind: stmtMatch, file: filePath, line: lineNo, key: key, rawVal: val,
		patterns: toks, matchFinal: isFinal, matchCanonical: canonMode,
	}, true, nil
}

func (st *loadState) parseDirectiveStmt(filePath string, lineNo int, key, val string) (configStmt, bool, error) {
	cleanedVal := val
	if !isWholeLineCommandKey(key) {
		cleanedVal = stripUnquotedInlineComment(val)
	}
	if cleanedVal == "" {
		missingErr := i18n.E(i18n.KeyHostOpenSSHDirectiveMissingValue, i18n.BoundStr("key", key))
		return configStmt{}, false, i18n.WrapS(ErrInvalidConfig, missingErr, i18n.KeyHostOpenSSHLineError,
			i18n.BoundStr("file", filePath), i18n.Int("line", lineNo))
	}
	stmt := configStmt{kind: stmtDirective, file: filePath, line: lineNo, key: key, rawVal: cleanedVal}
	if canonDirective, isDeprecated := deprecatedCanonicalizeDirective(key); isDeprecated {
		st.diagnostics = append(st.diagnostics, newCanonicalizeOptionDiag(filePath, lineNo, canonDirective))
		return stmt, true, nil
	}
	// 凡已注册的 52 项核心选项均在解析期立即执行语法与值域校验（即便位于未命中的 Host/Match 块内），
	// 防止非法 Port / StrictHostKeyChecking / IdentityFile 在未命中块或无具体别名流中被静默忽略。
	if _, known := option.CanonicalOptionKey(key); known {
		parsed, err := option.ParseOptionKV(key, cleanedVal)
		if err != nil {
			return configStmt{}, false, i18n.WrapS(ErrInvalidConfig, err, i18n.KeyHostOpenSSHLineError,
				i18n.BoundStr("file", filePath), i18n.Int("line", lineNo))
		}
		stmt.parsed = parsed
		stmt.hasParsed = true
	}
	return stmt, true, nil
}

func anyIncludedHasFinal(files []*parsedFile) bool {
	for _, f := range files {
		if f != nil && f.hasFinal {
			return true
		}
	}
	return false
}

func isWholeLineCommandKey(key string) bool {
	canon, ok := option.CanonicalOptionKey(key)
	if !ok {
		return false
	}
	spec, ok := option.LookupOptionSpec(canon)
	return ok && spec.WholeLineCommand
}

// stripUnquotedInlineComment 按 ssh_config(5) 剥离空白词元边界处的未加引号行内 # 注释，
// 同时完整保留引号内的 # 与词元内部的 #（如 User alice#bob）。
func stripUnquotedInlineComment(val string) string {
	var inQuote byte
	prevSpace := true
	for i := 0; i < len(val); i++ {
		if inQuote != 0 {
			i, inQuote = advanceInsideQuote(val, i, inQuote)
			prevSpace = false
			continue
		}
		c := val[i]
		if c == '#' && prevSpace {
			return strings.TrimSpace(val[:i])
		}
		if c == '"' || c == '\'' {
			inQuote, prevSpace = c, false
			continue
		}
		prevSpace = c == ' ' || c == '\t'
	}
	return strings.TrimSpace(val)
}

func advanceInsideQuote(val string, i int, quote byte) (int, byte) {
	if quote == '"' && val[i] == '\\' && i+1 < len(val) && (val[i+1] == '"' || val[i+1] == '\\') {
		return i + 1, quote
	}
	if val[i] == quote {
		return i, 0
	}
	return i, quote
}

func (st *loadState) parseIncludeStmt(ctx context.Context, filePath string, lineNo int, key, val string, depth int) (configStmt, bool, error) {
	patterns, err := splitConfigTokens(val)
	if err != nil || len(patterns) == 0 {
		return configStmt{}, false, i18n.EF(ErrInvalidConfig, i18n.KeyHostOpenSSHInvalidClause,
			i18n.BoundStr("file", filePath), i18n.Int("line", lineNo), i18n.Str("clause", "Include"))
	}
	stmt := configStmt{kind: stmtInclude, file: filePath, line: lineNo, key: key, rawVal: val, patterns: patterns}
	if st.mode != includeModeFileFollow {
		st.diagnostics = append(st.diagnostics, newIncludeSkippedDiag(st.mode, filePath, lineNo, patterns))
		return stmt, true, nil
	}
	for _, pat := range patterns {
		targets, rErr := st.resolveIncludePattern(pat)
		if rErr != nil {
			return configStmt{}, false, i18n.WrapS(ErrInvalidConfig, rErr, i18n.KeyHostOpenSSHLineError,
				i18n.BoundStr("file", filePath), i18n.Int("line", lineNo))
		}
		for _, target := range targets {
			child, exists, lErr := st.loadFile(ctx, target, depth+1)
			if lErr != nil {
				return configStmt{}, false, lErr
			}
			if exists {
				stmt.included = append(stmt.included, child)
			}
		}
	}
	return stmt, true, nil
}

func splitConfigKeywordValue(line string) (key, val string, err error) {
	i := strings.IndexFunc(line, func(r rune) bool { return r == ' ' || r == '\t' || r == '=' })
	if i <= 0 {
		return "", "", i18n.E(i18n.KeyHostOpenSSHDirectiveMissingValue, i18n.BoundStr("key", line))
	}
	key = line[:i]
	rest := strings.TrimLeft(line[i:], " \t")
	if strings.HasPrefix(rest, "=") {
		rest = strings.TrimLeft(rest[1:], " \t")
	}
	val = strings.TrimSpace(rest)
	if val == "" {
		return "", "", i18n.E(i18n.KeyHostOpenSSHDirectiveMissingValue, i18n.BoundStr("key", key))
	}
	return key, val, nil
}

func splitConfigTokens(raw string) ([]string, error) {
	var out []string
	for i := 0; i < len(raw); {
		if raw[i] == ' ' || raw[i] == '\t' {
			i++
			continue
		}
		// 空白词元边界处的未加引号 # 开启行内注释，后续内容全部忽略（不污染 Host/Match/Include 词元）。
		if raw[i] == '#' {
			break
		}
		tok, next, err := readConfigToken(raw, i)
		if err != nil {
			return nil, err
		}
		out, i = append(out, tok), next
	}
	return out, nil
}

func readConfigToken(raw string, start int) (string, int, error) {
	var b strings.Builder
	for i := start; i < len(raw); {
		if raw[i] == ' ' || raw[i] == '\t' {
			return b.String(), i, nil
		}
		if raw[i] == '"' || raw[i] == '\'' {
			seg, next, err := scanConfigQuote(raw, i)
			if err != nil {
				return "", 0, err
			}
			b.WriteString(seg)
			i = next
			continue
		}
		b.WriteByte(raw[i])
		i++
	}
	return b.String(), len(raw), nil
}

func scanConfigQuote(raw string, start int) (string, int, error) {
	q := raw[start]
	var b strings.Builder
	for i := start + 1; i < len(raw); i++ {
		if q == '"' && raw[i] == '\\' && i+1 < len(raw) && (raw[i+1] == '"' || raw[i+1] == '\\') {
			i++
			b.WriteByte(raw[i])
			continue
		}
		if raw[i] == q {
			return b.String(), i + 1, nil
		}
		b.WriteByte(raw[i])
	}
	return "", 0, i18n.E(i18n.KeyHostOpenSSHUnclosedQuote)
}
