package openssh

import (
	"bufio"
	"bytes"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/i18n"
)

// StreamDiagnostic 描述纯内存流式解析 OpenSSH 配置时产生的非致命结构化告警
// （例如因无磁盘访问而跳过的 Include，或按安全策略失败关闭忽略的 Match exec / canonical）。
// Message 恒为规范英文文本，Localized 携带用于人类可读终端渲染的延迟本地化结构化消息。
type StreamDiagnostic struct {
	Code      string
	Line      int
	Subject   string
	Message   string
	Localized algebraic.Option[domi18n.Message]
}

// ParsedStreamResult 封装对单份内存 OpenSSH 配置流执行纯只读解析后的全部虚拟主机视图与诊断告警。
type ParsedStreamResult struct {
	Hosts       []ports.OpenSSHVirtualHost
	Diagnostics []StreamDiagnostic
}

// ParseConfigStream 在 100% 零磁盘 I/O 与零 Include 文件展开的前提下，使用与 ConfigSource 完全同源的
// 词法解析器、Match 校验器及单一 t4 自上而下 ApplyParsedOption 折叠器解析单份 OpenSSH 配置字节流，
// 供上层 FormatImporter（如 internal/host/store）复用，严禁双份解析器漂移。
func ParseConfigStream(sourceName string, raw []byte, localID algebraic.Option[ports.LocalIdentityInfo]) (ParsedStreamResult, error) {
	name := strings.TrimSpace(sourceName)
	if name == "" {
		name = "ssh_config"
	}
	if id, ok := localID.Get(); ok && !id.IsValid() {
		return ParsedStreamResult{}, i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostInvalidField, i18n.Str("field", "LocalIdentity"))
	}
	doc, diags, err := parseStreamBytes(name, raw)
	if err != nil {
		return ParsedStreamResult{}, err
	}
	aliases := collectConcreteAliases(doc)
	if len(aliases) == 0 {
		return ParsedStreamResult{Diagnostics: diags}, nil
	}
	localUser := ""
	if id, ok := localID.Get(); ok {
		localUser = id.LocalUser()
	}
	hosts := make([]ports.OpenSSHVirtualHost, 0, len(aliases))
	for _, cand := range aliases {
		layer, evalErr := evaluateParsedDocument(doc, cand.origHost, algebraic.None[netaddr.Endpoint](), algebraic.None[option.Username](), localUser, false, true)
		if evalErr != nil {
			return ParsedStreamResult{}, evalErr
		}
		vh, buildErr := ports.NewOpenSSHVirtualHost(ports.OpenSSHVirtualHostSpec{
			Alias:      cand.alias,
			SourceFile: cand.sourceFile,
			Endpoint:   deriveVirtualHostEndpoint(cand.origHost, layer),
			User:       layer.User(),
			Proxy:      layer.Proxy(),
			Layer:      layer,
		})
		if buildErr != nil {
			return ParsedStreamResult{}, buildErr
		}
		hosts = append(hosts, vh)
	}
	return ParsedStreamResult{Hosts: hosts, Diagnostics: diags}, nil
}

func evaluateParsedDocument(
	doc *parsedFile,
	target option.OriginalHostSpec,
	endpoint algebraic.Option[netaddr.Endpoint],
	overrideUser algebraic.Option[option.Username],
	localUser string,
	canonicalPass bool,
	offlineStream bool,
) (option.OptionLayer, error) {
	res, err := evaluateParsedDocumentMatch(doc, target, endpoint, overrideUser, localUser, canonicalPass, offlineStream)
	if err != nil {
		return option.UnsetOptionLayer(), err
	}
	return res.Layer(), nil
}

func evaluateParsedDocumentMatch(
	doc *parsedFile,
	target option.OriginalHostSpec,
	endpoint algebraic.Option[netaddr.Endpoint],
	overrideUser algebraic.Option[option.Username],
	localUser string,
	canonicalPass bool,
	offlineStream bool,
) (ports.OpenSSHMatchResult, error) {
	ec := &evalContext{
		target:       target,
		endpoint:     endpoint,
		overrideUser: overrideUser,
		localUser:    localUser,
		layer:        option.UnsetOptionLayer(),
	}
	pass1 := evalPass{
		canonicalPass: false,
		allowNotCanon: true,
		passFinal:     false,
		useCanonHost:  false,
	}
	if err := ec.evalFile(doc, true, false, pass1); err != nil {
		return zeroVal[ports.OpenSSHMatchResult](), err
	}
	if doc != nil && (doc.hasFinal || canonicalPass) {
		pass2Canon := canonicalPass || doc.hasFinal
		pass2AllowNotCanon := false
		if offlineStream {
			pass2Canon = false
			pass2AllowNotCanon = true
		}
		pass2 := evalPass{
			canonicalPass: pass2Canon,
			allowNotCanon: pass2AllowNotCanon,
			passFinal:     doc.hasFinal,
			useCanonHost:  true,
		}
		if err := ec.evalFile(doc, true, false, pass2); err != nil {
			return zeroVal[ports.OpenSSHMatchResult](), err
		}
	}
	return ports.NewOpenSSHMatchResult(ports.OpenSSHMatchResultSpec{
		Layer:               ec.layer,
		MatchedExplicitHost: ec.matchedExplicitHost,
		MatchedLiteralAlias: ec.matchedLiteralAlias,
		MatchedPattern:      ec.matchedPattern,
		SourceFile:          ec.matchedSourceFile,
	})
}

func parseStreamBytes(sourceName string, raw []byte) (*parsedFile, []StreamDiagnostic, error) {
	doc := &parsedFile{path: sourceName}
	var diags []StreamDiagnostic
	sc := bufio.NewScanner(bytes.NewReader(raw))
	sc.Buffer(make([]byte, 0, 4096), int(min(int64(len(raw))+1024, 1<<20)))
	lineNo := 0
	for sc.Scan() {
		lineNo++
		stmt, ok, lineDiag, err := parseStreamLine(sourceName, lineNo, sc.Text())
		if err != nil {
			return nil, nil, err
		}
		if lineDiag.Code != "" {
			diags = append(diags, lineDiag)
		}
		if ok {
			doc.stmts = append(doc.stmts, stmt)
			if stmt.matchFinal {
				doc.hasFinal = true
			}
		}
	}
	if err := sc.Err(); err != nil {
		return nil, nil, i18n.WrapS(ErrInvalidConfig, err, i18n.KeyHostReadFailed, i18n.BoundStr("path", sourceName))
	}
	return doc, diags, nil
}

func parseStreamLine(sourceName string, lineNo int, rawLine string) (configStmt, bool, StreamDiagnostic, error) {
	trimmed := strings.TrimSpace(strings.TrimSuffix(rawLine, "\r"))
	if trimmed == "" || trimmed[0] == '#' {
		return configStmt{}, false, StreamDiagnostic{}, nil
	}
	key, val, err := splitConfigKeywordValue(trimmed)
	if err != nil {
		return configStmt{}, false, StreamDiagnostic{}, i18n.WrapS(ErrInvalidConfig, err, i18n.KeyHostOpenSSHLineError, i18n.BoundStr("file", sourceName), i18n.Int("line", lineNo))
	}
	switch strings.ToLower(key) {
	case "host":
		stmt, ok, pErr := parseHostStmt(sourceName, lineNo, key, val)
		return stmt, ok, StreamDiagnostic{}, pErr
	case "match":
		stmt, ok, pErr := parseMatchStmt(sourceName, lineNo, key, val)
		if pErr != nil {
			return configStmt{}, false, StreamDiagnostic{}, pErr
		}
		return stmt, ok, matchStreamDiagnostic(stmt), nil
	case "include":
		return parseStreamInclude(sourceName, lineNo, key, val)
	default:
		stmt, ok, pErr := parseDirectiveStmt(sourceName, lineNo, key, val)
		return stmt, ok, StreamDiagnostic{}, pErr
	}
}

func parseStreamInclude(sourceName string, lineNo int, key, val string) (configStmt, bool, StreamDiagnostic, error) {
	pats, err := splitConfigTokens(val)
	if err != nil || len(pats) == 0 {
		return configStmt{}, false, StreamDiagnostic{}, i18n.EF(ErrInvalidConfig, i18n.KeyHostOpenSSHInvalidClause, i18n.BoundStr("file", sourceName), i18n.Int("line", lineNo), i18n.Str("clause", "Include"))
	}
	msg := i18n.NewMessage(
		i18n.KeyHostOpenSSHDiagIncludeSkip,
		i18n.Int("line", lineNo),
		i18n.BoundStr("patterns", strings.Join(pats, " ")),
	)
	diag := StreamDiagnostic{
		Code:      "include_skipped",
		Line:      lineNo,
		Subject:   pats[0],
		Message:   msg.Canonical(),
		Localized: algebraic.Some(msg),
	}
	return configStmt{kind: stmtInclude, file: sourceName, line: lineNo, key: key, rawVal: val, patterns: pats}, true, diag, nil
}

func matchStreamDiagnostic(stmt configStmt) StreamDiagnostic {
	if stmt.matchCanonical == matchCanonicalOnly {
		msg := i18n.NewMessage(i18n.KeyHostOpenSSHDiagMatchCanon, i18n.Int("line", stmt.line))
		return StreamDiagnostic{
			Code:      "match_canonical_ignored",
			Line:      stmt.line,
			Subject:   "canonical",
			Message:   msg.Canonical(),
			Localized: algebraic.Some(msg),
		}
	}
	for i := 0; i < len(stmt.patterns); {
		kw, _, inlineVal, hasEq := parseMatchKeyword(stmt.patterns[i])
		i++
		if kw == "all" || kw == "canonical" || kw == "final" {
			continue
		}
		if kw == "exec" {
			msg := i18n.NewMessage(i18n.KeyHostOpenSSHDiagMatchExec, i18n.Int("line", stmt.line))
			return StreamDiagnostic{
				Code:      "match_exec_ignored",
				Line:      stmt.line,
				Subject:   "exec",
				Message:   msg.Canonical(),
				Localized: algebraic.Some(msg),
			}
		}
		_, nextIdx, ok := readMatchCriterionArg(stmt.patterns, i, inlineVal, hasEq)
		if !ok {
			break
		}
		i = nextIdx
	}
	return StreamDiagnostic{}
}
