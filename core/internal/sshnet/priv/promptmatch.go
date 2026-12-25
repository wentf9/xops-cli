package priv

import (
	"bytes"
	"regexp"
	"strings"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/ports"
)

const (
	sudoRSPromptPrefix         = "[sudo: "
	maxSudoRSSuffixBytes       = 64
	maxCustomPromptWindowBytes = 4096
)

func compileCustomPromptPattern(req ports.PrivilegeRequest) (*regexp.Regexp, error) {
	pat, hasPattern := req.PromptPattern().Get()
	if !hasPattern {
		return nil, nil
	}
	if req.Method() == ports.PrivilegeMethodSudo {
		return nil, domi18n.EF(ports.ErrInvalidArgument, domi18n.KeyCommonNotSupported, domi18n.Str("feature", "sudo_prompt_pattern"))
	}
	if pat == "" {
		return nil, domi18n.EF(ports.ErrInvalidArgument, domi18n.KeyCommonFieldEmpty, domi18n.Str("field", "prompt_pattern"))
	}
	re, err := regexp.Compile(pat)
	if err != nil {
		return nil, domi18n.WrapS(ports.ErrInvalidArgument, err, domi18n.KeyCommonFieldInvalid,
			domi18n.Str("field", "prompt_pattern"), domi18n.BoundStr("value", pat))
	}
	return re, nil
}

func matchCustomPrompt(re *regexp.Regexp, data []byte, remainingWindow int) (start, end int, found, needMore bool) {
	if re == nil || remainingWindow <= 0 {
		return 0, 0, false, false
	}
	winLen := min(len(data), remainingWindow)
	if s, e, ok := findNonEmptyRegexIndex(re, data[:winLen]); ok {
		return s, e, true, false
	}
	if len(data) < remainingWindow {
		return 0, 0, false, true
	}
	return 0, 0, false, false
}

func findNonEmptyRegexIndex(re *regexp.Regexp, win []byte) (int, int, bool) {
	if len(win) == 0 {
		return 0, 0, false
	}
	if loc := re.FindIndex(win); loc != nil && loc[1] > loc[0] {
		return loc[0], loc[1], true
	}
	for _, loc := range re.FindAllIndex(win, -1) {
		if loc[1] > loc[0] {
			return loc[0], loc[1], true
		}
	}
	return 0, 0, false
}

// sudoPromptFeedback 吞噬 sudo-rs 提示后的掩码回显（*/\b/空格/\r），遇换行或诊断字节即停止。
type sudoPromptFeedback bool

func (f *sudoPromptFeedback) consume(data []byte) []byte {
	for *f && len(data) > 0 {
		switch data[0] {
		case '*', '\b', ' ', '\r':
			data = data[1:]
		case '\n':
			data = data[1:]
			*f = false
		default:
			*f = false
		}
	}
	return data
}

func matchPrivilegePrompt(method ports.PrivilegeMethod, promptToken string, data []byte) (start, end int, found, needMore bool) {
	switch method {
	case ports.PrivilegeMethodSudo:
		return matchSudoPrompt(promptToken, data)
	case ports.PrivilegeMethodSu:
		return matchKeywordPrompt(data, "password:")
	case ports.PrivilegeMethodDoas:
		return matchKeywordPrompt(data, "password:")
	default:
		return 0, 0, false, false
	}
}

func matchSudoPrompt(marker string, data []byte) (start, end int, found, needMore bool) {
	if marker == "" {
		return 0, 0, false, false
	}
	idx := bytes.Index(data, []byte(marker))
	if idx < 0 {
		return 0, 0, false, hasPartialTail(data, marker) || hasPartialTail(data, sudoRSPromptPrefix)
	}
	mStart, mEnd := idx, idx+len(marker)
	if !bytes.HasSuffix(data[:mStart], []byte(sudoRSPromptPrefix)) {
		return mStart, mEnd, true, false
	}
	return expandSudoRSEnvelope(data, mStart, mEnd)
}

func expandSudoRSEnvelope(data []byte, start, end int) (int, int, bool, bool) {
	suffix := data[end:]
	if len(suffix) == 0 || (len(suffix) == 1 && suffix[0] == ']') {
		return 0, 0, false, true
	}
	if suffix[0] != ']' || suffix[1] != ' ' {
		return start, end, true, false
	}
	win := suffix[:min(len(suffix), maxSudoRSSuffixBytes)]
	if colonEnd, ok := findPromptColonEnd(win); ok {
		return start - len(sudoRSPromptPrefix), end + colonEnd, true, false
	}
	if len(suffix) < maxSudoRSSuffixBytes && !bytes.ContainsAny(suffix, "\r\n") {
		return 0, 0, false, true
	}
	return start, end, true, false
}

func findPromptColonEnd(win []byte) (int, bool) {
	// 原始 UTF-8 字节匹配本地化 sudo-rs 全角冒号（U+FF1A），避免源码出现全角字面量。
	fwColon := []byte{0xef, 0xbc, 0x9a}
	for i := 0; i < len(win); i++ {
		if win[i] == '\r' || win[i] == '\n' {
			return 0, false
		}
		if win[i] == ':' {
			return i + 1, true
		}
		if bytes.HasPrefix(win[i:], fwColon) {
			return i + len(fwColon), true
		}
	}
	return 0, false
}

func asciiLowerByte(b byte) byte {
	if b >= 'A' && b <= 'Z' {
		return b + ('a' - 'A')
	}
	return b
}

func toLowerASCIIString(s string) string {
	for i := range len(s) {
		if s[i] >= 'A' && s[i] <= 'Z' {
			b := make([]byte, len(s))
			copy(b, s[:i])
			for j := i; j < len(s); j++ {
				b[j] = asciiLowerByte(s[j])
			}
			return string(b)
		}
	}
	return s
}

func normalizeDiagForClassify(diag string) string {
	stripped := security.StripTerminalEscapes(diag, security.TerminalStripOptions{
		PreserveNewlines: true,
	})
	return toLowerASCIIString(stripped)
}

func indexASCIIFoldBytes(data []byte, needle string) int {
	nLen := len(needle)
	if nLen == 0 || len(data) < nLen {
		return -1
	}
	first := asciiLowerByte(needle[0])
	limit := len(data) - nLen
	for i := 0; i <= limit; i++ {
		if asciiLowerByte(data[i]) != first {
			continue
		}
		matched := true
		for j := 1; j < nLen; j++ {
			if asciiLowerByte(data[i+j]) != asciiLowerByte(needle[j]) {
				matched = false
				break
			}
		}
		if matched {
			return i
		}
	}
	return -1
}

func hasPartialTailASCIIFold(data []byte, prefix string) bool {
	limit := min(len(prefix)-1, len(data))
	for size := 1; size <= limit; size++ {
		tail := data[len(data)-size:]
		matched := true
		for j := range size {
			if asciiLowerByte(tail[j]) != asciiLowerByte(prefix[j]) {
				matched = false
				break
			}
		}
		if matched {
			return true
		}
	}
	return false
}

func matchKeywordPrompt(data []byte, keyword string) (start, end int, found, needMore bool) {
	if keyword == "" {
		return 0, 0, false, false
	}
	if idx := indexASCIIFoldBytes(data, keyword); idx >= 0 {
		endIdx := idx + len(keyword)
		if endIdx < len(data) && data[endIdx] == ' ' {
			endIdx++
		}
		return idx, endIdx, true, false
	}
	return 0, 0, false, hasPartialTailASCIIFold(data, keyword)
}

func hasPartialTail(data []byte, prefix string) bool {
	limit := min(len(prefix)-1, len(data))
	for size := 1; size <= limit; size++ {
		if bytes.HasSuffix(data, []byte(prefix[:size])) {
			return true
		}
	}
	return false
}

// isPermissionPolicyDeniedDiagnostic 仅在 doas 下将 "operation not permitted" 判为策略拒绝，防 su/sudo 登录壳 ulimit/mesg 告警误阻断重弹窗。
func isPermissionPolicyDeniedDiagnostic(method ports.PrivilegeMethod, diag string) bool {
	lower := normalizeDiagForClassify(diag)
	for _, needle := range [...]string{
		"not in the sudoers",
		"is not allowed to execute",
		"may not run sudo",
		"not allowed to run",
	} {
		if strings.Contains(lower, needle) {
			return true
		}
	}
	if method == ports.PrivilegeMethodDoas {
		return strings.Contains(lower, "doas: operation not permitted") ||
			strings.Contains(lower, "doas: not enabled") ||
			strings.Contains(lower, "doas.conf") ||
			(strings.Contains(lower, "operation not permitted") && !isPasswordRejectedNormalized(lower))
	}
	return false
}

// isCommandNotFoundDiagnostic 仅凭发密前诊断识别缺失提权工具或 /bin/sh、/usr/bin/env，排除 /etc/sudoers 等配置文件缺失误判。
func isCommandNotFoundDiagnostic(method ports.PrivilegeMethod, preSendDiag string) bool {
	normalized := normalizeDiagForClassify(preSendDiag)
	for rawLine := range strings.SplitSeq(normalized, "\n") {
		line := strings.TrimSpace(rawLine)
		if line != "" && isCommandNotFoundLine(method, line) {
			return true
		}
	}
	return false
}

func isCommandNotFoundLine(method ports.PrivilegeMethod, line string) bool {
	rawProg, prog, rest, hasColon := extractDiagProgramPrefix(line)
	if !hasColon {
		return strings.Contains(line, "command not found") && referencesEscalationBinary(method, line)
	}
	if isPrivToolProgram(prog) {
		return (prog == method.String() && isDirectNotFoundText(rest)) ||
			(strings.Contains(rest, "command not found") && referencesEscalationBinary(method, rest))
	}
	isAbsPath := strings.HasPrefix(rawProg, "/")
	if prog == "env" {
		return isEnvNotFoundRest(method, rest, isAbsPath)
	}
	if isShellProgram(prog) {
		return isShellNotFoundRest(method, prog, rest, isAbsPath)
	}
	return strings.Contains(rest, "command not found") && referencesEscalationBinary(method, rest)
}

func isEnvNotFoundRest(method ports.PrivilegeMethod, rest string, isAbsPath bool) bool {
	if isDirectNotFoundText(rest) || (isAbsPath && isExactNoSuchFileText(rest)) {
		return true
	}
	return containsAnyDiagNeedle(rest, "no such file or directory", "can't execute", "not found") &&
		referencesEscalationBinary(method, rest)
}

func isShellNotFoundRest(method ports.PrivilegeMethod, prog, rest string, isAbsPath bool) bool {
	if prog == "sh" && (isDirectNotFoundText(rest) || (isAbsPath && isExactNoSuchFileText(rest))) {
		return true
	}
	return containsAnyDiagNeedle(rest, "command not found", "not found", "no such file or directory", "can't execute", "unknown command") &&
		referencesEscalationBinary(method, rest)
}

func trimDiagRest(rest string) string {
	return strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(rest), "."))
}

func isDirectNotFoundText(rest string) bool {
	trimmed := trimDiagRest(rest)
	return trimmed == "command not found" || trimmed == "not found"
}

func isExactNoSuchFileText(rest string) bool {
	return trimDiagRest(rest) == "no such file or directory"
}

// referencesEscalationBinary 拒绝裸 "env" 词元，防 .zshenv/.cshrc 缺失文件误触发 ErrNotFound。
func referencesEscalationBinary(method ports.PrivilegeMethod, s string) bool {
	target := method.String()
	for _, tok := range splitDiagTokens(s) {
		if isEscalationBinaryToken(target, tok) {
			return true
		}
	}
	return false
}

func splitDiagTokens(s string) []string {
	return strings.FieldsFunc(s, func(r rune) bool {
		switch r {
		case ' ', '\t', '\r', '\n', ':', ';', ',', '\'', '"', '`', '(', ')', '[', ']',
			'\u2018', '\u2019', '\u201c', '\u201d', '\u00ab', '\u00bb':
			return true
		default:
			return false
		}
	})
}

func isEscalationBinaryToken(target, tok string) bool {
	tok = strings.TrimRight(tok, ".")
	if tok == "" {
		return false
	}
	if tok == target || tok == "/bin/sh" {
		return true
	}
	idx := strings.LastIndexByte(tok, '/')
	if idx < 0 {
		return false
	}
	dir, base := tok[:idx], tok[idx+1:]
	if base != target && base != "env" {
		return false
	}
	return dir == "" || dir == "bin" || dir == "sbin" || strings.HasSuffix(dir, "/bin") || strings.HasSuffix(dir, "/sbin")
}

func extractDiagProgramPrefix(line string) (rawProg, prog, rest string, ok bool) {
	before, rest, hasColon := strings.Cut(line, ":")
	if !hasColon {
		return "", "", "", false
	}
	rawProg = strings.TrimSpace(before)
	if rawProg == "" || strings.ContainsAny(rawProg, " \t") {
		return "", "", "", false
	}
	prog = strings.TrimPrefix(rawProg, "-")
	if idx := strings.LastIndexByte(prog, '/'); idx >= 0 {
		prog = prog[idx+1:]
	}
	return rawProg, prog, rest, prog != ""
}

func isPrivToolProgram(prog string) bool {
	switch prog {
	case "sudo", "sudo-rs", "su", "doas":
		return true
	default:
		return false
	}
}

func isShellProgram(prog string) bool {
	switch prog {
	case "sh", "bash", "dash", "ash", "zsh", "ksh", "mksh", "csh", "tcsh", "fish":
		return true
	default:
		return false
	}
}

func containsAnyDiagNeedle(s string, needles ...string) bool {
	for _, needle := range needles {
		if strings.Contains(s, needle) {
			return true
		}
	}
	return false
}

func isUnknownUserDiagnostic(diag string) bool {
	lower := normalizeDiagForClassify(diag)
	for _, needle := range [...]string{
		"unknown user",
		"does not exist",
		"unknown login",
		"no passwd entry for user",
	} {
		if strings.Contains(lower, needle) {
			return true
		}
	}
	return false
}

func isRequireTTYDiagnostic(diag string) bool {
	lower := normalizeDiagForClassify(diag)
	for _, needle := range [...]string{
		"a tty is required",
		"a terminal is required",
		"must be run from a terminal",
		"no tty present",
		"sorry, you must have a tty",
		"you must have a tty to run sudo",
		"requiretty",
		"failed to open /dev/tty",
		"no controlling tty",
		"tcgetattr",
	} {
		if strings.Contains(lower, needle) {
			return true
		}
	}
	return false
}

func isPasswordRequiredDiagnostic(diag string) bool {
	lower := normalizeDiagForClassify(diag)
	for _, needle := range [...]string{
		"a password is required",
		"password is required",
		"authorization required",
	} {
		if strings.Contains(lower, needle) {
			return true
		}
	}
	return false
}

func isPasswordRejectedDiagnostic(diag string) bool {
	return isPasswordRejectedNormalized(normalizeDiagForClassify(diag))
}

func isPasswordRejectedNormalized(lower string) bool {
	for _, needle := range [...]string{
		"sorry, try again",
		"incorrect password",
		"authentication failure",
		"authentication failed",
		"authorization failed",
		"incorrect passphrase",
	} {
		if strings.Contains(lower, needle) {
			return true
		}
	}
	return false
}

type preReadyDiagInput struct {
	Method       ports.PrivilegeMethod
	Diag         string
	PreSendDiag  string
	SentAttempts int
	ExitCode     int
	HasExitCode  bool
	IsSFTP       bool
	SFTPNotFound bool
	SafeSummary  string
}

func classifyPreReadyDiagnostic(in preReadyDiagInput) error {
	if isPermissionPolicyDeniedDiagnostic(in.Method, in.Diag) {
		return wrapPreReadyDiag(ports.ErrPermissionDenied, domi18n.KeyPrivPermissionDenied, in.SafeSummary)
	}
	if isRequireTTYDiagnostic(in.PreSendDiag) {
		if in.IsSFTP {
			return wrapPreReadyDiag(ports.ErrUnsupported, domi18n.KeyPrivSFTPRequiresSudoOrNoPass, in.SafeSummary)
		}
		return wrapPreReadyDiag(ports.ErrUnsupported, domi18n.KeyPrivTTYRequired, in.SafeSummary)
	}
	if in.IsSFTP && in.SFTPNotFound {
		return domi18n.EF(ports.ErrNotFound, domi18n.KeyTransferSFTPServerNotFound)
	}
	canMissing := canClassifyMissingCommand(in)
	if canMissing && in.HasExitCode && in.ExitCode == 127 {
		return wrapPreReadyDiag(ports.ErrNotFound, domi18n.KeyPrivCommandNotFound, in.SafeSummary, domi18n.Str("method", in.Method.String()))
	}
	if isUnknownUserDiagnostic(in.PreSendDiag) {
		return wrapPreReadyDiag(ports.ErrInvalidArgument, domi18n.KeyPrivUnknownUser, in.SafeSummary)
	}
	if canMissing && isCommandNotFoundDiagnostic(in.Method, in.PreSendDiag) {
		return wrapPreReadyDiag(ports.ErrNotFound, domi18n.KeyPrivCommandNotFound, in.SafeSummary, domi18n.Str("method", in.Method.String()))
	}
	return nil
}

func canClassifyMissingCommand(in preReadyDiagInput) bool {
	return in.SentAttempts == 0 && !isPasswordRejectedDiagnostic(in.Diag) && !isPasswordRequiredDiagnostic(in.Diag)
}

func wrapPreReadyDiag(sentinel error, key domi18n.MessageID, safeSummary string, params ...domi18n.Param) error {
	if safeSummary != "" {
		return domi18n.WrapS(sentinel, domi18n.DynamicDetailError(safeSummary), key, params...)
	}
	return domi18n.EF(sentinel, key, params...)
}

func notifyPrivilegeReady(onReady func(bool), sentAttempts int) {
	if onReady != nil {
		onReady(sentAttempts > 0)
	}
}

func classifyPreReadyAuthEnded(diag string, sentAttempts int, nonInteractive bool) error {
	if sentAttempts > 0 || nonInteractive || isPasswordRejectedDiagnostic(diag) {
		return domi18n.EF(ports.ErrAuthFailed, domi18n.KeyPrivAuthRejected)
	}
	if isPasswordRequiredDiagnostic(diag) {
		return domi18n.EF(ports.ErrAuthFailed, domi18n.KeyPrivPasswordRequired)
	}
	return nil
}
