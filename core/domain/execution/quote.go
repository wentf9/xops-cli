package execution

import (
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"github.com/wentf9/xops-cli/core/domain/security"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

func QuotePOSIX(arg string) (string, error) {
	if hasForbiddenCommandText(arg) {
		return "", fmt.Errorf("%w: posix_arg contains forbidden control or unquotable characters", ErrInvalidShellQuote)
	}
	return quotePOSIXTrusted(arg), nil
}

func quotePOSIXTrusted(arg string) string {
	if arg == "" {
		return "''"
	}
	var b strings.Builder
	b.Grow(len(arg) + 2)
	b.WriteByte('\'')
	for i := range len(arg) {
		if arg[i] == '\'' {
			b.WriteString(`'\''`)
			continue
		}
		b.WriteByte(arg[i])
	}
	b.WriteByte('\'')
	return b.String()
}

// QuoteFish escapes only \\ and \' inside single quotes per Fish syntax (all other chars stay literal).
func QuoteFish(arg string) (string, error) {
	if hasForbiddenCommandText(arg) {
		return "", fmt.Errorf("%w: fish_arg contains forbidden control or unquotable characters", ErrInvalidShellQuote)
	}
	return quoteFishTrusted(arg), nil
}

func quoteFishTrusted(arg string) string {
	if arg == "" {
		return "''"
	}
	var b strings.Builder
	b.Grow(len(arg) + 2)
	b.WriteByte('\'')
	for i := range len(arg) {
		switch arg[i] {
		case '\\':
			b.WriteString(`\\`)
		case '\'':
			b.WriteString(`\'`)
		default:
			b.WriteByte(arg[i])
		}
	}
	b.WriteByte('\'')
	return b.String()
}

// QuoteCsh escapes ' via '\”, ! as \! (blocking history expansion), and \n as \\\n (avoiding Unmatched quote), rejecting CR.
func QuoteCsh(arg string) (string, error) {
	if hasForbiddenCshText(arg) {
		return "", fmt.Errorf("%w: csh_arg contains forbidden control or unquotable characters", ErrInvalidShellQuote)
	}
	return quoteCshTrusted(arg), nil
}

func isForbiddenCshRune(r rune) bool {
	if r == '\n' || r == '\t' {
		return false
	}
	return isForbiddenStrictRune(r)
}

func hasForbiddenCshText(s string) bool {
	return !utf8.ValidString(s) || strings.IndexByte(s, 0) >= 0 || strings.ContainsFunc(s, isForbiddenCshRune)
}

func quoteCshTrusted(arg string) string {
	if arg == "" {
		return "''"
	}
	var b strings.Builder
	b.Grow(len(arg) + 8)
	b.WriteByte('\'')
	for i := range len(arg) {
		switch arg[i] {
		case '\'':
			b.WriteString(`'\''`)
		case '!':
			b.WriteString(`\!`)
		case '\n':
			b.WriteString("\\\n")
		default:
			b.WriteByte(arg[i])
		}
	}
	b.WriteByte('\'')
	return b.String()
}

func quoteForUnixDialect(dialect LaunchDialect, arg string) (string, error) {
	switch dialect {
	case DialectPOSIX:
		return QuotePOSIX(arg)
	case DialectFish:
		return QuoteFish(arg)
	case DialectCsh:
		return QuoteCsh(arg)
	default:
		return "", ErrUnsupportedExecutionCombination
	}
}

// QuotePowerShell rejects Unicode smart single quotes (U+2018..U+201B) because PowerShell treats them as single-quote delimiters.
func QuotePowerShell(arg string) (string, error) {
	if hasForbiddenCommandText(arg) {
		return "", fmt.Errorf("%w: powershell_arg contains forbidden control or unquotable characters", ErrInvalidShellQuote)
	}
	if strings.ContainsFunc(arg, isPowerShellSmartSingleQuote) {
		return "", fmt.Errorf("%w: powershell_arg contains forbidden control or unquotable characters", ErrInvalidShellQuote)
	}
	return quotePowerShellTrusted(arg), nil
}

func quotePowerShellTrusted(arg string) string {
	if arg == "" {
		return "''"
	}
	var b strings.Builder
	b.Grow(len(arg) + 2)
	b.WriteByte('\'')
	for i := range len(arg) {
		if arg[i] == '\'' {
			b.WriteString("''")
			continue
		}
		b.WriteByte(arg[i])
	}
	b.WriteByte('\'')
	return b.String()
}

func isPowerShellSmartSingleQuote(r rune) bool {
	return r == '\u2018' || r == '\u2019' || r == '\u201a' || r == '\u201b'
}

// QuoteCmdArg rejects newlines and cmd.exe metacharacters due to unavoidable %VAR%/!VAR! double expansion.
// Rejects trailing '\' when double-quoting so Win32 CommandLineToArgvW cannot parse \" as an escaped quote.
func QuoteCmdArg(arg string) (string, error) {
	if err := validateCmdText(arg, "cmd_arg"); err != nil {
		return "", err
	}
	if arg == "" {
		return `""`, nil
	}
	if !strings.ContainsAny(arg, " \t,;=") {
		return arg, nil
	}
	if strings.HasSuffix(arg, `\`) {
		return "", fmt.Errorf("%w: cmd_arg contains forbidden control or unquotable characters", ErrInvalidShellQuote)
	}
	return `"` + arg + `"`, nil
}

func validateCmdText(val, label string) error {
	if hasForbiddenStrictText(val) {
		return fmt.Errorf("%w: %s contains forbidden control or unquotable characters", ErrInvalidShellQuote, label)
	}
	if strings.ContainsAny(val, "\"%!^&|<>()\r\n") {
		return fmt.Errorf("%w: %s contains forbidden control or unquotable characters", ErrInvalidShellQuote, label)
	}
	return nil
}

// EncodePowerShellUTF16LEBase64 encodes UTF-16LE Base64 for PowerShell -EncodedCommand to bypass outer shell quoting.
func EncodePowerShellUTF16LEBase64(script string) (string, error) {
	if script == "" || hasForbiddenCommandText(script) {
		return "", fmt.Errorf("%w: powershell_script contains forbidden control or unquotable characters", ErrInvalidShellQuote)
	}
	units := utf16.Encode([]rune(script))
	raw := make([]byte, len(units)*2)
	for i, u := range units {
		binary.LittleEndian.PutUint16(raw[i*2:], u)
	}
	return base64.StdEncoding.EncodeToString(raw), nil
}

func redactCommandSummary(p CommandPlan) string {
	if !p.IsValid() {
		return "<invalid command plan>"
	}
	return formatRedactedSummary(fmt.Sprintf("[%s:%s/%s]", p.kind, p.profile.Dialect(), p.profile.Interpreter()), p.command, p.argv, optRemotePathStr(p.workDir), p.env, p.pty)
}

func formatRedactedSummary(header, command string, argv []string, wdStr string, env []envEntry, pty bool) string {
	parts := []string{header}
	if wdStr != "" {
		parts = append(parts, "cwd="+security.SanitizePromptText(wdStr))
	}
	if len(env) > 0 {
		keys := make([]string, len(env))
		for i, kv := range env {
			keys[i] = kv.key
		}
		parts = append(parts, "env=["+strings.Join(keys, ",")+"]")
	}
	if pty {
		parts = append(parts, "pty=true")
	}
	parts = append(parts, formatRedactedPayload(command, argv))
	return strings.Join(parts, " ")
}

func formatRedactedPayload(command string, argv []string) string {
	raw := joinCommandPayload(command, argv)
	masked := security.RedactInlineSecrets(raw)
	sanitized := security.SanitizePromptText(masked)
	return truncateRunes(sanitized, maxSummaryRunes)
}

func joinCommandPayload(command string, argv []string) string {
	raw := command
	if len(argv) > 0 {
		args := strings.Join(argv, " ")
		if raw == "" {
			raw = args
		} else {
			raw = raw + " -- " + args
		}
	}
	return raw
}

func formatAuditCommandPayload(kind PlanKind, command string, argv []string, wdStr string, env []envEntry, pty bool) string {
	var parts []string
	if kind == PlanKindScript {
		parts = append(parts, "[script]")
	}
	if wdStr != "" {
		parts = append(parts, "cwd="+wdStr)
	}
	if len(env) > 0 {
		keys := make([]string, len(env))
		for i, kv := range env {
			keys[i] = kv.key
		}
		parts = append(parts, "env=["+strings.Join(keys, ",")+"]")
	}
	if pty {
		parts = append(parts, "pty=true")
	}
	if body := joinCommandPayload(command, argv); body != "" {
		parts = append(parts, body)
	}
	return strings.Join(parts, " ")
}

func truncateRunes(s string, maxRunes int) string {
	runes := []rune(s)
	if len(runes) <= maxRunes {
		return s
	}
	return string(runes[:maxRunes]) + "..."
}
