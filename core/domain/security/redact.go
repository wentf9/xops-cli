package security

import "strings"

const (
	redactedPlaceholder   = "[REDACTED]"
	redactedPrivKeyMarker = "[REDACTED_PRIVATE_KEY]"
	pemBeginPrefix        = "-----BEGIN "
	pemEndPrefix          = "-----END "
	pemDashesSuffix       = "-----"
	pemPrivKeyKeyword     = "PRIVATE KEY"
)

type redactCursor struct {
	curCmd         string
	wrapperCmd     string
	skipWrapperArg bool
	shellExpectCmd bool
	atCmdStart     bool
}

func RedactInlineSecrets(raw string) string {
	if raw == "" {
		return ""
	}
	var b strings.Builder
	b.Grow(len(raw))
	cur := redactCursor{atCmdStart: true}
	for i := 0; i < len(raw); {
		i = cur.step(&b, raw, i)
	}
	return b.String()
}

func (c *redactCursor) resetCommandStart() {
	c.curCmd = ""
	c.wrapperCmd = ""
	c.skipWrapperArg = false
	c.shellExpectCmd = false
	c.atCmdStart = true
}

func (c *redactCursor) step(b *strings.Builder, raw string, i int) int {
	if end, ok := matchPEMPrivateKey(raw, i); ok {
		b.WriteString(redactedPrivKeyMarker)
		c.atCmdStart, c.wrapperCmd, c.skipWrapperArg, c.shellExpectCmd = false, "", false, false
		return end
	}
	if isCmdSeparator(raw[i]) {
		b.WriteByte(raw[i])
		c.resetCommandStart()
		return i + 1
	}
	if c.shellExpectCmd && !isHorizSpace(raw[i]) {
		c.resetCommandStart()
		if raw[i] == '\'' || raw[i] == '"' {
			b.WriteByte(raw[i])
			return i + 1
		}
		if raw[i] == '^' && i+1 < len(raw) && raw[i+1] == '"' {
			b.WriteString(`^"`)
			return i + 2
		}
	}
	if valStart, valEnd, ok := findRedactedSpan(raw, i, c.curCmd); ok {
		b.WriteString(raw[i:valStart])
		b.WriteString(redactedPlaceholder)
		c.atCmdStart = c.atCmdStart && isEnvAssignmentPrefix(raw[i:valEnd])
		return valEnd
	}
	if c.atCmdStart && isHorizSpace(raw[i]) {
		b.WriteByte(raw[i])
		return i + 1
	}
	if c.atCmdStart && strings.HasPrefix(raw[i:], `'\''`) {
		b.WriteString(`'\''`)
		return i + 4
	}
	if c.atCmdStart && (raw[i] == '\'' || raw[i] == '"') {
		b.WriteByte(raw[i])
		return i + 1
	}
	if c.atCmdStart {
		return c.stepCmdStartToken(b, raw, i)
	}
	if isShellCommand(c.curCmd) && (i == 0 || isHorizSpace(raw[i-1])) {
		if next, ok := matchShellSubcmdFlagEnd(raw, i, c.curCmd); ok {
			b.WriteString(raw[i:next])
			c.shellExpectCmd = true
			return next
		}
	}
	b.WriteByte(raw[i])
	return i + 1
}

func matchShellSubcmdFlagEnd(raw string, i int, curCmd string) (int, bool) {
	tokEnd := scanCmdTokenEnd(raw, i)
	if !isShellSubcmdFlag(curCmd, raw[i:tokEnd]) {
		return 0, false
	}
	return tokEnd, true
}

func (c *redactCursor) stepCmdStartToken(b *strings.Builder, raw string, i int) int {
	tokEnd := scanCmdTokenEnd(raw, i)
	tok := raw[i:tokEnd]
	b.WriteString(tok)
	if c.skipWrapperArg {
		c.skipWrapperArg = false
		return tokEnd
	}
	if isEnvAssignmentPrefix(tok) {
		return tokEnd
	}
	if c.wrapperCmd != "" {
		if tok == "--" {
			c.skipWrapperArg = c.wrapperCmd == "timeout"
			c.wrapperCmd = ""
			return tokEnd
		}
		if strings.HasPrefix(tok, "-") {
			c.skipWrapperArg = wrapperFlagTakesArg(c.wrapperCmd, tok)
			return tokEnd
		}
		if c.wrapperCmd == "timeout" {
			c.wrapperCmd = ""
			return tokEnd
		}
	}
	norm := normalizeCmdName(tok)
	if isWrapperCommand(norm) {
		c.wrapperCmd = norm
		return tokEnd
	}
	c.curCmd, c.wrapperCmd, c.atCmdStart = norm, "", false
	return tokEnd
}

func findRedactedSpan(raw string, pos int, curCmd string) (int, int, bool) {
	if passStart, passEnd, ok := matchURLCredentialSpan(raw, pos); ok {
		return passStart, passEnd, true
	}
	if valStart, valEnd, ok := matchAuthSchemeSpan(raw, pos, false); ok {
		return valStart, valEnd, true
	}
	if valStart, valEnd, ok := matchToolSecretFlagSpan(raw, pos, curCmd); ok {
		return valStart, valEnd, true
	}
	if valStart, valEnd, ok := matchShellEnvSetSpan(raw, pos, curCmd); ok {
		return valStart, valEnd, true
	}
	if valStart, valEnd, ok := matchUserPassFlagSpan(raw, pos); ok {
		return valStart, valEnd, true
	}
	return matchKVSecretSpan(raw, pos)
}

func isPEMPrivateKeyLine(line, prefix string) bool {
	if !strings.HasPrefix(line, prefix) || !strings.HasSuffix(line, pemDashesSuffix) {
		return false
	}
	label := line[len(prefix) : len(line)-len(pemDashesSuffix)]
	return strings.Contains(label, pemPrivKeyKeyword)
}

func matchPEMPrivateKey(s string, pos int) (int, bool) {
	if !strings.HasPrefix(s[pos:], pemBeginPrefix) {
		return 0, false
	}
	lineEnd := strings.IndexByte(s[pos:], '\n')
	headerEnd := len(s)
	if lineEnd >= 0 {
		headerEnd = pos + lineEnd
	}
	header := strings.TrimRight(s[pos:headerEnd], "\r")
	if !isPEMPrivateKeyLine(header, pemBeginPrefix) {
		return 0, false
	}
	searchFrom := pos + len(header)
	for searchFrom < len(s) {
		endIdx := strings.Index(s[searchFrom:], pemEndPrefix)
		if endIdx < 0 {
			break
		}
		endStart := searchFrom + endIdx
		endLineOff := strings.IndexByte(s[endStart:], '\n')
		endLineEnd := len(s)
		if endLineOff >= 0 {
			endLineEnd = endStart + endLineOff
		}
		endLine := strings.TrimRight(s[endStart:endLineEnd], "\r")
		if isPEMPrivateKeyLine(endLine, pemEndPrefix) {
			return endStart + len(endLine), true
		}
		searchFrom = endStart + len(pemEndPrefix)
	}
	return len(s), true
}

func matchURLCredentialSpan(s string, pos int) (int, int, bool) {
	infoStart, ok := matchURLSchemeEnd(s, pos)
	if !ok {
		return 0, 0, false
	}
	return scanURLUserPassSpan(s, infoStart)
}

func matchURLSchemeEnd(s string, pos int) (int, bool) {
	if (pos > 0 && isIdentOrHyphenByte(s[pos-1])) || !isAlphaByte(s[pos]) {
		return 0, false
	}
	p := pos + 1
	for p < len(s) && isURLSchemeChar(s[p]) {
		p++
	}
	if p+3 > len(s) || s[p:p+3] != "://" {
		return 0, false
	}
	return p + 3, true
}

func isURLSchemeChar(c byte) bool {
	return isAlphaByte(c) || isDigitByte(c) || c == '+' || c == '-' || c == '.'
}

func scanURLUserPassSpan(s string, infoStart int) (int, int, bool) {
	colonPos := -1
	lastAt := -1
	for j := infoStart; j < len(s); j++ {
		c := s[j]
		if isURLUserInfoStop(c) {
			break
		}
		if c == '@' {
			lastAt = j
			continue
		}
		if c == ':' && colonPos < 0 {
			colonPos = j
		}
	}
	if lastAt < 0 || colonPos < infoStart || colonPos >= lastAt || lastAt <= colonPos+1 {
		return 0, 0, false
	}
	return colonPos + 1, lastAt, true
}

func isURLUserInfoStop(c byte) bool {
	return c == '/' || c == '?' || c == '#' || c == '\'' || c == '"' || c <= ' '
}

func matchAuthSchemeSpan(s string, pos int, allowBasic bool) (int, int, bool) {
	if pos > 0 && isIdentByte(s[pos-1]) {
		return 0, 0, false
	}
	schemes := []string{"bearer"}
	if allowBasic {
		schemes = []string{"bearer", "basic", "token", "apikey", "digest"}
	}
	for _, sc := range schemes {
		n := len(sc)
		if len(s)-pos <= n || !strings.EqualFold(s[pos:pos+n], sc) || !isHorizSpace(s[pos+n]) {
			continue
		}
		valStart := skipHorizSpaces(s, pos+n)
		valEnd := scanSecretValueEnd(s, valStart)
		if valEnd > valStart {
			return valStart, valEnd, true
		}
	}
	return 0, 0, false
}

func matchToolSecretFlagSpan(s string, pos int, curCmd string) (int, int, bool) {
	if pos > 0 && !isHorizSpace(s[pos-1]) {
		return 0, 0, false
	}
	switch curCmd {
	case "sshpass":
		return matchShortAttachedOrSpacedFlag(s, pos, 'p', true)
	case "redis-cli":
		if vs, ve, ok := matchShortAttachedOrSpacedFlag(s, pos, 'a', true); ok {
			return vs, ve, true
		}
		return matchExplicitLongFlag(s, pos, "--pass")
	case "mysql", "mysqldump", "mariadb", "mysqladmin":
		return matchShortAttachedOrSpacedFlag(s, pos, 'p', false)
	default:
		return 0, 0, false
	}
}

func matchShortAttachedOrSpacedFlag(s string, pos int, flag byte, allowSpaced bool) (int, int, bool) {
	if len(s)-pos < 2 || s[pos] != '-' || s[pos+1] != flag {
		return 0, 0, false
	}
	after := pos + 2
	if after < len(s) && !isHorizSpace(s[after]) && !isCmdSeparator(s[after]) {
		valEnd := scanSecretValueEnd(s, after)
		if valEnd > after {
			return after, valEnd, true
		}
		return 0, 0, false
	}
	if !allowSpaced || after >= len(s) || !isHorizSpace(s[after]) {
		return 0, 0, false
	}
	valStart := skipHorizSpaces(s, after)
	valEnd := scanSecretValueEnd(s, valStart)
	if valEnd > valStart {
		return valStart, valEnd, true
	}
	return 0, 0, false
}

func matchExplicitLongFlag(s string, pos int, flag string) (int, int, bool) {
	if len(s)-pos <= len(flag) || !strings.EqualFold(s[pos:pos+len(flag)], flag) {
		return 0, 0, false
	}
	after := pos + len(flag)
	var valStart int
	switch {
	case s[after] == '=':
		valStart = after + 1
	case isHorizSpace(s[after]):
		valStart = skipHorizSpaces(s, after)
	default:
		return 0, 0, false
	}
	valEnd := scanSecretValueEnd(s, valStart)
	if valEnd > valStart {
		return valStart, valEnd, true
	}
	return 0, 0, false
}

func matchShellEnvSetSpan(s string, pos int, curCmd string) (int, int, bool) {
	if (curCmd != "set" && curCmd != "setenv") || (pos > 0 && !isHorizSpace(s[pos-1])) {
		return 0, 0, false
	}
	if pos >= len(s) || !isKeyStartByte(s[pos]) {
		return 0, 0, false
	}
	keyEnd := pos
	for keyEnd < len(s) && isIdentOrHyphenByte(s[keyEnd]) {
		keyEnd++
	}
	if !isSensitiveKey(s[pos:keyEnd]) || keyEnd >= len(s) || !isHorizSpace(s[keyEnd]) {
		return 0, 0, false
	}
	valStart := skipHorizSpaces(s, keyEnd)
	if valStart >= len(s) || isCmdSeparator(s[valStart]) {
		return 0, 0, false
	}
	valEnd := scanSecretValueEnd(s, valStart)
	return valStart, valEnd, valEnd > valStart
}

func matchUserPassFlagSpan(s string, pos int) (int, int, bool) {
	if pos > 0 && !isHorizSpace(s[pos-1]) {
		return 0, 0, false
	}
	var valStart int
	switch {
	case strings.HasPrefix(s[pos:], "-u") && len(s) > pos+2 && isHorizSpace(s[pos+2]):
		valStart = skipHorizSpaces(s, pos+2)
	case strings.HasPrefix(s[pos:], "-U") && len(s) > pos+2 && isHorizSpace(s[pos+2]):
		valStart = skipHorizSpaces(s, pos+2)
	case matchLongUserPrefix(s, pos, "--user", &valStart):
	case matchLongUserPrefix(s, pos, "--proxy-user", &valStart):
	default:
		return 0, 0, false
	}
	if valStart >= len(s) {
		return 0, 0, false
	}
	if s[valStart] == '\'' || s[valStart] == '"' {
		return matchQuotedUserPass(s, valStart)
	}
	for j := valStart; j < len(s); j++ {
		if s[j] == ':' {
			passStart := j + 1
			passEnd := scanSecretValueEnd(s, passStart)
			return passStart, passEnd, passEnd > passStart
		}
		if isSecretValueStop(s[j]) {
			return 0, 0, false
		}
	}
	return 0, 0, false
}

func matchQuotedUserPass(s string, valStart int) (int, int, bool) {
	q := s[valStart]
	var quoteEnd int
	if q == '\'' {
		quoteEnd = scanSingleQuotedSecretEnd(s, valStart)
	} else {
		quoteEnd = scanDoubleQuotedSecretEnd(s, valStart)
	}
	innerStart, innerEnd := valStart+1, quoteEnd
	hasClosingQuote := quoteEnd > valStart+1 && s[quoteEnd-1] == q
	if hasClosingQuote {
		innerEnd--
	}
	colon := strings.IndexByte(s[innerStart:innerEnd], ':')
	if colon < 0 {
		return 0, 0, false
	}
	for k := innerStart; k < innerStart+colon; k++ {
		if s[k] <= ' ' {
			return 0, 0, false
		}
	}
	if innerStart+colon+1 < innerEnd {
		return innerStart + colon + 1, innerEnd, true
	}
	if hasClosingQuote {
		tailEnd := scanSecretValueEnd(s, quoteEnd)
		return quoteEnd, tailEnd, tailEnd > quoteEnd
	}
	return 0, 0, false
}

func matchLongUserPrefix(s string, pos int, flag string, valStart *int) bool {
	if len(s)-pos <= len(flag) || !strings.EqualFold(s[pos:pos+len(flag)], flag) {
		return false
	}
	after := pos + len(flag)
	switch {
	case s[after] == '=':
		*valStart = after + 1
		return true
	case isHorizSpace(s[after]):
		*valStart = skipHorizSpaces(s, after)
		return true
	default:
		return false
	}
}

func matchKVSecretSpan(s string, pos int) (int, int, bool) {
	if vs, ve, ok := matchQuotedAssignSecretSpan(s, pos); ok {
		return vs, ve, true
	}
	if vs, ve, ok := matchPowerShellVarSecretSpan(s, pos); ok {
		return vs, ve, true
	}
	key, afterKey, quoted, ok := scanSensitiveKeyToken(s, pos)
	if !ok {
		return 0, 0, false
	}
	valStart, ok := resolveKVSecretValueStart(s, pos, afterKey, quoted)
	if !ok {
		return 0, 0, false
	}
	if isAuthorizationHeaderKey(key) {
		if vs, ve, okAuth := matchAuthSchemeSpan(s, valStart, true); okAuth {
			return vs, ve, true
		}
	}
	valEnd := scanSecretValueEnd(s, valStart)
	return valStart, valEnd, valEnd > valStart
}

// Handles PowerShell `$env:PASSWORD = '...'` and `$PASSWORD = '...'` even at command start.
func matchPowerShellVarSecretSpan(s string, pos int) (int, int, bool) {
	if s[pos] != '$' || (pos > 0 && isIdentByte(s[pos-1])) {
		return 0, 0, false
	}
	keyStart := pos + 1
	for _, scope := range [...]string{"env:", "global:", "script:", "local:", "private:"} {
		if len(s)-keyStart > len(scope) && strings.EqualFold(s[keyStart:keyStart+len(scope)], scope) {
			keyStart += len(scope)
			break
		}
	}
	if keyStart >= len(s) || !isKeyStartByte(s[keyStart]) {
		return 0, 0, false
	}
	keyEnd := keyStart
	for keyEnd < len(s) && isIdentOrHyphenByte(s[keyEnd]) {
		keyEnd++
	}
	if !isSensitiveKey(s[keyStart:keyEnd]) {
		return 0, 0, false
	}
	sepPos := skipHorizSpaces(s, keyEnd)
	if sepPos >= len(s) || s[sepPos] != '=' {
		return 0, 0, false
	}
	valStart := skipHorizSpaces(s, sepPos+1)
	valEnd := scanSecretValueEnd(s, valStart)
	return valStart, valEnd, valEnd > valStart
}

// Handles Cmd `set "PASSWORD=a b"` and POSIX `export "SECRET=a b"` where KEY=VAL sits inside one quote pair.
func matchQuotedAssignSecretSpan(s string, pos int) (int, int, bool) {
	if (s[pos] != '"' && s[pos] != '\'') || !isQuotedKeyStartBoundary(s, pos) {
		return 0, 0, false
	}
	q := s[pos]
	keyStart := pos + 1
	if keyStart >= len(s) || !isKeyStartByte(s[keyStart]) {
		return 0, 0, false
	}
	keyEnd := keyStart
	for keyEnd < len(s) && isIdentOrHyphenByte(s[keyEnd]) {
		keyEnd++
	}
	if keyEnd >= len(s) || s[keyEnd] != '=' || !isSensitiveKey(s[keyStart:keyEnd]) {
		return 0, 0, false
	}
	valStart := keyEnd + 1
	if valStart < len(s) && s[valStart] == q {
		tailStart := valStart + 1
		tailEnd := scanSecretValueEnd(s, tailStart)
		return tailStart, tailEnd, tailEnd > tailStart
	}
	var valEnd int
	if q == '\'' {
		valEnd = scanSingleQuotedSecretEnd(s, pos)
		if valEnd > valStart && s[valEnd-1] == '\'' {
			valEnd--
		}
	} else {
		valEnd = scanQuotedContentEnd(s, valStart, q)
	}
	return valStart, valEnd, valEnd > valStart
}

func scanQuotedContentEnd(s string, start int, q byte) int {
	for i := start; i < len(s); i++ {
		if q == '"' && s[i] == '\\' && i+1 < len(s) {
			i++
			continue
		}
		if s[i] == q {
			return i
		}
	}
	return len(s)
}

func isAuthorizationHeaderKey(key string) bool {
	lower := strings.ToLower(key)
	return lower == "authorization" || strings.HasSuffix(lower, "-authorization") || strings.HasSuffix(lower, "_authorization")
}

func isQuotedKeyStartBoundary(s string, pos int) bool {
	if pos == 0 {
		return true
	}
	prev := s[pos-1]
	return isSecretValueStop(prev) || isCmdSeparator(prev) || prev == '{' || prev == '[' || prev == '^'
}

func scanSensitiveKeyToken(s string, pos int) (key string, afterKey int, quoted, ok bool) {
	quoteChar := byte(0)
	keyStart := pos
	if s[pos] == '"' || s[pos] == '\'' {
		if !isQuotedKeyStartBoundary(s, pos) {
			return "", 0, false, false
		}
		quoteChar, quoted, keyStart = s[pos], true, pos+1
	} else if pos > 0 && (isIdentByte(s[pos-1]) || (s[pos-1] == '-' && pos >= 2 && isIdentByte(s[pos-2]))) {
		return "", 0, false, false
	}
	if keyStart >= len(s) || !isKeyStartByte(s[keyStart]) {
		return "", 0, false, false
	}
	keyEnd := keyStart
	for keyEnd < len(s) && isIdentOrHyphenByte(s[keyEnd]) {
		keyEnd++
	}
	key = s[keyStart:keyEnd]
	if !isSensitiveKey(key) {
		return "", 0, false, false
	}
	afterKey = keyEnd
	if quoteChar != 0 {
		if afterKey >= len(s) || s[afterKey] != quoteChar {
			return "", 0, false, false
		}
		afterKey++
	}
	return key, afterKey, quoted, true
}

func resolveKVSecretValueStart(s string, pos, afterKey int, quoted bool) (int, bool) {
	sepPos := skipHorizSpaces(s, afterKey)
	var valStart int
	switch {
	case sepPos < len(s) && (s[sepPos] == '=' || s[sepPos] == ':'):
		valStart = skipHorizSpaces(s, sepPos+1)
	case !quoted && pos >= 2 && s[pos-2] == '-' && s[pos-1] == '-' && sepPos > afterKey:
		valStart = sepPos
	default:
		return 0, false
	}
	// Do not mistake the closing quote of a surrounding quoted assignment (e.g. 'PASSWD=' 'x') for an opening value quote.
	if !quoted && pos > 0 && (s[pos-1] == '\'' || s[pos-1] == '"') && valStart < len(s) && s[valStart] == s[pos-1] {
		if s[pos-1] != '\'' || !strings.HasPrefix(s[valStart:], `'\''`) {
			return 0, false
		}
	}
	return valStart, true
}

func isSensitiveKey(raw string) bool {
	lower := strings.ToLower(raw)
	switch lower {
	case "passphrase", "password", "passwd", "secret", "token", "auth", "pwd",
		"api_key", "api-key", "apikey", "access_key", "access-key",
		"secret_key", "secret-key", "private_key", "private-key",
		"auth_token", "auth-token", "bearer_token", "bearer-token",
		"client_secret", "client-secret", "pgpassword", "mysql_pwd",
		"credential", "credentials", "authorization",
		"proxy-authorization", "proxy_authorization":
		return true
	}
	for _, suf := range [...]string{
		"_password", "-password", "_passwd", "-passwd", "_pass", "-pass",
		"_passphrase", "-passphrase", "_secret", "-secret", "_token", "-token",
		"_api_key", "-api-key", "_apikey", "-apikey",
		"_access_key", "-access-key", "_secret_key", "-secret-key",
		"_private_key", "-private-key", "_credential", "-credential",
		"_credentials", "-credentials", "_pwd", "-pwd", "_auth", "-auth",
		"_authorization", "-authorization",
	} {
		if len(lower) > len(suf) && strings.HasSuffix(lower, suf) {
			return true
		}
	}
	return false
}

func normalizeCmdName(raw string) string {
	trimmed := strings.Trim(raw, `"'`)
	if idx := strings.LastIndexAny(trimmed, `/\`); idx >= 0 {
		trimmed = trimmed[idx+1:]
	}
	return strings.ToLower(trimmed)
}

func isWrapperCommand(name string) bool {
	switch name {
	case "sudo", "doas", "env", "nohup", "time", "command", "exec", "export",
		"timeout", "nice", "ionice", "stdbuf", "setsid", "xargs":
		return true
	default:
		return false
	}
}

func wrapperFlagTakesArg(wrapper, flag string) bool {
	switch wrapper {
	case "sudo":
		switch flag {
		case "-u", "-g", "-p", "-C", "-D", "-h", "-r", "-t", "-T", "-U", "--user", "--group", "--prompt", "--chdir":
			return true
		}
	case "doas":
		return flag == "-u" || flag == "-C"
	case "env":
		return flag == "-u" || flag == "-C" || flag == "-S" || flag == "--unset" || flag == "--chdir"
	case "timeout":
		return flag == "-k" || flag == "-s" || flag == "--kill-after" || flag == "--signal"
	case "nice":
		return flag == "-n" || flag == "--adjustment"
	}
	return false
}

func isShellCommand(name string) bool {
	switch name {
	case "sh", "bash", "zsh", "dash", "ash", "ksh", "fish", "csh", "tcsh", "cmd", "cmd.exe":
		return true
	default:
		return false
	}
}

func isShellSubcmdFlag(shell, tok string) bool {
	if shell == "cmd" || shell == "cmd.exe" {
		return strings.EqualFold(tok, "/c") || strings.EqualFold(tok, "/k")
	}
	if len(tok) < 2 || tok[0] != '-' || tok[1] == '-' {
		return false
	}
	return strings.IndexByte(tok[1:], 'c') >= 0
}

func isEnvAssignmentPrefix(tok string) bool {
	eq := strings.IndexByte(tok, '=')
	if eq <= 0 || !isKeyStartByte(tok[0]) {
		return false
	}
	for i := 1; i < eq; i++ {
		if !isIdentByte(tok[i]) {
			return false
		}
	}
	return true
}

func scanCmdTokenEnd(s string, start int) int {
	i := start
	for i < len(s) && !isHorizSpace(s[i]) && !isCmdSeparator(s[i]) && s[i] != '\'' && s[i] != '"' {
		i++
	}
	return i
}

func isCmdSeparator(c byte) bool {
	return c == ';' || c == '|' || c == '&' || c == '\n' || c == '\r' || c == '(' || c == ')'
}

func isHorizSpace(c byte) bool { return c == ' ' || c == '\t' }
func isAlphaByte(c byte) bool  { return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') }
func isDigitByte(c byte) bool  { return c >= '0' && c <= '9' }
func isIdentByte(c byte) bool  { return isAlphaByte(c) || isDigitByte(c) || c == '_' }
func isKeyStartByte(c byte) bool {
	return isAlphaByte(c) || c == '_'
}
func isIdentOrHyphenByte(c byte) bool { return isIdentByte(c) || c == '-' }

func skipHorizSpaces(s string, i int) int {
	for i < len(s) && isHorizSpace(s[i]) {
		i++
	}
	return i
}

func scanSecretValueEnd(s string, start int) int {
	if start >= len(s) {
		return start
	}
	i := start
	switch s[start] {
	case '\'':
		i = scanSingleQuotedSecretEnd(s, start)
	case '"':
		i = scanDoubleQuotedSecretEnd(s, start)
	}
	for i < len(s) {
		if strings.HasPrefix(s[i:], `'\''`) && i+4 < len(s) && !isSingleQuoteAfterBoundary(s[i+4]) && s[i+4] != '\'' {
			i = scanNestedPOSIXSingleQuotedEnd(s, i)
			continue
		}
		if isSecretValueStop(s[i]) {
			break
		}
		i++
	}
	return i
}

func scanDoubleQuotedSecretEnd(s string, start int) int {
	for i := start + 1; i < len(s); i++ {
		if s[i] == '\\' && i+1 < len(s) {
			i++
			continue
		}
		if s[i] == '"' {
			return i + 1
		}
	}
	return len(s)
}

// Consumes POSIX '\” / PowerShell ” / Fish \\ & \' escaped single-quoted values without leaking tails,
// while preserving POSIX trailing \' when immediately followed by a delimiter/whitespace boundary.
func scanSingleQuotedSecretEnd(s string, start int) int {
	if strings.HasPrefix(s[start:], `'\''`) {
		return scanNestedPOSIXSingleQuotedEnd(s, start)
	}
	for i := start + 1; i < len(s); i++ {
		if s[i] == '\\' && i+1 < len(s) {
			if s[i+1] == '\\' {
				i++
				continue
			}
			if s[i+1] == '\'' && i+2 < len(s) && !isSingleQuoteAfterBoundary(s[i+2]) {
				i++
				continue
			}
		}
		if s[i] == '\'' {
			if i+3 < len(s) && s[i+1] == '\\' && s[i+2] == '\'' && s[i+3] == '\'' {
				i += 3
				continue
			}
			if i+1 < len(s) && s[i+1] == '\'' {
				i++
				continue
			}
			return i + 1
		}
	}
	return len(s)
}

func scanNestedPOSIXSingleQuotedEnd(s string, start int) int {
	for i := start + 4; i < len(s); i++ {
		if strings.HasPrefix(s[i:], `'\''`) {
			if i+4 >= len(s) || isSingleQuoteAfterBoundary(s[i+4]) || s[i+4] == '\'' {
				return i + 4
			}
			i += 3
			continue
		}
		if s[i] == '\'' {
			return i
		}
	}
	return len(s)
}

func isSingleQuoteAfterBoundary(c byte) bool {
	return c <= ' ' || isCmdSeparator(c) || c == ',' || c == '}'
}

func isSecretValueStop(c byte) bool {
	return c <= ' ' || c == '\'' || c == '"' || c == ';' || c == '&' || c == '|' || c == ')' || c == ',' || c == '}'
}
