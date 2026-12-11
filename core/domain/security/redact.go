package security

import "strings"

const (
	redactedPlaceholder   = "[REDACTED]"
	redactedPrivKeyMarker = "[REDACTED_PRIVATE_KEY]"
	pemBeginPrefix        = "-----BEGIN "
	pemPrivKeySuffix      = "PRIVATE KEY-----"
	pemEndPrefix          = "-----END "
)

type redactCursor struct {
	curCmd     string
	atCmdStart bool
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

func (c *redactCursor) step(b *strings.Builder, raw string, i int) int {
	if end, ok := matchPEMPrivateKey(raw, i); ok {
		b.WriteString(redactedPrivKeyMarker)
		c.atCmdStart = false
		return end
	}
	if valStart, valEnd, ok := findRedactedSpan(raw, i, c.curCmd); ok {
		b.WriteString(raw[i:valStart])
		b.WriteString(redactedPlaceholder)
		c.atCmdStart = c.atCmdStart && isEnvAssignmentPrefix(raw[i:valEnd])
		return valEnd
	}
	if isCmdSeparator(raw[i]) {
		b.WriteByte(raw[i])
		c.curCmd, c.atCmdStart = "", true
		return i + 1
	}
	if c.atCmdStart && isHorizSpace(raw[i]) {
		b.WriteByte(raw[i])
		return i + 1
	}
	if c.atCmdStart {
		tokEnd := scanCmdTokenEnd(raw, i)
		tok := raw[i:tokEnd]
		b.WriteString(tok)
		if isEnvAssignmentPrefix(tok) || isWrapperCommand(normalizeCmdName(tok)) {
			return tokEnd
		}
		c.curCmd, c.atCmdStart = normalizeCmdName(tok), false
		return tokEnd
	}
	b.WriteByte(raw[i])
	return i + 1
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
	if valStart, valEnd, ok := matchUserPassFlagSpan(raw, pos); ok {
		return valStart, valEnd, true
	}
	return matchKVSecretSpan(raw, pos)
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
	if !strings.HasSuffix(header, pemPrivKeySuffix) {
		return 0, false
	}
	searchFrom := pos + len(header)
	if endIdx := strings.Index(s[searchFrom:], pemEndPrefix); endIdx >= 0 {
		endStart := searchFrom + endIdx
		if sufIdx := strings.Index(s[endStart:], pemPrivKeySuffix); sufIdx >= 0 {
			return endStart + sufIdx + len(pemPrivKeySuffix), true
		}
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
	for j := infoStart; j < len(s); j++ {
		c := s[j]
		if c == '@' {
			return colonPos + 1, j, colonPos > infoStart && j > colonPos+1
		}
		if c == ':' && colonPos < 0 {
			colonPos = j
			continue
		}
		if isURLUserInfoStop(c) {
			return 0, 0, false
		}
	}
	return 0, 0, false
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
	valEnd := scanSecretValueEnd(s, valStart)
	if valEnd <= valStart {
		return 0, 0, false
	}
	token := s[valStart:valEnd]
	innerStart, innerEnd := valStart, valEnd
	if len(token) >= 2 && (token[0] == '\'' || token[0] == '"') && token[len(token)-1] == token[0] {
		innerStart++
		innerEnd--
	}
	colon := strings.IndexByte(s[innerStart:innerEnd], ':')
	if colon <= 0 || innerStart+colon+1 >= innerEnd {
		return 0, 0, false
	}
	return innerStart + colon + 1, innerEnd, true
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
	key, afterKey, quoted, ok := scanSensitiveKeyToken(s, pos)
	if !ok {
		return 0, 0, false
	}
	valStart, ok := resolveKVSecretValueStart(s, pos, afterKey, quoted)
	if !ok {
		return 0, 0, false
	}
	if strings.EqualFold(key, "authorization") {
		if vs, ve, okAuth := matchAuthSchemeSpan(s, valStart, true); okAuth {
			return vs, ve, true
		}
	}
	valEnd := scanSecretValueEnd(s, valStart)
	return valStart, valEnd, valEnd > valStart
}

func scanSensitiveKeyToken(s string, pos int) (key string, afterKey int, quoted, ok bool) {
	if pos > 0 && isIdentByte(s[pos-1]) {
		return "", 0, false, false
	}
	quoteChar := byte(0)
	keyStart := pos
	if s[pos] == '"' || s[pos] == '\'' {
		quoteChar, quoted, keyStart = s[pos], true, pos+1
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
	switch {
	case sepPos < len(s) && (s[sepPos] == '=' || s[sepPos] == ':'):
		return skipHorizSpaces(s, sepPos+1), true
	case !quoted && pos >= 2 && s[pos-2] == '-' && s[pos-1] == '-' && sepPos > afterKey:
		return sepPos, true
	default:
		return 0, false
	}
}

func isSensitiveKey(raw string) bool {
	lower := strings.ToLower(raw)
	switch lower {
	case "passphrase", "password", "passwd", "secret", "token", "auth", "pwd",
		"api_key", "api-key", "apikey", "access_key", "access-key",
		"secret_key", "secret-key", "private_key", "private-key",
		"auth_token", "auth-token", "bearer_token", "bearer-token",
		"client_secret", "client-secret", "pgpassword", "mysql_pwd",
		"credential", "credentials", "authorization":
		return true
	}
	for _, suf := range [...]string{
		"_password", "-password", "_passwd", "-passwd", "_pass", "-pass",
		"_passphrase", "-passphrase", "_secret", "-secret", "_token", "-token",
		"_api_key", "-api-key", "_apikey", "-apikey",
		"_access_key", "-access-key", "_secret_key", "-secret-key",
		"_private_key", "-private-key", "_credential", "-credential",
		"_credentials", "-credentials", "_pwd", "-pwd", "_auth", "-auth",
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
	case "sudo", "doas", "env", "nohup", "time", "command", "exec", "export":
		return true
	default:
		return false
	}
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
	for i < len(s) && !isHorizSpace(s[i]) && !isCmdSeparator(s[i]) {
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
	if q := s[start]; q == '\'' || q == '"' {
		for i := start + 1; i < len(s); i++ {
			if s[i] == '\\' && q == '"' && i+1 < len(s) {
				i++
				continue
			}
			if s[i] == q {
				return i + 1
			}
		}
		return len(s)
	}
	i := start
	for i < len(s) && !isSecretValueStop(s[i]) {
		i++
	}
	return i
}

func isSecretValueStop(c byte) bool {
	return c <= ' ' || c == '\'' || c == '"' || c == ';' || c == '&' || c == '|' || c == ')' || c == ',' || c == '}' || c == ']' || c == '#'
}
