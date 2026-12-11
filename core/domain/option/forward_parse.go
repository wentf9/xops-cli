package option

import (
	"strings"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
)

type forwardEndpointData struct {
	socketPath string
	host       string
	port       uint16
	hasHost    bool
	wildcard   bool
}

type forwardSpecData struct {
	bind      forwardEndpointData
	dest      forwardEndpointData
	isDynamic bool
}

func parseDynamicForwardRaw(raw string, baseErr, percentErr error) (forwardEndpointData, error) {
	fields, err := splitForwardInput(raw, "dynamic_forward", baseErr)
	if err != nil || len(fields) != 1 || fields[0] == "" {
		return forwardEndpointData{}, domi18n.EF(baseErr, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "dynamic_forward"), domi18n.BoundStr("value", raw))
	}
	return parseBindForwardEndpoint(fields[0], raw, false, baseErr, percentErr)
}

func parseLocalForwardRaw(raw string, baseErr, percentErr error) (forwardSpecData, error) {
	fields, err := splitForwardInput(raw, "local_forward", baseErr)
	if err != nil || len(fields) == 0 || len(fields) > 2 {
		return forwardSpecData{}, domi18n.EF(baseErr, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "local_forward"), domi18n.BoundStr("value", raw))
	}
	if len(fields) == 2 {
		return parseTwoFieldForward(fields[0], fields[1], raw, false, baseErr, percentErr)
	}
	return parseColonForward(fields[0], raw, false, baseErr, percentErr)
}

func parseRemoteForwardRaw(raw string, baseErr, percentErr error) (forwardSpecData, error) {
	fields, err := splitForwardInput(raw, "remote_forward", baseErr)
	if err != nil || len(fields) == 0 || len(fields) > 2 {
		return forwardSpecData{}, domi18n.EF(baseErr, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "remote_forward"), domi18n.BoundStr("value", raw))
	}
	if len(fields) == 2 {
		return parseTwoFieldForward(fields[0], fields[1], raw, true, baseErr, percentErr)
	}
	return parseSingleFieldRemoteForward(raw, strings.TrimSpace(raw), fields[0], baseErr, percentErr)
}

func splitForwardInput(raw, field string, baseErr error) ([]string, error) {
	t := strings.TrimSpace(raw)
	if hasForbiddenControlChar(raw) || t == "" {
		return nil, domi18n.EF(baseErr, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", field), domi18n.BoundStr("value", raw))
	}
	return splitQuotedTokens(t, field, baseErr)
}

func parseTwoFieldForward(bindTok, destTok, full string, allowPortZero bool, baseErr, percentErr error) (forwardSpecData, error) {
	bind, err := parseBindForwardEndpoint(bindTok, full, allowPortZero, baseErr, percentErr)
	if err != nil {
		return forwardSpecData{}, err
	}
	dest, err := parseDestForwardEndpoint(destTok, full, baseErr, percentErr)
	if err != nil {
		return forwardSpecData{}, err
	}
	return forwardSpecData{bind: bind, dest: dest}, nil
}

func parseColonForward(tok, full string, allowPortZero bool, baseErr, percentErr error) (forwardSpecData, error) {
	parts, err := splitBracketAwareColons(tok, full, baseErr)
	if err != nil {
		return forwardSpecData{}, err
	}
	switch len(parts) {
	case 2:
		if !isUnixSocketToken(parts[1]) {
			return forwardSpecData{}, domi18n.EF(baseErr, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "forward"), domi18n.BoundStr("value", full))
		}
		return parseTwoFieldForward(parts[0], parts[1], full, allowPortZero, baseErr, percentErr)
	case 3:
		if isUnixSocketToken(parts[2]) {
			return parseTwoFieldForward(parts[0]+":"+parts[1], parts[2], full, allowPortZero, baseErr, percentErr)
		}
		return parseTwoFieldForward(parts[0], parts[1]+":"+parts[2], full, allowPortZero, baseErr, percentErr)
	case 4:
		if isUnixSocketToken(parts[0]) || isUnixSocketToken(parts[2]) {
			return forwardSpecData{}, domi18n.EF(baseErr, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "forward"), domi18n.BoundStr("value", full))
		}
		return parseTwoFieldForward(parts[0]+":"+parts[1], parts[2]+":"+parts[3], full, allowPortZero, baseErr, percentErr)
	default:
		return forwardSpecData{}, domi18n.EF(baseErr, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "forward"), domi18n.BoundStr("value", full))
	}
}

func parseSingleFieldRemoteForward(raw, trimmed, tok string, baseErr, percentErr error) (forwardSpecData, error) {
	if isUnixSocketToken(tok) && (isFullyQuotedSingleToken(trimmed) || !strings.ContainsRune(tok, ':')) {
		return makeDynamicUnixForward(tok, baseErr, percentErr)
	}
	parts, err := splitBracketAwareColons(tok, raw, baseErr)
	if err != nil {
		if isUnixSocketToken(tok) {
			return makeDynamicUnixForward(tok, baseErr, percentErr)
		}
		return forwardSpecData{}, err
	}
	switch len(parts) {
	case 1:
		bind, pErr := parseBindForwardEndpoint(parts[0], raw, true, baseErr, percentErr)
		return forwardSpecData{bind: bind, isDynamic: true}, pErr
	case 2:
		return parseRemoteColon2(raw, tok, parts, baseErr, percentErr)
	case 3:
		if spec, pErr := parseColonForward(tok, raw, true, baseErr, percentErr); pErr == nil {
			return spec, nil
		}
		if isUnixSocketToken(parts[0]) {
			return makeDynamicUnixForward(tok, baseErr, percentErr)
		}
		return forwardSpecData{}, domi18n.EF(baseErr, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "remote_forward"), domi18n.BoundStr("value", raw))
	default:
		if isUnixSocketToken(parts[0]) {
			return makeDynamicUnixForward(tok, baseErr, percentErr)
		}
		return parseColonForward(tok, raw, true, baseErr, percentErr)
	}
}

func parseRemoteColon2(raw, tok string, parts []string, baseErr, percentErr error) (forwardSpecData, error) {
	if isUnixSocketToken(parts[0]) {
		if isExplicitStreamLocalPath(parts[1]) {
			return parseTwoFieldForward(parts[0], parts[1], raw, true, baseErr, percentErr)
		}
		if _, pErr := parseStrictUint(parts[1], 0, 16, "port", baseErr); pErr == nil {
			return forwardSpecData{}, domi18n.EF(baseErr, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "remote_forward"), domi18n.BoundStr("value", raw))
		}
		return makeDynamicUnixForward(tok, baseErr, percentErr)
	}
	if isUnixSocketToken(parts[1]) {
		return parseTwoFieldForward(parts[0], parts[1], raw, true, baseErr, percentErr)
	}
	bind, err := parseBindForwardEndpoint(tok, raw, true, baseErr, percentErr)
	return forwardSpecData{bind: bind, isDynamic: true}, err
}

func makeDynamicUnixForward(path string, baseErr, percentErr error) (forwardSpecData, error) {
	if err := validateStreamLocalPath(path, baseErr, percentErr); err != nil {
		return forwardSpecData{}, err
	}
	return forwardSpecData{bind: forwardEndpointData{socketPath: path}, isDynamic: true}, nil
}

func parseBindForwardEndpoint(tok, full string, allowPortZero bool, baseErr, percentErr error) (forwardEndpointData, error) {
	if isUnixSocketToken(tok) {
		if err := validateStreamLocalPath(tok, baseErr, percentErr); err != nil {
			return forwardEndpointData{}, err
		}
		return forwardEndpointData{socketPath: tok}, nil
	}
	parts, err := splitBracketAwareColons(tok, full, baseErr)
	if err != nil {
		return forwardEndpointData{}, err
	}
	minPort := uint64(1)
	if allowPortZero {
		minPort = 0
	}
	switch len(parts) {
	case 1:
		p, pErr := parseStrictUint(parts[0], minPort, 16, "port", baseErr)
		return forwardEndpointData{port: uint16(p)}, pErr
	case 2:
		host, wildcard, hErr := parseBindHost(parts[0], full, baseErr)
		if hErr != nil {
			return forwardEndpointData{}, hErr
		}
		p, pErr := parseStrictUint(parts[1], minPort, 16, "port", baseErr)
		return forwardEndpointData{host: host, port: uint16(p), hasHost: true, wildcard: wildcard}, pErr
	default:
		return forwardEndpointData{}, domi18n.EF(baseErr, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "forward"), domi18n.BoundStr("value", full))
	}
}

func parseDestForwardEndpoint(tok, full string, baseErr, percentErr error) (forwardEndpointData, error) {
	if isUnixSocketToken(tok) {
		if err := validateStreamLocalPath(tok, baseErr, percentErr); err != nil {
			return forwardEndpointData{}, err
		}
		return forwardEndpointData{socketPath: tok}, nil
	}
	parts, err := splitBracketAwareColons(tok, full, baseErr)
	if err != nil || len(parts) != 2 {
		return forwardEndpointData{}, domi18n.EF(baseErr, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "forward"), domi18n.BoundStr("value", full))
	}
	host, err := parseForwardHost(parts[0], full, baseErr)
	if err != nil {
		return forwardEndpointData{}, err
	}
	p, err := parseStrictPortNumber(parts[1], baseErr)
	if err != nil {
		return forwardEndpointData{}, err
	}
	return forwardEndpointData{host: host, port: p, hasHost: true}, nil
}

func parseBindHost(tok, full string, baseErr error) (string, bool, error) {
	if tok == "" || tok == "*" || tok == "[*]" {
		return "", true, nil
	}
	host, err := parseForwardHost(tok, full, baseErr)
	return host, false, err
}

func parseForwardHost(tok, full string, baseErr error) (string, error) {
	if tok == "" || tok == "*" || tok == "[*]" || isUnixSocketToken(tok) || hasAnySpaceOrControl(tok) {
		return "", domi18n.EF(baseErr, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "host"), domi18n.BoundStr("value", full))
	}
	if tok[0] == '[' {
		if len(tok) < 3 || tok[len(tok)-1] != ']' {
			return "", domi18n.EF(baseErr, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "host"), domi18n.BoundStr("value", full))
		}
		ch, err := netaddr.ParseCanonicalHost(tok)
		if err != nil || !ch.IsIPv6() {
			return "", domi18n.EF(baseErr, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "host"), domi18n.BoundStr("value", full))
		}
		return ch.String(), nil
	}
	if isAllASCIIDigits(tok) {
		return "", domi18n.EF(baseErr, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "host"), domi18n.BoundStr("value", full))
	}
	return parsePlainHostOrAlias(tok, full, baseErr)
}

func validateStreamLocalPath(path string, baseErr, percentErr error) error {
	if hasForbiddenControlChar(path) || strings.TrimSpace(path) == "" || len(path) > maxTokenLen {
		return domi18n.EF(baseErr, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "socket_path"), domi18n.BoundStr("value", path))
	}
	if err := validateTemplateTokens(path, allowedPathPercentTokens, true, percentErr); err != nil {
		return domi18n.WrapS(baseErr, err, domi18n.KeyOptionTemplateInvalid, domi18n.Str("option", "StreamLocal"))
	}
	return nil
}

func splitBracketAwareColons(s, full string, baseErr error) ([]string, error) {
	var parts []string
	var cur strings.Builder
	inBracket := false
	for _, r := range s {
		switch r {
		case '[':
			if inBracket {
				return nil, domi18n.EF(baseErr, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "forward"), domi18n.BoundStr("value", full))
			}
			inBracket = cur.Len() == 0
			cur.WriteRune(r)
		case ']':
			if inBracket {
				inBracket = false
			} else if !isUnixSocketToken(cur.String()) {
				return nil, domi18n.EF(baseErr, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "forward"), domi18n.BoundStr("value", full))
			}
			cur.WriteRune(r)
		case ':':
			if !inBracket {
				parts = append(parts, cur.String())
				cur.Reset()
				continue
			}
			cur.WriteRune(r)
		default:
			cur.WriteRune(r)
		}
	}
	if inBracket {
		return nil, domi18n.EF(baseErr, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "forward"), domi18n.BoundStr("value", full))
	}
	parts = append(parts, cur.String())
	return mergeWindowsDriveParts(parts), nil
}

func mergeWindowsDriveParts(parts []string) []string {
	if len(parts) < 2 {
		return parts
	}
	out := make([]string, 0, len(parts))
	for i := 0; i < len(parts); i++ {
		if len(parts[i]) == 1 && isASCIILetter(parts[i][0]) && i+1 < len(parts) && len(parts[i+1]) > 0 && (parts[i+1][0] == '\\' || parts[i+1][0] == '/') {
			out = append(out, parts[i]+":"+parts[i+1])
			i++
		} else {
			out = append(out, parts[i])
		}
	}
	return out
}
