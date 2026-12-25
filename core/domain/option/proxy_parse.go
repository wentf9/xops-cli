package option

import (
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
)

type hopParts struct {
	user, host, raw string
	port            uint16
}

func parseOriginalHostRaw(raw string, baseErr error) (string, algebraic.Option[netaddr.CanonicalHost], error) {
	var none algebraic.Option[netaddr.CanonicalHost]
	if raw == "" || len(raw) > maxTokenLen || hasAnySpaceOrControl(raw) {
		return "", none, domi18n.EF(baseErr, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "original_host"), domi18n.BoundStr("value", raw))
	}
	if ch, err := netaddr.ParseCanonicalHost(raw); err == nil && ch.IsIP() {
		return ch.String(), algebraic.Some(ch), nil
	}
	h, err := parsePlainHostOrAlias(raw, raw, baseErr)
	if err != nil {
		return "", none, err
	}
	if ch, err := netaddr.ParseCanonicalHost(h); err == nil {
		return h, algebraic.Some(ch), nil
	}
	return h, none, nil
}

func validateSanitizedCmd(raw string, baseErr, percentErr error) (string, error) {
	return validateSanitizedCmdWithTokens(raw, allowedPathPercentTokens, baseErr, percentErr)
}

func validateSanitizedCmdWithTokens(raw, allowedPercent string, baseErr, percentErr error) (string, error) {
	t := strings.TrimSpace(raw)
	if hasForbiddenControlChar(raw) || t == "" || len(t) > maxCmdLen || isNoneKeyword(t) {
		return "", domi18n.EF(baseErr, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "command"))
	}
	if err := validateTemplateTokens(t, allowedPercent, false, percentErr); err != nil {
		return "", domi18n.WrapSentinel(baseErr, err)
	}
	return t, nil
}

func validateLocalSanitizedCmd(raw string, baseErr, percentErr error) (string, error) {
	t, err := validateSanitizedCmdWithTokens(raw, allowedLocalCmdPercentTokens, baseErr, percentErr)
	if err != nil {
		return "", err
	}
	toks, err := tokenizeCommand(t, "LocalCommand", false, baseErr)
	if err != nil {
		return "", err
	}
	toks, err = finalizeCommandTokens(toks, "LocalCommand", baseErr)
	if err != nil {
		return "", err
	}
	if !validateCommandTokenPercents(toks[0], allowedPathPercentTokens) {
		return "", domi18n.WrapS(baseErr, percentErr, domi18n.KeyOptionTemplateInvalid, domi18n.Str("option", "LocalCommand"))
	}
	return t, nil
}

func trimProxyDirective(raw, name string, baseErr error) (string, bool, error) {
	t := strings.TrimSpace(raw)
	if hasForbiddenControlChar(raw) || t == "" {
		return "", false, domi18n.EF(baseErr, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", name), domi18n.BoundStr("value", raw))
	}
	return t, isNoneKeyword(t), nil
}

func parseProxyJumpDirective(raw string, baseErr, invalidOptErr error) (isNone bool, hops []hopParts, err error) {
	t, none, err := trimProxyDirective(raw, "ProxyJump", baseErr)
	if err != nil || none {
		return none, nil, err
	}
	for part := range strings.SplitSeq(t, ",") {
		u, h, canon, port, pErr := parseHopTargetRaw(part, baseErr, invalidOptErr)
		if pErr != nil {
			return false, nil, pErr
		}
		hops = append(hops, hopParts{user: u, host: h, raw: canon, port: port})
	}
	return false, hops, nil
}

func validateAlgoSets(raw [4][]string, invalidAlgoErr, emptyAlgoErr error) ([4][]string, error) {
	var sets [4][]string
	for i, s := range raw {
		list, err := validateAlgoSlice(s, false, invalidAlgoErr)
		if err != nil {
			return sets, err
		}
		if len(list) == 0 {
			return sets, emptyAlgoErr
		}
		sets[i] = list
	}
	return sets, nil
}

func decodeAlgoOpCode(op string, tokenCount int, baseErr error) (AlgoOp, error) {
	if op == "unset" && tokenCount == 0 {
		return AlgoOpUnset, nil
	}
	code, ok := map[string]AlgoOp{"exact": AlgoOpExact, "append": AlgoOpAppend, "remove": AlgoOpRemove, "prepend": AlgoOpPrepend}[op]
	if !ok || tokenCount == 0 {
		return AlgoOpUnset, domi18n.EF(baseErr, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "op"), domi18n.BoundStr("value", op))
	}
	return code, nil
}

func decodePathStateCode(state string, itemCount int, terminated, allowTerminated bool, baseErr error) (PathListState, error) {
	if !allowTerminated && terminated {
		return PathListUnset, domi18n.EF(baseErr, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "terminated"))
	}
	switch {
	case state == "unset" && itemCount == 0 && !terminated:
		return PathListUnset, nil
	case state == "disabled" && itemCount == 0:
		return PathListDisabled, nil
	case state == "set" && itemCount > 0:
		return PathListSet, nil
	}
	return PathListUnset, domi18n.EF(baseErr, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "state"), domi18n.BoundStr("value", state))
}

func validateOctalMask(mask uint32, baseErr error) error {
	if mask > 0o777 {
		return domi18n.EF(
			baseErr,
			domi18n.KeyCommonFieldRange,
			domi18n.Str("field", "stream_local_bind_mask"),
			domi18n.Uint64("value", uint64(mask)),
			domi18n.Int("min", 0),
			domi18n.Int("max", 0o777),
		)
	}
	return nil
}

func validateTunnelUnits(localUnit, remoteUnit uint32, baseErr error) error {
	if localUnit > TunnelIDAny || remoteUnit > TunnelIDAny {
		return domi18n.EF(baseErr, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "tunnel_device"))
	}
	return nil
}

type (
	algoPolicyWire struct {
		Op     string   `json:"op"`
		Tokens []string `json:"tokens,omitzero"`
	}
	envFilterWire struct {
		Clear []string `json:"clear,omitzero"`
		Added []string `json:"added,omitzero"`
		Rules []string `json:"rules,omitzero"`
	}
	controlPolicyWire struct {
		Master      string `json:"master,omitzero"`
		Path        string `json:"path,omitzero"`
		LiteralPath bool   `json:"literal_path,omitzero"`
		Persist     string `json:"persist,omitzero"`
	}
)
