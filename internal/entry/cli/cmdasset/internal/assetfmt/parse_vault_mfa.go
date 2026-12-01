package assetfmt

import (
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/i18n"
)

// EnrollTOTPParsed 保存 `creds enroll-totp` 解析后的通用标志、入库请求与采密提示。
type EnrollTOTPParsed struct {
	Common clikit.CommonFlags
	Req    engine.EnrollTOTPRequest
	Prompt engine.SecretPromptRequest
}

// ParseEnrollTOTPArgs 解析 `creds enroll-totp <identity> ...` 并构造强类型请求与采密提示（零明文 CLI 参数）。
func ParseEnrollTOTPArgs(args []string) (EnrollTOTPParsed, error) {
	var common clikit.CommonFlags
	var idRaw, refRaw, store, issuer, account, algoRaw, ruleName, pattern, instrPat, expRevRaw string
	var pos []string
	var digits int
	var period int64
	var replace bool
	err := ParseLongFlags(args, &common, func(cur *clikit.FlagCursor, tok string) error {
		if !strings.HasPrefix(tok, "-") {
			pos = append(pos, tok)
			return nil
		}
		name, inlineVal, hasEq, isLong := clikit.ParseLongFlagName(tok)
		if !isLong {
			return i18n.EF(clikit.ErrUsage, i18n.KeyCLIUnknownLongFlag, i18n.BoundStr("flag", tok))
		}
		if name == "replace" {
			v, bErr := clikit.ParseOptionalBool(name, inlineVal, hasEq)
			replace = v
			return bErr
		}
		val, vErr := cur.ConsumeLongValue(name, inlineVal, hasEq)
		if vErr != nil {
			return vErr
		}
		return applyTOTPValueFlag(name, val, tok, &idRaw, &refRaw, &store, &issuer, &account, &algoRaw, &ruleName, &pattern, &instrPat, &expRevRaw, &digits, &period)
	})
	if err != nil || common.ShowHelp {
		return EnrollTOTPParsed{Common: common}, err
	}
	req, prompt, err := buildEnrollTOTPRequest(pos, idRaw, refRaw, store, issuer, account, algoRaw, digits, period, ruleName, pattern, instrPat, replace, expRevRaw)
	return EnrollTOTPParsed{Common: common, Req: req, Prompt: prompt}, err
}

func applyTOTPValueFlag(
	name, val, rawTok string,
	idRaw, refRaw, store, issuer, account, algoRaw, ruleName, pattern, instrPat, expRevRaw *string,
	digits *int, period *int64,
) error {
	switch name {
	case "id", "identity-id":
		*idRaw = val
	case "ref", "new-ref":
		*refRaw = val
	case "store":
		*store = val
	case "issuer":
		*issuer = val
	case "account":
		*account = val
	case "algorithm":
		*algoRaw = val
	case "digits":
		n, err := clikit.ParsePositiveInt("--digits", val)
		*digits = n
		return err
	case "period":
		n, err := clikit.ParseNonNegInt64("--period", val)
		*period = n
		return err
	case "name":
		*ruleName = val
	case "pattern":
		*pattern = val
	case "instruction-pattern":
		*instrPat = val
	case "expected-revision":
		*expRevRaw = val
	default:
		return i18n.EF(clikit.ErrUsage, i18n.KeyCLIUnknownLongFlag, i18n.BoundStr("flag", rawTok))
	}
	return nil
}

func buildEnrollTOTPRequest(
	pos []string, idRaw, refRaw, storeRaw, issuer, account, algoRaw string,
	digits int, period int64, ruleName, pattern, instrPat string, replace bool, expRevRaw string,
) (req engine.EnrollTOTPRequest, prompt engine.SecretPromptRequest, err error) {
	identID, err := ResolveMFAIdentityID("creds enroll-totp", pos, idRaw)
	if err != nil {
		return req, prompt, err
	}
	newRef, store, err := ParseOptionalRefOrDefaultStore(refRaw, storeRaw)
	if err != nil {
		return req, prompt, err
	}
	var algo secret.OTPAuthAlgorithm
	if strings.TrimSpace(algoRaw) != "" {
		algo, err = secret.ParseOTPAuthAlgorithm(algoRaw)
		if err != nil {
			return req, prompt, i18n.WrapS(clikit.ErrUsage, err, i18n.KeyCLIInvalidFlagValueEnum,
				i18n.Str("flag", "--algorithm"), i18n.Str("allowed", "SHA1|SHA256|SHA512"), i18n.BoundStr("value", algoRaw))
		}
	}
	expRev, err := ParseOptionalRevision(expRevRaw)
	if err != nil {
		return req, prompt, err
	}
	prompt, err = NewVaultSecretPrompt(i18n.KeyInteractVaultEnrollTOTPTitle, i18n.KeyInteractVaultEnrollTOTPPrompt, identID.String())
	if err != nil {
		return req, prompt, err
	}
	req = engine.EnrollTOTPRequest{
		IdentityID: identID, TargetStore: store, NewRef: newRef,
		OTPAuthSpec:      secret.OTPAuthSpec{Issuer: issuer, Account: account, Algorithm: algo, Digits: digits, Period: period},
		RuleMeta:         inventory.ChallengeRuleMeta{Name: ruleName, PromptPattern: pattern, InstructionPattern: instrPat},
		ReplaceRule:      replace,
		ExpectedRevision: expRev,
		ScopeSummary:     "enroll totp " + identID.String(),
	}
	return req, prompt, nil
}

// EnrollChallengeParsed 保存 `creds enroll-challenge` 解析后的通用标志与单次 CAS 挂载请求。
type EnrollChallengeParsed struct {
	Common clikit.CommonFlags
	Req    engine.EnrollChallengeRequest
}

// ParseEnrollChallengeArgs 解析 `creds enroll-challenge <identity> ...` 并构造强类型 EnrollChallengeRequest。
func ParseEnrollChallengeArgs(args []string) (EnrollChallengeParsed, error) {
	var common clikit.CommonFlags
	var idRaw, ruleKindRaw, ruleName, pattern, instrPat, secretRefRaw, commandRaw, expRevRaw string
	var pos, cmdArgs []string
	var timeout algebraic.Option[algebraic.Duration]
	var replace, gcOld bool
	err := ParseLongFlags(args, &common, func(cur *clikit.FlagCursor, tok string) error {
		if !strings.HasPrefix(tok, "-") {
			pos = append(pos, tok)
			return nil
		}
		name, inlineVal, hasEq, isLong := clikit.ParseLongFlagName(tok)
		if !isLong {
			return i18n.EF(clikit.ErrUsage, i18n.KeyCLIUnknownLongFlag, i18n.BoundStr("flag", tok))
		}
		switch name {
		case "replace":
			v, bErr := clikit.ParseOptionalBool(name, inlineVal, hasEq)
			replace = v
			return bErr
		case "gc-old-secrets":
			v, bErr := clikit.ParseOptionalBool(name, inlineVal, hasEq)
			gcOld = v
			return bErr
		}
		val, vErr := cur.ConsumeLongValue(name, inlineVal, hasEq)
		if vErr != nil {
			return vErr
		}
		return applyChallengeFlag(name, val, tok, &idRaw, &ruleKindRaw, &ruleName, &pattern, &instrPat, &secretRefRaw, &commandRaw, &expRevRaw, &cmdArgs, &timeout)
	})
	if err != nil || common.ShowHelp {
		return EnrollChallengeParsed{Common: common}, err
	}
	req, err := buildChallengeReq(pos, idRaw, ruleKindRaw, ruleName, pattern, instrPat, secretRefRaw, commandRaw, cmdArgs, timeout, replace, gcOld, expRevRaw)
	return EnrollChallengeParsed{Common: common, Req: req}, err
}

func applyChallengeFlag(
	name, val, rawTok string,
	idRaw, ruleKindRaw, ruleName, pattern, instrPat, secretRefRaw, commandRaw, expRevRaw *string,
	cmdArgs *[]string, timeout *algebraic.Option[algebraic.Duration],
) error {
	switch name {
	case "id", "identity-id":
		*idRaw = val
	case "rule-kind":
		*ruleKindRaw = val
	case "name":
		*ruleName = val
	case "pattern":
		*pattern = val
	case "instruction-pattern":
		*instrPat = val
	case "secret-ref", "ref":
		*secretRefRaw = val
	case "command":
		*commandRaw = val
	case "arg":
		*cmdArgs = append(*cmdArgs, val)
	case "timeout":
		d, err := clikit.ParsePositiveDuration("--timeout", val)
		if err == nil {
			*timeout = algebraic.Some(d)
		}
		return err
	case "expected-revision":
		*expRevRaw = val
	default:
		return i18n.EF(clikit.ErrUsage, i18n.KeyCLIUnknownLongFlag, i18n.BoundStr("flag", rawTok))
	}
	return nil
}

func buildChallengeReq(
	pos []string, idRaw, ruleKindRaw, ruleName, pattern, instrPat, secretRefRaw, commandRaw string,
	cmdArgs []string, timeout algebraic.Option[algebraic.Duration], replace, gcOld bool, expRevRaw string,
) (engine.EnrollChallengeRequest, error) {
	identID, err := ResolveMFAIdentityID("creds enroll-challenge", pos, idRaw)
	if err != nil {
		return engine.EnrollChallengeRequest{}, err
	}
	if strings.TrimSpace(ruleKindRaw) == "" {
		return engine.EnrollChallengeRequest{}, i18n.EF(clikit.ErrUsage, i18n.KeyCLIMissingRequiredFlag, i18n.Str("cmd", "creds enroll-challenge"), i18n.Str("flag", "--rule-kind"))
	}
	if strings.TrimSpace(pattern) == "" {
		return engine.EnrollChallengeRequest{}, i18n.EF(clikit.ErrUsage, i18n.KeyCLIMissingRequiredFlag, i18n.Str("cmd", "creds enroll-challenge"), i18n.Str("flag", "--pattern"))
	}
	meta := inventory.ChallengeRuleMeta{Name: ruleName, PromptPattern: pattern, InstructionPattern: instrPat}
	rule, err := BuildChallengeRule(ruleKindRaw, meta, secretRefRaw, commandRaw, cmdArgs, timeout)
	if err != nil {
		return engine.EnrollChallengeRequest{}, err
	}
	expRev, err := ParseOptionalRevision(expRevRaw)
	if err != nil {
		return engine.EnrollChallengeRequest{}, err
	}
	return engine.EnrollChallengeRequest{
		IdentityID: identID, Rule: rule, ReplaceRule: replace, GCUnreferencedOldSecrets: gcOld,
		ExpectedRevision: expRev, ScopeSummary: "enroll challenge " + identID.String(),
	}, nil
}

// ResolveMFAIdentityID 解析位置参数或 --id/--identity-id 指定的目标身份标识并拒绝冲突。
func ResolveMFAIdentityID(cmd string, pos []string, flagID string) (out inventory.IdentityID, err error) {
	hasFlag := strings.TrimSpace(flagID) != ""
	if len(pos) > 0 && hasFlag {
		return out, i18n.EF(clikit.ErrUsage, i18n.KeyCLIVaultIdentityArgConflict)
	}
	if len(pos) > 1 || (len(pos) == 0 && !hasFlag) {
		return out, i18n.EF(clikit.ErrUsage, i18n.KeyCLIArgCountExact, i18n.BoundStr("cmd", cmd), i18n.Int("count", 1), i18n.Str("usage", "<identity>"))
	}
	raw := flagID
	if len(pos) == 1 {
		raw = pos[0]
	}
	id, err := inventory.ParseIdentityID(raw)
	if err != nil {
		return out, i18n.WrapS(clikit.ErrUsage, err, i18n.KeyCLIInvalidField, i18n.Str("field", "IdentityID"), i18n.BoundStr("value", raw))
	}
	return id, nil
}
