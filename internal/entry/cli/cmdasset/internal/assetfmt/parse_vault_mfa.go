package assetfmt

import (
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/cli/cliflag"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/i18n"
)

// EnrollTOTPParsed 保存 `creds enroll-totp` 解析后的通用标志、入库请求与采密提示。
type EnrollTOTPParsed struct {
	Common clikit.CommonFlags
	Req    engine.EnrollTOTPRequest
	Prompt engine.SecretPromptRequest
}

type enrollTOTPState struct {
	common   clikit.CommonFlags
	pos      []string
	idRaw    string
	refRaw   string
	store    string
	issuer   string
	account  string
	algoRaw  string
	ruleName string
	pattern  string
	instrPat string
	expRev   string
	digits   int
	period   int64
	replace  bool
}

// ParseEnrollTOTPArgs 委托 cliflag.Parse(VaultLeafSpec("enroll-totp"), args) 解析 `creds enroll-totp <identity> ...`（零明文 CLI 参数）。
func ParseEnrollTOTPArgs(args []string) (EnrollTOTPParsed, error) {
	var st enrollTOTPState
	pos, err := ParseSpecFlags(VaultLeafSpec("enroll-totp"), args, true, &st.common, func(occ cliflag.Occurrence) error {
		return applyTOTPOccurrence(occ, &st)
	})
	if err != nil || st.common.ShowHelp {
		return EnrollTOTPParsed{Common: st.common}, err
	}
	st.pos = pos
	req, prompt, err := buildEnrollTOTPRequest(st)
	return EnrollTOTPParsed{Common: st.common, Req: req, Prompt: prompt}, err
}

func applyTOTPOccurrence(occ cliflag.Occurrence, st *enrollTOTPState) error {
	switch occ.ID {
	case "replace":
		st.replace = occ.BoolVal
	case "id":
		st.idRaw = occ.Value
	case "ref":
		st.refRaw = occ.Value
	case "store":
		st.store = occ.Value
	case "issuer":
		st.issuer = occ.Value
	case "account":
		st.account = occ.Value
	case "algorithm":
		st.algoRaw = occ.Value
	case "digits":
		n, err := clikit.ParsePositiveInt("--digits", occ.Value)
		st.digits = n
		return err
	case "period":
		n, err := clikit.ParseNonNegInt64("--period", occ.Value)
		st.period = n
		return err
	case "name":
		st.ruleName = occ.Value
	case "pattern":
		st.pattern = occ.Value
	case "instruction-pattern":
		st.instrPat = occ.Value
	case "expected-revision":
		st.expRev = occ.Value
	default:
		return i18n.EF(clikit.ErrUsage, i18n.KeyCLIUnknownLongFlag, i18n.BoundStr("flag", clikit.OccFlagLabel(occ)))
	}
	return nil
}

func buildEnrollTOTPRequest(st enrollTOTPState) (req engine.EnrollTOTPRequest, prompt engine.SecretPromptRequest, err error) {
	identID, err := ResolveMFAIdentityID("creds enroll-totp", st.pos, st.idRaw)
	if err != nil {
		return req, prompt, err
	}
	newRef, store, err := ParseOptionalRefOrDefaultStore(st.refRaw, st.store)
	if err != nil {
		return req, prompt, err
	}
	var algo secret.OTPAuthAlgorithm
	if strings.TrimSpace(st.algoRaw) != "" {
		algo, err = secret.ParseOTPAuthAlgorithm(st.algoRaw)
		if err != nil {
			return req, prompt, i18n.WrapS(clikit.ErrUsage, err, i18n.KeyCLIInvalidFlagValueEnum,
				i18n.Str("flag", "--algorithm"), i18n.Str("allowed", "SHA1|SHA256|SHA512"), i18n.BoundStr("value", st.algoRaw))
		}
	}
	expRev, err := ParseOptionalRevision(st.expRev)
	if err != nil {
		return req, prompt, err
	}
	prompt, err = NewVaultSecretPrompt(i18n.KeyInteractVaultEnrollTOTPTitle, i18n.KeyInteractVaultEnrollTOTPPrompt, identID.String())
	if err != nil {
		return req, prompt, err
	}
	req = engine.EnrollTOTPRequest{
		IdentityID: identID, TargetStore: store, NewRef: newRef,
		OTPAuthSpec:      secret.OTPAuthSpec{Issuer: st.issuer, Account: st.account, Algorithm: algo, Digits: st.digits, Period: st.period},
		RuleMeta:         inventory.ChallengeRuleMeta{Name: st.ruleName, PromptPattern: st.pattern, InstructionPattern: st.instrPat},
		ReplaceRule:      st.replace,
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

type enrollChallengeState struct {
	common    clikit.CommonFlags
	pos       []string
	idRaw     string
	ruleKind  string
	ruleName  string
	pattern   string
	instrPat  string
	secretRef string
	command   string
	cmdArgs   []string
	timeout   algebraic.Option[algebraic.Duration]
	expRev    string
	replace   bool
	gcOld     bool
}

// ParseEnrollChallengeArgs 委托 cliflag.Parse(VaultLeafSpec("enroll-challenge"), args) 解析 `creds enroll-challenge <identity> ...`。
func ParseEnrollChallengeArgs(args []string) (EnrollChallengeParsed, error) {
	var st enrollChallengeState
	pos, err := ParseSpecFlags(VaultLeafSpec("enroll-challenge"), args, true, &st.common, func(occ cliflag.Occurrence) error {
		return applyChallengeOccurrence(occ, &st)
	})
	if err != nil || st.common.ShowHelp {
		return EnrollChallengeParsed{Common: st.common}, err
	}
	st.pos = pos
	req, err := buildChallengeReq(st)
	return EnrollChallengeParsed{Common: st.common, Req: req}, err
}

func applyChallengeOccurrence(occ cliflag.Occurrence, st *enrollChallengeState) error {
	switch occ.ID {
	case "replace":
		st.replace = occ.BoolVal
	case "gc-old-secrets":
		st.gcOld = occ.BoolVal
	case "id":
		st.idRaw = occ.Value
	case "rule-kind":
		st.ruleKind = occ.Value
	case "name":
		st.ruleName = occ.Value
	case "pattern":
		st.pattern = occ.Value
	case "instruction-pattern":
		st.instrPat = occ.Value
	case "secret-ref":
		st.secretRef = occ.Value
	case "command":
		st.command = occ.Value
	case "arg":
		st.cmdArgs = append(st.cmdArgs, occ.Value)
	case "timeout":
		d, err := clikit.ParsePositiveDuration("--timeout", occ.Value)
		if err == nil {
			st.timeout = algebraic.Some(d)
		}
		return err
	case "expected-revision":
		st.expRev = occ.Value
	default:
		return i18n.EF(clikit.ErrUsage, i18n.KeyCLIUnknownLongFlag, i18n.BoundStr("flag", clikit.OccFlagLabel(occ)))
	}
	return nil
}

func buildChallengeReq(st enrollChallengeState) (engine.EnrollChallengeRequest, error) {
	identID, err := ResolveMFAIdentityID("creds enroll-challenge", st.pos, st.idRaw)
	if err != nil {
		return engine.EnrollChallengeRequest{}, err
	}
	if strings.TrimSpace(st.ruleKind) == "" {
		return engine.EnrollChallengeRequest{}, i18n.EF(clikit.ErrUsage, i18n.KeyCLIMissingRequiredFlag, i18n.Str("cmd", "creds enroll-challenge"), i18n.Str("flag", "--rule-kind"))
	}
	if strings.TrimSpace(st.pattern) == "" {
		return engine.EnrollChallengeRequest{}, i18n.EF(clikit.ErrUsage, i18n.KeyCLIMissingRequiredFlag, i18n.Str("cmd", "creds enroll-challenge"), i18n.Str("flag", "--pattern"))
	}
	meta := inventory.ChallengeRuleMeta{Name: st.ruleName, PromptPattern: st.pattern, InstructionPattern: st.instrPat}
	rule, err := BuildChallengeRule(st.ruleKind, meta, st.secretRef, st.command, st.cmdArgs, st.timeout)
	if err != nil {
		return engine.EnrollChallengeRequest{}, err
	}
	expRev, err := ParseOptionalRevision(st.expRev)
	if err != nil {
		return engine.EnrollChallengeRequest{}, err
	}
	return engine.EnrollChallengeRequest{
		IdentityID: identID, Rule: rule, ReplaceRule: st.replace, GCUnreferencedOldSecrets: st.gcOld,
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
