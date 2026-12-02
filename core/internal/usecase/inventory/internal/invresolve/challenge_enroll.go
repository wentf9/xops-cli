package invresolve

import (
	"slices"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/events"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/ports"
)

const defaultTOTPPromptPattern = "(?i)(totp|otp|verification|authenticator|2fa|token|code)"

// EnrollTOTPRequest 描述通过 VaultSagaFSM 原子登记 TOTP（otpauth://totp/...）并向目标身份挂载 RuleTOTP 的请求（ADR-020）。
type EnrollTOTPRequest struct {
	IdentityID       inventory.IdentityID
	TargetStore      string
	NewRef           secret.Ref
	OTPAuthSpec      secret.OTPAuthSpec
	RuleMeta         inventory.ChallengeRuleMeta
	ReplaceRule      bool
	ExpectedRevision algebraic.Option[ports.Revision]
	ExtraPending     []inventory.PendingSecretRef
	ScopeSummary     string
	Risk             algebraic.Option[security.RiskLevel]
	Approval         algebraic.Option[gate.ApprovalSubmission]
	OperationStream  *events.OperationStream
}

// EnrollChallengeRequest 描述向目标身份挂载或替换强类型 ChallengeRule 的单次 CAS 写请求（ADR-020）。
type EnrollChallengeRequest struct {
	IdentityID               inventory.IdentityID
	Rule                     inventory.ChallengeRule
	ReplaceRule              bool
	GCUnreferencedOldSecrets bool
	ExpectedRevision         algebraic.Option[ports.Revision]
	ScopeSummary             string
	Risk                     algebraic.Option[security.RiskLevel]
	Approval                 algebraic.Option[gate.ApprovalSubmission]
	OperationStream          *events.OperationStream
}

// ResolveTOTPRequestMeta 校验 EnrollTOTPRequest 参数，为可选 Account 与 PromptPattern 填充安全默认值并预验规则元数据。
func ResolveTOTPRequestMeta(req EnrollTOTPRequest) (secret.OTPAuthSpec, inventory.ChallengeRuleMeta, error) {
	if !req.IdentityID.IsValid() || (!req.NewRef.IsValid() && req.TargetStore == "") {
		return secret.OTPAuthSpec{}, inventory.ChallengeRuleMeta{}, domi18n.EF(ErrInvalidRequest,
			domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "EnrollTOTPRequest"))
	}
	if rev, ok := req.ExpectedRevision.Get(); ok && !rev.IsValid() {
		return secret.OTPAuthSpec{}, inventory.ChallengeRuleMeta{}, domi18n.EF(ErrInvalidRequest,
			domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "ExpectedRevision"))
	}
	otpSpec := req.OTPAuthSpec
	if otpSpec.Account == "" {
		otpSpec.Account = req.IdentityID.String()
	}
	meta := req.RuleMeta
	if meta.PromptPattern == "" {
		meta.PromptPattern = defaultTOTPPromptPattern
	}
	if _, err := inventory.NewRuleLoginPassword(meta); err != nil {
		return secret.OTPAuthSpec{}, inventory.ChallengeRuleMeta{}, domi18n.WrapSentinel(ErrInvalidRequest, err)
	}
	return otpSpec, meta, nil
}

// ValidateEnrollChallengeRequest 校验 EnrollChallengeRequest 及其强类型封闭 ChallengeRule（穷尽 4 变体 + fail-closed default）。
func ValidateEnrollChallengeRequest(req EnrollChallengeRequest) error {
	if !req.IdentityID.IsValid() {
		return domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "IdentityID"))
	}
	if req.Rule == nil || !req.Rule.IsValid() {
		return domi18n.EF(ErrInvalidRequest, domi18n.KeyUCInvChallengeRuleInvalid, domi18n.BoundStr("identity", req.IdentityID.String()))
	}
	switch req.Rule.(type) {
	case *inventory.RuleTOTP, *inventory.RuleSecretRef, *inventory.RuleCommand, *inventory.RuleLoginPassword:
		return nil
	default:
		return domi18n.EF(ErrInvalidRequest, domi18n.KeyUCInvChallengeRuleInvalid, domi18n.BoundStr("identity", req.IdentityID.String()))
	}
}

// FindReplacedChallengeRuleRef 在目标身份既有认证结构中查找将被 ReplaceRule 替换的旧规则凭据引用（供 VaultSagaFSM 旧凭据安全 GC 使用）。
func FindReplacedChallengeRuleRef(g inventory.Graph, identID inventory.IdentityID, ruleName string) algebraic.Option[secret.Ref] {
	if ruleName == "" {
		return algebraic.None[secret.Ref]()
	}
	idents := g.Identities()
	idx := slices.IndexFunc(idents, func(i inventory.Identity) bool { return i.ID().Equal(identID) })
	if idx < 0 {
		return algebraic.None[secret.Ref]()
	}
	return findRuleSecretRefInAuth(idents[idx].Auth(), ruleName)
}

func findRuleSecretRefInAuth(auth inventory.AuthMethod, ruleName string) algebraic.Option[secret.Ref] {
	switch v := auth.(type) {
	case *inventory.AuthKeyboardInteractive:
		for _, r := range v.Rules() {
			if r.Name() == ruleName {
				return challengeRuleSecretRef(r)
			}
		}
		return algebraic.None[secret.Ref]()
	case *inventory.AuthComposite:
		for _, sub := range v.Methods() {
			if ref := findRuleSecretRefInAuth(sub, ruleName); ref.IsSome() {
				return ref
			}
		}
		return algebraic.None[secret.Ref]()
	case *inventory.AuthPassword, *inventory.AuthPrivateKey, *inventory.AuthAgent:
		return algebraic.None[secret.Ref]()
	default:
		return algebraic.None[secret.Ref]()
	}
}

// AttachChallengeRuleToGraph 将校验后的 ChallengeRule 挂载或替换至目标 Identity，返回更新后的身份列表、新身份与被替换旧凭据引用。
func AttachChallengeRuleToGraph(
	g inventory.Graph,
	identID inventory.IdentityID,
	rule inventory.ChallengeRule,
	replaceExisting bool,
) ([]inventory.Identity, inventory.Identity, []secret.Ref, error) {
	idents := g.Identities()
	idx := slices.IndexFunc(idents, func(i inventory.Identity) bool { return i.ID().Equal(identID) })
	if idx < 0 {
		return nil, ZeroVal[inventory.Identity](), nil, domi18n.WrapSentinelDetail(ErrAssetNotFound, nil, "identity "+identID.String())
	}
	cur := idents[idx]
	nextAuth, replacedRef, err := attachRuleToAuth(identID.String(), cur.Auth(), rule, replaceExisting)
	if err != nil {
		return nil, ZeroVal[inventory.Identity](), nil, err
	}
	updated, err := inventory.NewIdentity(inventory.IdentitySpec{
		ID: cur.ID(), User: cur.User(), Auth: nextAuth, Description: cur.Description(), Tags: cur.Tags(),
		SyncSource: cur.SyncSource(),
	})
	if err != nil {
		return nil, ZeroVal[inventory.Identity](), nil, err
	}
	idents[idx] = updated
	var oldRefs []secret.Ref
	if ref, ok := replacedRef.Get(); ok {
		oldRefs = []secret.Ref{ref}
	}
	return idents, updated, oldRefs, nil
}

func attachRuleToAuth(
	identLabel string,
	auth inventory.AuthMethod,
	rule inventory.ChallengeRule,
	replaceExisting bool,
) (inventory.AuthMethod, algebraic.Option[secret.Ref], error) {
	switch v := auth.(type) {
	case *inventory.AuthKeyboardInteractive:
		nextKI, replacedRef, err := mergeChallengeRuleList(identLabel, v.Rules(), rule, replaceExisting)
		return nextKI, replacedRef, err
	case *inventory.AuthComposite:
		return attachRuleToComposite(identLabel, v, rule, replaceExisting)
	case *inventory.AuthPassword, *inventory.AuthPrivateKey, *inventory.AuthAgent:
		ki, err := inventory.NewAuthKeyboardInteractive(algebraic.NewNonEmpty(rule))
		if err != nil {
			return nil, algebraic.None[secret.Ref](), err
		}
		comp, err := inventory.NewAuthComposite(algebraic.NewNonEmpty[inventory.AuthMethod](auth, ki))
		return comp, algebraic.None[secret.Ref](), err
	default:
		return nil, algebraic.None[secret.Ref](), inventory.ErrInvalidAuthMethod
	}
}

func attachRuleToComposite(
	identLabel string,
	comp *inventory.AuthComposite,
	rule inventory.ChallengeRule,
	replaceExisting bool,
) (inventory.AuthMethod, algebraic.Option[secret.Ref], error) {
	methods := comp.Methods()
	for i, sub := range methods {
		if ki, ok := sub.(*inventory.AuthKeyboardInteractive); ok {
			nextKI, replacedRef, err := mergeChallengeRuleList(identLabel, ki.Rules(), rule, replaceExisting)
			if err != nil {
				return nil, algebraic.None[secret.Ref](), err
			}
			methods[i] = nextKI
			ne, err := algebraic.NonEmptyFromSlice(methods)
			if err != nil {
				return nil, algebraic.None[secret.Ref](), err
			}
			out, err := inventory.NewAuthComposite(ne)
			return out, replacedRef, err
		}
	}
	ki, err := inventory.NewAuthKeyboardInteractive(algebraic.NewNonEmpty(rule))
	if err != nil {
		return nil, algebraic.None[secret.Ref](), err
	}
	methods = append(methods, ki)
	ne, err := algebraic.NonEmptyFromSlice(methods)
	if err != nil {
		return nil, algebraic.None[secret.Ref](), err
	}
	out, err := inventory.NewAuthComposite(ne)
	return out, algebraic.None[secret.Ref](), err
}

func mergeChallengeRuleList(
	identLabel string,
	existing []inventory.ChallengeRule,
	rule inventory.ChallengeRule,
	replaceExisting bool,
) (*inventory.AuthKeyboardInteractive, algebraic.Option[secret.Ref], error) {
	rules := slices.Clone(existing)
	var replacedRef algebraic.Option[secret.Ref]
	if name := rule.Name(); name != "" {
		if idx := slices.IndexFunc(rules, func(r inventory.ChallengeRule) bool { return r.Name() == name }); idx >= 0 {
			if !replaceExisting {
				return nil, algebraic.None[secret.Ref](), domi18n.EF(ErrAssetAlreadyExists,
					domi18n.KeyUCInvChallengeRuleExists, domi18n.BoundStr("name", name), domi18n.BoundStr("identity", identLabel))
			}
			replacedRef = challengeRuleSecretRef(rules[idx])
			rules[idx] = rule
			ne, err := algebraic.NonEmptyFromSlice(rules)
			if err != nil {
				return nil, algebraic.None[secret.Ref](), err
			}
			ki, err := inventory.NewAuthKeyboardInteractive(ne)
			return ki, replacedRef, err
		}
	}
	rules = append(rules, rule)
	ne, err := algebraic.NonEmptyFromSlice(rules)
	if err != nil {
		return nil, algebraic.None[secret.Ref](), err
	}
	ki, err := inventory.NewAuthKeyboardInteractive(ne)
	return ki, replacedRef, err
}

func challengeRuleSecretRef(rule inventory.ChallengeRule) algebraic.Option[secret.Ref] {
	switch v := rule.(type) {
	case *inventory.RuleTOTP:
		return algebraic.Some(v.TOTPSecretRef())
	case *inventory.RuleSecretRef:
		return algebraic.Some(v.SecretRef())
	case *inventory.RuleCommand, *inventory.RuleLoginPassword:
		return algebraic.None[secret.Ref]()
	default:
		return algebraic.None[secret.Ref]()
	}
}
