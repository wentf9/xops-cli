package inventory

import (
	"regexp"
	"slices"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/secret"
)

//xops:failclosed
type ChallengeRule interface {
	sealedChallengeRule()
	Kind() ChallengeRuleKind
	Name() string
	PromptPattern() string
	InstructionPattern() string
	Matches(instruction, prompt string) bool
	IsValid() bool
}

type ChallengeRuleMeta struct{ Name, PromptPattern, InstructionPattern string }

type ruleMeta struct {
	name, promptPattern, instrPattern string
	promptRegex, instrRegex           *regexp.Regexp
}

func compileRuleMeta(meta ChallengeRuleMeta, requireName bool) (ruleMeta, error) {
	name, pr, ir, err := compileRuleMetaRaw(meta.Name, meta.PromptPattern, meta.InstructionPattern, requireName, ErrInvalidID, ErrInvalidChallengeRule)
	if err != nil {
		return ruleMeta{}, err
	}
	return ruleMeta{name, meta.PromptPattern, meta.InstructionPattern, pr, ir}, nil
}
func (m ruleMeta) matches(inst, prompt string) bool {
	return m.promptRegex != nil && m.promptRegex.MatchString(prompt) && (m.instrRegex == nil || m.instrRegex.MatchString(inst))
}
func (m ruleMeta) equal(o ruleMeta) bool {
	return m.name == o.name && m.promptPattern == o.promptPattern && m.instrPattern == o.instrPattern
}

//xops:opaque
//xops:failclosed
type RuleTOTP struct {
	meta          ruleMeta
	totpSecretRef secret.Ref
	valid         bool
}

//xops:opaque
//xops:failclosed
type RuleSecretRef struct {
	meta      ruleMeta
	secretRef secret.Ref
	valid     bool
}

//xops:opaque
//xops:failclosed
type RuleCommand struct {
	meta    ruleMeta
	command string
	args    []string
	timeout algebraic.Option[algebraic.Duration]
	valid   bool
}

//xops:opaque
//xops:failclosed
type RuleLoginPassword struct {
	meta  ruleMeta
	valid bool
}

func compileSecretRule(meta ChallengeRuleMeta, requireName bool, ref secret.Ref) (ruleMeta, error) {
	cm, err := compileRuleMeta(meta, requireName)
	if err != nil || !ref.IsValid() {
		return ruleMeta{}, domi18n.EF(ErrInvalidChallengeRule, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "challenge_rule"))
	}
	return cm, nil
}

func NewRuleTOTP(meta ChallengeRuleMeta, ref secret.Ref) (*RuleTOTP, error) {
	cm, err := compileSecretRule(meta, false, ref)
	if err != nil {
		return nil, err
	}
	return &RuleTOTP{cm, ref, true}, nil
}
func NewRuleSecretRef(meta ChallengeRuleMeta, ref secret.Ref) (*RuleSecretRef, error) {
	cm, err := compileSecretRule(meta, true, ref)
	if err != nil {
		return nil, err
	}
	return &RuleSecretRef{cm, ref, true}, nil
}
func NewRuleCommand(meta ChallengeRuleMeta, command string, args []string, timeout algebraic.Option[algebraic.Duration]) (*RuleCommand, error) {
	cm, err := compileRuleMeta(meta, false)
	if err != nil {
		return nil, err
	}
	cmd, clonedArgs, err := validateChallengeCommand(command, args, ErrInvalidChallengeRule)
	if err != nil {
		return nil, err
	}
	if d, ok := timeout.Get(); ok && !d.IsPositive() {
		return nil, domi18n.EF(ErrInvalidChallengeRule, domi18n.KeyCommonFieldPositive, domi18n.Str("field", "timeout"))
	}
	return &RuleCommand{cm, cmd, clonedArgs, timeout, true}, nil
}
func NewRuleLoginPassword(meta ChallengeRuleMeta) (*RuleLoginPassword, error) {
	cm, err := compileRuleMeta(meta, false)
	if err != nil {
		return nil, err
	}
	return &RuleLoginPassword{cm, true}, nil
}

func (*RuleTOTP) sealedChallengeRule()          {}
func (*RuleSecretRef) sealedChallengeRule()     {}
func (*RuleCommand) sealedChallengeRule()       {}
func (*RuleLoginPassword) sealedChallengeRule() {}

func (r *RuleTOTP) rm() ruleMeta               { return getValid(r, func(v *RuleTOTP) ruleMeta { return v.meta }) }
func (r *RuleTOTP) IsValid() bool              { return r != nil && r.valid && r.totpSecretRef.IsValid() }
func (r *RuleTOTP) Kind() ChallengeRuleKind    { return kindIf(r.IsValid(), ChallengeRuleKindTOTP) }
func (r *RuleTOTP) Name() string               { return r.rm().name }
func (r *RuleTOTP) PromptPattern() string      { return r.rm().promptPattern }
func (r *RuleTOTP) InstructionPattern() string { return r.rm().instrPattern }
func (r *RuleTOTP) TOTPSecretRef() secret.Ref {
	return getValid(r, func(v *RuleTOTP) secret.Ref { return v.totpSecretRef })
}
func (r *RuleTOTP) Matches(inst, p string) bool { return r.rm().matches(inst, p) }
func (r *RuleSecretRef) rm() ruleMeta {
	return getValid(r, func(v *RuleSecretRef) ruleMeta { return v.meta })
}
func (r *RuleSecretRef) IsValid() bool { return r != nil && r.valid && r.secretRef.IsValid() }
func (r *RuleSecretRef) Kind() ChallengeRuleKind {
	return kindIf(r.IsValid(), ChallengeRuleKindSecretRef)
}
func (r *RuleSecretRef) Name() string               { return r.rm().name }
func (r *RuleSecretRef) PromptPattern() string      { return r.rm().promptPattern }
func (r *RuleSecretRef) InstructionPattern() string { return r.rm().instrPattern }
func (r *RuleSecretRef) SecretRef() secret.Ref {
	return getValid(r, func(v *RuleSecretRef) secret.Ref { return v.secretRef })
}
func (r *RuleSecretRef) Matches(inst, p string) bool { return r.rm().matches(inst, p) }
func (r *RuleCommand) rm() ruleMeta {
	return getValid(r, func(v *RuleCommand) ruleMeta { return v.meta })
}
func (r *RuleCommand) IsValid() bool              { return r != nil && r.valid && r.command != "" }
func (r *RuleCommand) Kind() ChallengeRuleKind    { return kindIf(r.IsValid(), ChallengeRuleKindCommand) }
func (r *RuleCommand) Name() string               { return r.rm().name }
func (r *RuleCommand) PromptPattern() string      { return r.rm().promptPattern }
func (r *RuleCommand) InstructionPattern() string { return r.rm().instrPattern }
func (r *RuleCommand) Command() string {
	return getValid(r, func(v *RuleCommand) string { return v.command })
}
func (r *RuleCommand) Args() []string {
	return getValid(r, func(v *RuleCommand) []string { return slices.Clone(v.args) })
}
func (r *RuleCommand) Timeout() algebraic.Option[algebraic.Duration] {
	return getValid(r, func(v *RuleCommand) algebraic.Option[algebraic.Duration] { return v.timeout })
}
func (r *RuleCommand) Matches(inst, p string) bool { return r.rm().matches(inst, p) }
func (r *RuleLoginPassword) rm() ruleMeta {
	return getValid(r, func(v *RuleLoginPassword) ruleMeta { return v.meta })
}
func (r *RuleLoginPassword) IsValid() bool { return r != nil && r.valid }
func (r *RuleLoginPassword) Kind() ChallengeRuleKind {
	return kindIf(r.IsValid(), ChallengeRuleKindLoginPassword)
}
func (r *RuleLoginPassword) Name() string                { return r.rm().name }
func (r *RuleLoginPassword) PromptPattern() string       { return r.rm().promptPattern }
func (r *RuleLoginPassword) InstructionPattern() string  { return r.rm().instrPattern }
func (r *RuleLoginPassword) Matches(inst, p string) bool { return r.rm().matches(inst, p) }

func EqualChallengeRule(a, b ChallengeRule) bool {
	if a == nil || b == nil || !a.IsValid() || !b.IsValid() {
		return false
	}
	switch va := a.(type) {
	case *RuleTOTP:
		vb, ok := b.(*RuleTOTP)
		return ok && vb.IsValid() && va.meta.equal(vb.meta) && va.totpSecretRef.Equal(vb.totpSecretRef)
	case *RuleSecretRef:
		vb, ok := b.(*RuleSecretRef)
		return ok && vb.IsValid() && va.meta.equal(vb.meta) && va.secretRef.Equal(vb.secretRef)
	case *RuleCommand:
		vb, ok := b.(*RuleCommand)
		return ok && vb.IsValid() && va.meta.equal(vb.meta) && va.command == vb.command &&
			slices.Equal(va.args, vb.args) && equalOptionFunc(va.timeout, vb.timeout, algebraic.Duration.Equal)
	case *RuleLoginPassword:
		vb, ok := b.(*RuleLoginPassword)
		return ok && vb.IsValid() && va.meta.equal(vb.meta)
	default:
		return false
	}
}

func writeChallengeRuleCanonical(enc *canonicalEncoder, r ChallengeRule) error {
	if r == nil || !r.IsValid() {
		return ErrInvalidChallengeRule
	}
	enc.writeUint8(uint8(r.Kind()))
	enc.writeString(r.Name())
	enc.writeString(r.PromptPattern())
	enc.writeString(r.InstructionPattern())
	switch v := r.(type) {
	case *RuleTOTP:
		enc.writeString(v.totpSecretRef.String())
	case *RuleSecretRef:
		enc.writeString(v.secretRef.String())
	case *RuleCommand:
		enc.writeString(v.command)
		enc.writeUint64(uint64(len(v.args)))
		for _, a := range v.args {
			enc.writeString(a)
		}
		d, ok := v.timeout.Get()
		enc.writeBool(ok)
		if ok {
			enc.writeUint64(uint64(d.Std()))
		}
	case *RuleLoginPassword:
	default:
		return ErrInvalidChallengeRule
	}
	return enc.Err()
}
