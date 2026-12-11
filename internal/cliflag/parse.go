package cliflag

import (
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/internal/i18n"
)

func Parse(spec CommandSpec, args []string) (Parsed, error) {
	if !spec.StopPolicy.IsValid() {
		return Parsed{}, invalidStopPolicyErr(spec.StopPolicy)
	}
	st := parserState{
		spec:        spec,
		args:        args,
		idx:         buildFlagIndex(spec),
		stopPolicy:  spec.StopPolicy,
		disableHelp: spec.DisableHelpShort,
	}
	for i := 0; i < len(args); i++ {
		adv, done, err := st.stepToken(i)
		if err != nil {
			return Parsed{}, err
		}
		if done {
			break
		}
		i += adv
	}
	return st.out, nil
}

type parserState struct {
	spec        CommandSpec
	args        []string
	idx         *flagIndex
	stopPolicy  StopPolicy
	disableHelp bool
	enteredSub  bool
	hasAll      bool
	hasOtherInc bool
	hasShell    bool
	out         Parsed
}

func (s *parserState) stepToken(i int) (advance int, done bool, err error) {
	tok := s.args[i]
	if tok == "--" {
		s.handleDash(i)
		return 0, true, nil
	}
	if isPositionalToken(tok) {
		return s.handlePositional(i, tok)
	}
	if strings.HasPrefix(tok, "--") {
		return s.handleLongToken(i, tok)
	}
	return s.handleShortToken(i, tok)
}

func (s *parserState) handleDash(i int) {
	s.out.DashPos = algebraic.Some(len(s.out.Positionals))
	s.out.AfterDash = cloneStrings(s.args[i+1:])
	if s.stopPolicy == StopAtDash {
		s.out.Positionals = append(s.out.Positionals, s.out.AfterDash...)
		return
	}
	s.out.PassThrough = cloneStrings(s.args[i+1:])
}

func (s *parserState) handlePositional(i int, tok string) (int, bool, error) {
	entered, err := s.tryEnterOptionalSubcommand(tok)
	if err != nil {
		return 0, true, err
	}
	if entered {
		return 0, false, nil
	}
	switch s.stopPolicy {
	case StopAtDash:
		s.out.Positionals = append(s.out.Positionals, tok)
		return 0, false, nil
	case StopAtFirstPositional:
		s.out.PassThrough = cloneStrings(s.args[i:])
		return 0, true, nil
	case StopAfterTargetBeforeCommand:
		if len(s.out.Positionals) == 0 {
			s.out.Positionals = append(s.out.Positionals, tok)
			return 0, false, nil
		}
		s.out.PassThrough = cloneStrings(s.args[i:])
		return 0, true, nil
	case StopExecAware:
		return s.handleExecPositional(i, tok)
	default:
		return 0, true, invalidStopPolicyErr(s.stopPolicy)
	}
}

func (s *parserState) tryEnterOptionalSubcommand(tok string) (bool, error) {
	if !s.spec.OptionalSubcommand || s.enteredSub || len(s.out.Positionals) > 0 {
		return false, nil
	}
	sub, ok := FindSubcommand(s.spec, tok)
	if !ok {
		return false, nil
	}
	if !sub.StopPolicy.IsValid() {
		return false, invalidStopPolicyErr(sub.StopPolicy)
	}
	s.enteredSub = true
	s.out.Subcommand = sub.Name
	s.idx = mergeFlagIndex(s.idx, sub)
	if sub.DisableHelpShort {
		s.disableHelp = true
	}
	s.stopPolicy = sub.StopPolicy
	return true, nil
}

func (s *parserState) handleExecPositional(i int, tok string) (int, bool, error) {
	if !s.hasAll && !s.hasOtherInc && len(s.out.Positionals) == 0 {
		s.out.Positionals = append(s.out.Positionals, tok)
		return 0, false, nil
	}
	if s.hasShell {
		return 0, true, i18n.EF(ErrUsage, i18n.KeyCLIExecScriptArgsRequireDash)
	}
	s.out.PassThrough = cloneStrings(s.args[i:])
	return 0, true, nil
}

func (s *parserState) handleLongToken(i int, tok string) (int, bool, error) {
	name, inlineVal, hasEq, isLong := ParseLongFlagName(tok)
	if !isLong {
		return s.unknownLong(i, tok)
	}
	if name == "help" {
		return s.handleHelpFlag(i, tok, false, hasEq)
	}
	def, ok := s.idx.longs[name]
	if !ok {
		return s.unknownLong(i, tok)
	}
	return s.emitLongFlag(i, tok, name, inlineVal, hasEq, def)
}

func (s *parserState) unknownLong(i int, tok string) (int, bool, error) {
	if s.spec.StopOnUnknownFlag {
		s.out.PassThrough = cloneStrings(s.args[i:])
		return 0, true, nil
	}
	return 0, true, i18n.EF(ErrUsage, i18n.KeyCLIUnknownLongFlag, i18n.BoundStr("flag", tok))
}

func (s *parserState) handleHelpFlag(i int, tok string, isShort, hasEq bool) (int, bool, error) {
	if !isShort && hasEq {
		return 0, true, i18n.EF(ErrUsage, i18n.KeyCLIHelpNoValue)
	}
	if !s.disableHelp {
		s.out.ShowHelp = true
		return 0, true, nil
	}
	if s.spec.StopOnUnknownFlag {
		s.out.PassThrough = cloneStrings(s.args[i:])
		return 0, true, nil
	}
	occ := Occurrence{ID: "help", RawFlag: tok, IsShort: isShort, BoolVal: true}
	if isShort {
		occ.Short = 'h'
	}
	s.out.Occurrences = append(s.out.Occurrences, occ)
	return 0, false, nil
}

func (s *parserState) emitLongFlag(i int, tok, name, inlineVal string, hasEq bool, def FlagDef) (int, bool, error) {
	switch def.Kind {
	case FlagBool, FlagCount:
		v, err := parseBoolOrCountFlag(def, name, inlineVal, hasEq)
		if err != nil {
			return 0, true, err
		}
		s.recordOccurrence(def, Occurrence{ID: def.ID, RawFlag: tok, BoolVal: v, HasEq: hasEq})
		return 0, false, nil
	case FlagValue:
		val, adv, err := consumeLongValueToken(s.args, i, inlineVal, hasEq, name)
		if err != nil {
			return 0, true, err
		}
		s.recordOccurrence(def, Occurrence{ID: def.ID, RawFlag: tok, Value: val, HasEq: hasEq})
		return adv, false, nil
	default:
		return 0, true, domi18n.E(domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "flag_kind"), domi18n.BoundStr("value", def.Kind.String()))
	}
}

func (s *parserState) handleShortToken(i int, tok string) (int, bool, error) {
	if tok == "-h" {
		return s.handleHelpFlag(i, tok, true, false)
	}
	cluster := tok[1:]
	for j := 0; j < len(cluster); j++ {
		adv, stopCluster, stopAll, err := s.stepShortClusterByte(i, tok, cluster, j)
		if err != nil || stopAll {
			return adv, true, err
		}
		if stopCluster {
			return adv, false, nil
		}
	}
	return 0, false, nil
}

func (s *parserState) stepShortClusterByte(i int, tok, cluster string, j int) (adv int, stopCluster, stopAll bool, err error) {
	ch := cluster[j]
	def, ok := s.idx.shorts[ch]
	if ok && def.Kind == FlagValue {
		adv, err = s.emitShortValueFlag(i, ch, cluster[j+1:], def)
		return adv, true, err != nil, err
	}
	if ch == 'h' {
		if s.disableHelp && s.spec.StopOnUnknownFlag && j == 0 {
			s.out.PassThrough = cloneStrings(s.args[i:])
			return 0, true, true, nil
		}
		return 0, true, true, i18n.EF(ErrUsage, i18n.KeyCLIShortHelpNoCluster, i18n.BoundStr("flag", tok))
	}
	if ok && (def.Kind == FlagBool || def.Kind == FlagCount) {
		s.recordOccurrence(def, Occurrence{ID: def.ID, RawFlag: "-" + string(ch), IsShort: true, Short: ch, BoolVal: true})
		return 0, false, false, nil
	}
	if s.spec.StopOnUnknownFlag && j == 0 {
		if !s.disableHelp && strings.ContainsRune(cluster, 'h') {
			return 0, true, true, i18n.EF(ErrUsage, i18n.KeyCLIShortHelpNoCluster, i18n.BoundStr("flag", tok))
		}
		s.out.PassThrough = cloneStrings(s.args[i:])
		return 0, true, true, nil
	}
	return 0, true, true, i18n.EF(ErrUsage, i18n.KeyCLIUnknownShortFlag, i18n.BoundStr("flag", decodeFirstRune(cluster[j:])))
}

func (s *parserState) emitShortValueFlag(i int, ch byte, rest string, def FlagDef) (int, error) {
	val, adv, err := consumeShortValueToken(s.args, i, ch, rest)
	if err != nil {
		return 0, err
	}
	s.recordOccurrence(def, Occurrence{ID: def.ID, RawFlag: "-" + string(ch), IsShort: true, Short: ch, Value: val})
	return adv, nil
}

func (s *parserState) recordOccurrence(def FlagDef, occ Occurrence) {
	s.out.Occurrences = append(s.out.Occurrences, occ)
	switch def.Role {
	case FlagRoleInclusionSelector:
		if def.Kind == FlagBool {
			s.hasAll = occ.BoolVal
			return
		}
		s.hasOtherInc = true
	case FlagRoleScriptMode:
		s.hasShell = def.Kind != FlagBool || occ.BoolVal
	}
}
