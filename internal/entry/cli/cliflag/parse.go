package cliflag

import (
	"strings"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/internal/i18n"
)

// Parse 按命令静态规格 spec 解析命令行参数切片 args，返回按原始出现顺序保序的不可变结果。
// 核心保证：
//   - 失败关闭校验 StopPolicy 与 FlagKind，零值枚举一律报错；
//   - 长布尔标志统一仅接受 true/1/yes 与 false/0/no，严格执行 NoValueEq；
//   - OpenSSH 短选项簇支持紧贴值（不剥离 '='）且严禁独立 -h 与其他短标混写；
//   - OptionalSubcommand 严格执行单次跃迁、父标志继承、'--' 后禁用与子命令 StopPolicy 失败关闭校验；
//   - StopExecAware 扫描期维护 hasAll/hasOtherInc/hasShell 无粘滞冲突，
//     FlagRoleExclusionSelector 随 Occurrences 保留供下游 finalizeExecArgs 校验防误提升。
func Parse(spec CommandSpec, args []string) (Parsed, error) {
	if !spec.StopPolicy.IsValid() {
		return Parsed{DashPos: -1}, invalidStopPolicyErr(spec.StopPolicy)
	}
	st := parserState{
		spec:        spec,
		args:        args,
		idx:         buildFlagIndex(spec),
		stopPolicy:  spec.StopPolicy,
		disableHelp: spec.DisableHelpShort,
		out:         Parsed{DashPos: -1},
	}
	for i := 0; i < len(args); i++ {
		adv, done, err := st.stepToken(i)
		if err != nil {
			return Parsed{DashPos: -1}, err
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
	s.out.HasDash = true
	s.out.DashPos = len(s.out.Positionals)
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
	// 步骤 1：优先匹配已知带值短标，使 -lh/-oK=V 将后续字符作为紧贴值消费。
	if ok && def.Kind == FlagValue {
		adv, err = s.emitShortValueFlag(i, ch, cluster[j+1:], def)
		return adv, true, err != nil, err
	}
	// 步骤 2：多字符短簇内出现 'h' 一律拒绝混写（仅 RootPrefix 未知前缀透传时停机让出）。
	if ch == 'h' {
		if s.disableHelp && s.spec.StopOnUnknownFlag && j == 0 {
			s.out.PassThrough = cloneStrings(s.args[i:])
			return 0, true, true, nil
		}
		return 0, true, true, i18n.EF(ErrUsage, i18n.KeyCLIShortHelpNoCluster, i18n.BoundStr("flag", tok))
	}
	// 步骤 3：已知布尔或计数短标，发射事件并继续扫描短簇后续字节。
	if ok && (def.Kind == FlagBool || def.Kind == FlagCount) {
		s.recordOccurrence(def, Occurrence{ID: def.ID, RawFlag: "-" + string(ch), IsShort: true, Short: ch, BoolVal: true})
		return 0, false, false, nil
	}
	// 步骤 4：未知短标；仅当 StopOnUnknownFlag 且簇首即未知时停机透传，其余一律失败关闭。
	if s.spec.StopOnUnknownFlag && j == 0 {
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
