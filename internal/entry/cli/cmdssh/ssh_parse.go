package cmdssh

import (
	"strings"
	"unicode/utf8"

	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/i18n"
)

// SSHCommandArgs 保存 `xops ssh` 参数解析产出的强类型命令行参数、Tier-1（CLI）选项层与 OpenSSH 控制标志。
type SSHCommandArgs struct {
	// TargetSpec 为目标连接规格（[user@]host[:port]、IPv6 或 OpenSSH 虚拟主机别名）。
	TargetSpec string
	// CommandArgs 为紧随目标之后的远端命令或子系统参数切片；为空时进入交互式 Shell。
	CommandArgs []string
	// CLIOptions 为按命令行出现顺序折叠的 Tier-1 OpenSSH 选项层（-p/-l/-i/-J/-o/-c/-4/-6/-A/-a/-g/-n/-e/-s/-M/-S）。
	CLIOptions option.OptionLayer
	// RequestTTY 为由 -t/-tt/-T 推导的伪终端分配策略（未指定时为零值 RequestTTYUnset）。
	RequestTTY engine.RequestTTYMode
	// ConfigFile 为 `-F <configfile>` 指定的 OpenSSH 配置文件路径覆写（空串表示使用默认配置）。
	ConfigFile string
	// Policy 为 `--policy` 指定的策略配置档覆盖。
	Policy engine.PolicyProfile
	// JSON 为 true 时以确定性 JSON/v2 输出非交互命令、`-G` 或控制结果。
	JSON bool
	// Diag 保存 `-v`/`-vv`/`-vvv`/`-q` 顺序末次覆写诊断与静默状态。
	Diag clikit.DiagnosticFlags
	// Forwards 为由 -L/-R/-D/-w 解析产出的有序强类型转发规格列表。
	Forwards []engine.ForwardSpec
	// TUNMode 为 -w 所用的隧道封装模式（默认 point_to_point，可通过 --tun-mode 切换为 ethernet）。
	TUNMode engine.TUNMode
	// MuxAction 为 `-O <ctl_cmd>` 解析产出的多路复用控制动作（未指定时为零值 MuxActionInvalid）。
	MuxAction engine.MuxControlAction
	// ControlSocket 为 `-S <ctl_path>` 显式指定的控制套接字路径。
	ControlSocket string
	// MasterCount 为 `-M` 出现次数（1 对应 ControlMaster=yes，>=2 对应 ControlMaster=ask）。
	MasterCount int
	// NoCommand 为 `-N`（不执行远端命令，仅维持隧道或 ControlMaster）。
	NoCommand bool
	// Background 为 `-f`（请求认证后后台脱离/移交跨进程守护）。
	Background bool
	// StdioForward 为 `-W <host:port>` 原始目标模板（支持延迟展开 `%h:%p`；空串表示未启用）。
	StdioForward string
	// ExplicitForwardAgent 为 true 时表示 CLI 显式通过 `-A` 或 `-o ForwardAgent=yes/<path>` 请求开启代理转发。
	ExplicitForwardAgent bool
	// Subsystem 为 `-s` 显式请求以 RFC 4254 subsystem 模式运行。
	Subsystem bool
	// DumpConfig 为 `-G` 显式请求零拨号输出展开后的 57 项生效策略。
	DumpConfig bool
	// ShowHelp 为 true 时表示用户显式请求查看 `xops ssh` 帮助信息。
	ShowHelp bool
}

type sshFlagParser struct {
	cur        *clikit.FlagCursor
	layer      option.OptionLayer
	common     clikit.CommonFlags
	diag       clikit.DiagnosticFlags
	ttyMode    engine.RequestTTYMode
	ttyCount   int
	forwards   []engine.ForwardSpec
	rawTUNs    []string
	tunMode    engine.TUNMode
	muxAction  engine.MuxControlAction
	ctlSocket  string
	masterCnt  int
	masterWins bool
	noCommand  bool
	background bool
	stdioFwd   string
	subsystem  bool
	dumpConfig bool
	stopFlags  bool
}

// ParseSSHArgs 按 OpenSSH ssh(1) 标准短选项习惯解析 `xops ssh` 后续参数列表：
//   - 支持 -p/-l/-i/-J/-c/-4/-6/-A/-a/-g/-n/-e/-s/-G/-v/-q/-L/-R/-D/-o/-O/-M/-S/-F/-t/-tt/-T/-N/-f/-W/-w、--json、--policy、--lang、--tun-mode、-- 与 -h/--help；
//   - 遇到首个非选项位置参数（[user@]host）后立即停止选项解析，确保远端命令自带的 `-flag` 完整透传。
func ParseSSHArgs(args []string) (SSHCommandArgs, error) {
	p := &sshFlagParser{
		cur:     clikit.NewFlagCursor(args),
		layer:   option.UnsetOptionLayer(),
		tunMode: engine.TUNModePointToPoint,
	}
	for p.cur.HasNext() && !p.stopFlags {
		done, err := p.parseNextToken()
		if err != nil {
			return SSHCommandArgs{}, err
		}
		if done {
			break
		}
	}
	if p.common.ShowHelp {
		return SSHCommandArgs{ShowHelp: true}, nil
	}
	return p.finish()
}

func (p *sshFlagParser) parseNextToken() (bool, error) {
	tok := p.cur.Peek()
	if tok == "--" {
		p.cur.Next()
		p.stopFlags = true
		return true, nil
	}
	if tok == "-h" || tok == "--help" {
		p.common.ShowHelp = true
		return true, nil
	}
	if !strings.HasPrefix(tok, "-") || tok == "-" {
		return true, nil
	}
	if strings.HasPrefix(tok, "--") {
		return false, p.parseLongFlag()
	}
	p.cur.Next()
	return false, p.parseShortCluster(tok[1:])
}

func (p *sshFlagParser) parseLongFlag() error {
	if consumed, err := clikit.TryConsumeCommonLongFlag(p.cur, &p.common); err != nil || consumed {
		if p.common.ShowHelp {
			p.stopFlags = true
		}
		return err
	}
	tok := p.cur.Next()
	name, inlineVal, hasEq := clikit.SplitLongFlag(tok)
	if name == "tun-mode" {
		return parseTUNModeLongFlag(p.cur, name, inlineVal, hasEq, &p.tunMode)
	}
	return i18n.EF(clikit.ErrUsage, i18n.KeyCLIUnknownLongFlag, i18n.BoundStr("flag", tok))
}

func (p *sshFlagParser) parseShortCluster(cluster string) error {
	for i := 0; i < len(cluster); i++ {
		ch := cluster[i]
		handled, stop, err := p.applyShortFlag(ch, cluster[i+1:])
		if err != nil {
			return err
		}
		if stop {
			return nil
		}
		if !handled {
			r, _ := utf8.DecodeRuneInString(cluster[i:])
			return i18n.EF(clikit.ErrUsage, i18n.KeyCLIUnknownShortFlag, i18n.BoundStr("flag", string(r)))
		}
	}
	return nil
}

func (p *sshFlagParser) applyShortFlag(ch byte, rest string) (handled, stop bool, err error) {
	if ok, err := p.applyShortBoolFlag(ch); ok || err != nil {
		return ok, p.stopFlags, err
	}
	if ok, consumedRest, err := clikit.ApplyCommonSSHShortOption(p.cur, ch, rest, &p.layer, &p.common.ConfigFile); ok || err != nil {
		return ok, consumedRest, err
	}
	return p.applySSHExtraValueFlag(ch, rest)
}

func (p *sshFlagParser) applyShortBoolFlag(ch byte) (bool, error) {
	if p.diag.ApplyShortFlag(ch) {
		return true, nil
	}
	if ok, err := p.applyShortPolicyBoolFlag(ch); ok || err != nil {
		return ok, err
	}
	switch ch {
	case 'h':
		p.common.ShowHelp = true
		p.stopFlags = true
		return true, nil
	case 't':
		p.ttyCount++
		if p.ttyCount >= 2 {
			p.ttyMode = engine.RequestTTYForce
		} else {
			p.ttyMode = engine.RequestTTYYes
		}
		return true, nil
	case 'T':
		p.ttyCount = 0
		p.ttyMode = engine.RequestTTYNo
		return true, nil
	case 'N':
		p.noCommand = true
		return true, nil
	case 'f':
		p.background = true
		return true, nil
	case 'G':
		p.dumpConfig = true
		return true, nil
	case 'M':
		p.recordControlMasterFlag()
		return true, nil
	default:
		return false, nil
	}
}

func (p *sshFlagParser) applyShortPolicyBoolFlag(ch byte) (bool, error) {
	switch ch {
	case 'A':
		p.layer = p.layer.WithForwardAgent(true)
		return true, nil
	case 'a':
		p.layer = p.layer.WithForwardAgent(false)
		return true, nil
	case 'g':
		return true, clikit.ApplyOptionKV(&p.layer, "GatewayPorts", "yes", "-g")
	case 'n':
		return true, clikit.ApplyOptionKV(&p.layer, "StdinNull", "yes", "-n")
	case 's':
		p.subsystem = true
		return true, clikit.ApplyOptionKV(&p.layer, "SessionType", "subsystem", "-s")
	default:
		return false, nil
	}
}

func (p *sshFlagParser) recordControlMasterFlag() {
	p.masterCnt++
	// 仅在首个 -M 出现前尚未通过 -o ControlMaster 设置时标记 -M 胜出（严守 OpenSSH FirstWins），
	// 并在 finish() 按累计次数一次性折叠为 yes(1) 或 ask(>=2)，避免二次 -M 被 FirstWins 吞掉。
	if p.masterCnt == 1 && !p.layer.Control().Master().IsSet() {
		p.masterWins = true
	}
}

func (p *sshFlagParser) applySSHExtraValueFlag(ch byte, rest string) (bool, bool, error) {
	switch ch {
	case 'L', 'R', 'D', 'O', 'S', 'W', 'w', 'e':
		val, err := p.cur.ConsumeShortArg(ch, rest)
		if err != nil {
			return false, true, err
		}
		return true, true, p.applyExtraValue(ch, val)
	default:
		return false, false, nil
	}
}

func (p *sshFlagParser) applyExtraValue(ch byte, val string) error {
	switch ch {
	case 'L', 'R', 'D', 'w':
		return applyShortForwardFlag(ch, val, &p.forwards, &p.rawTUNs)
	case 'e':
		return clikit.ApplyOptionKV(&p.layer, "EscapeChar", val, "-e")
	case 'O':
		act, err := engine.ParseMuxControlAction(val)
		if err != nil {
			return i18n.WrapS(clikit.ErrUsage, err, i18n.KeyCLIInvalidFlagValue, i18n.Str("flag", "-O"), i18n.BoundStr("value", val))
		}
		p.muxAction = act
		return nil
	case 'S':
		p.ctlSocket = val
		return clikit.ApplyOptionKV(&p.layer, "ControlPath", val, "-S")
	case 'W':
		return p.applyStdioForwardTemplate(val)
	default:
		return i18n.EF(clikit.ErrUsage, i18n.KeyCLIUnknownShortFlag, i18n.Str("flag", string(ch)))
	}
}

func (p *sshFlagParser) applyStdioForwardTemplate(val string) error {
	trimmed := strings.TrimSpace(val)
	if trimmed == "" {
		return i18n.EF(clikit.ErrUsage, i18n.KeyCLISSHStdioEmptyTarget)
	}
	if !strings.Contains(trimmed, ":") {
		return i18n.EF(clikit.ErrUsage, i18n.KeyCLIInvalidFlagValue, i18n.Str("flag", "-W"), i18n.BoundStr("value", val))
	}
	p.stdioFwd = trimmed
	return nil
}

func (p *sshFlagParser) finish() (SSHCommandArgs, error) {
	if p.common.ShowHelp {
		return SSHCommandArgs{ShowHelp: true}, nil
	}
	pos := p.cur.Rest()
	if len(pos) == 0 || strings.TrimSpace(pos[0]) == "" {
		return SSHCommandArgs{}, i18n.EF(clikit.ErrUsage, i18n.KeyCLISSHMissingTarget)
	}
	target := strings.TrimSpace(pos[0])
	if err := appendParsedTUNSpecs(p.tunMode, p.rawTUNs, &p.forwards); err != nil {
		return SSHCommandArgs{}, err
	}
	if err := p.applyDeferredControlMaster(); err != nil {
		return SSHCommandArgs{}, err
	}
	if err := p.layer.Validate(); err != nil {
		return SSHCommandArgs{}, i18n.WrapS(clikit.ErrUsage, err, i18n.KeyCLIInvalidOptionLayer)
	}
	var cmdArgs []string
	if len(pos) > 1 {
		cmdArgs = append([]string(nil), pos[1:]...)
	}
	if err := validateSSHFlagCombinations(p, cmdArgs); err != nil {
		return SSHCommandArgs{}, err
	}
	explicitFA := false
	if fa, ok := p.layer.ForwardAgentSpec().Get(); ok && fa.IsEnabled() {
		explicitFA = true
	}
	return SSHCommandArgs{
		TargetSpec:           target,
		CommandArgs:          cmdArgs,
		CLIOptions:           p.layer,
		RequestTTY:           p.ttyMode,
		ConfigFile:           p.common.ConfigFile,
		Policy:               p.common.Policy,
		JSON:                 p.common.JSON,
		Diag:                 p.diag,
		Forwards:             p.forwards,
		TUNMode:              p.tunMode,
		MuxAction:            p.muxAction,
		ControlSocket:        p.ctlSocket,
		MasterCount:          p.masterCnt,
		NoCommand:            p.noCommand,
		Background:           p.background,
		StdioForward:         p.stdioFwd,
		ExplicitForwardAgent: explicitFA,
		Subsystem:            p.subsystem,
		DumpConfig:           p.dumpConfig,
	}, nil
}

func (p *sshFlagParser) applyDeferredControlMaster() error {
	if !p.masterWins || p.masterCnt == 0 {
		return nil
	}
	mode := "yes"
	if p.masterCnt >= 2 {
		mode = "ask"
	}
	mLayer := option.UnsetOptionLayer()
	if err := clikit.ApplyOptionKV(&mLayer, "ControlMaster", mode, "-M"); err != nil {
		return err
	}
	p.layer = mLayer.Compose(p.layer)
	return nil
}

func validateSSHFlagCombinations(p *sshFlagParser, cmdArgs []string) error {
	if err := validateSSHCmdArgConflicts(p, cmdArgs); err != nil {
		return err
	}
	return validateSSHMutualExclusions(p)
}

func validateSSHCmdArgConflicts(p *sshFlagParser, cmdArgs []string) error {
	if len(cmdArgs) == 0 {
		return nil
	}
	for _, bad := range []struct {
		active bool
		flag   string
	}{
		{p.noCommand, "-N"}, {p.stdioFwd != "", "-W"},
		{p.dumpConfig, "-G"}, {p.muxAction.IsValid(), "-O"},
	} {
		if bad.active {
			return i18n.EF(clikit.ErrUsage, i18n.KeyCLISSHFlagConflictCmd, i18n.Str("flag", bad.flag))
		}
	}
	return nil
}

func validateSSHMutualExclusions(p *sshFlagParser) error {
	if p.muxAction.IsValid() && p.background {
		return i18n.EF(clikit.ErrUsage, i18n.KeyCLISSHControlConflictBg)
	}
	for _, pair := range []struct {
		both bool
		a, b string
	}{
		{p.stdioFwd != "" && p.noCommand, "-W", "-N"},
		{p.stdioFwd != "" && p.background, "-W", "-f"},
		{p.stdioFwd != "" && p.muxAction.IsValid(), "-W", "-O"},
		{p.stdioFwd != "" && p.dumpConfig, "-W", "-G"},
		{p.stdioFwd != "" && p.subsystem, "-W", "-s"},
		{p.noCommand && p.subsystem, "-N", "-s"},
		{p.dumpConfig && p.muxAction.IsValid(), "-G", "-O"},
		{p.dumpConfig && p.background, "-G", "-f"},
		{p.muxAction.IsValid() && p.subsystem, "-O", "-s"},
	} {
		if pair.both {
			return i18n.EF(clikit.ErrUsage, i18n.KeyCLIMutuallyExclusiveFlags, i18n.Str("flag_a", pair.a), i18n.Str("flag_b", pair.b))
		}
	}
	return nil
}
