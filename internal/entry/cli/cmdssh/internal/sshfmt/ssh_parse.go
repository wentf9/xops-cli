package sshfmt

import (
	"strings"

	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/cli/cliflag"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/entry/cli/clispec"
	"github.com/wentf9/xops-cli/internal/i18n"
)

// SSHCommandArgs 保存 `xops ssh` 参数解析产出的强类型命令行参数、通用标志、Tier-1（CLI）选项层与 OpenSSH 控制标志。
type SSHCommandArgs struct {
	// Common 承载跨命令通用标志（--json/--json=false/--policy/--lang/--dns-server/-h/--help，ADR-022 R-M3）。
	Common clikit.CommonFlags
	// TargetSpec 为目标连接规格（[user@]host[:port]、IPv6 或受管节点 ID/别名）。
	TargetSpec string
	// CommandArgs 为紧随目标之后的远端命令或子系统参数切片；为空时进入交互式 Shell。
	CommandArgs []string
	// CLIOptions 为按命令行出现顺序折叠的 Tier-1 OpenSSH 选项层（含 11 项 OpenSSH 可读长别名与控制标志）。
	CLIOptions option.OptionLayer
	// RequestTTY 为由 -t/-tt/-T 推导的伪终端分配策略（未指定时为零值 RequestTTYUnset）。
	RequestTTY engine.RequestTTYMode
	// DNSServers 为 `--dns-server` 指定的运行期自定义 DNS 服务器覆盖列表（与 Common.DNSServers 同步保留兼容）。
	DNSServers []string
	// Policy 为 `--policy` 指定的策略配置档覆盖（与 Common.Policy 同步保留兼容）。
	Policy engine.PolicyProfile
	// JSON 为 true 时以确定性 JSON/v2 输出非交互命令、`-G` 或控制结果（与 Common.JSON 同步保留兼容）。
	JSON bool
	// Diag 保存 `-v`/`--verbose`/`-q`/`--quiet` 顺序末次覆写诊断与静默状态。
	Diag clikit.DiagnosticFlags
	// Forwards 为由 -L/-R/-D/-w 解析产出的有序强类型转发规格列表。
	Forwards []engine.ForwardSpec
	// TUNMode 为 -w 所用的隧道封装模式（默认 point_to_point，可通过 --tun-mode 切换为 ethernet）。
	TUNMode engine.TUNMode
	// MuxAction 为 `-O <ctl_cmd>` 解析产出的多路复用控制动作（未指定时为零值 MuxActionInvalid）。
	MuxAction engine.MuxControlAction
	// ControlSocket 为 `-S`/`--control-path`/`--socket` 显式指定的控制套接字路径。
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
	// DumpConfig 为 `-G` 显式请求零拨号输出展开后的 52 项生效策略。
	DumpConfig bool
	// Privilege 保存统一提权长选项族的解析与定型结果（ADR-020）。
	Privilege clikit.PrivilegeFlags
	// Remember 保存显式 CLI `--remember [--alias <name>]` 首连记忆建档选项（ADR-020）。
	Remember clikit.RememberFlags
	// ShowHelp 为 true 时表示用户显式请求查看 `xops ssh` 帮助信息（与 Common.ShowHelp 同步保留兼容）。
	ShowHelp bool
}

type sshFlagParser struct {
	layer      option.OptionLayer
	common     clikit.CommonFlags
	diag       clikit.DiagnosticFlags
	priv       clikit.PrivilegeFlags
	remember   clikit.RememberFlags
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
}

// ParseSSHArgs 委托 cliflag.Parse(clispec.SSH(), args) 解析 `xops ssh` 参数：
// 命中独立 `-h`/`--help` 时先于业务标志回放调用 clikit.ResolveHelpCommon 补扫并校验整条命令边界内的 `--lang`/`--json`（R-N7）；
// 其余路径在单趟保序循环中回放通用标志、诊断、OpenSSH 选项（含 11 项长别名）、TTY、-M、转发、提权与首连记忆标志。
func ParseSSHArgs(args []string) (SSHCommandArgs, error) {
	spec := clispec.SSH()
	parsed, err := cliflag.Parse(spec, args)
	if err != nil {
		return SSHCommandArgs{}, err
	}
	if parsed.ShowHelp {
		helpCommon, hErr := clikit.ResolveHelpCommon(spec, args, clikit.CommonFlags{})
		if hErr != nil {
			return SSHCommandArgs{}, hErr
		}
		return SSHCommandArgs{
			Common:     helpCommon,
			DNSServers: append([]string(nil), helpCommon.DNSServers...),
			Policy:     helpCommon.Policy,
			JSON:       helpCommon.JSON,
			ShowHelp:   true,
		}, nil
	}
	p := &sshFlagParser{
		layer:   option.UnsetOptionLayer(),
		tunMode: engine.TUNModePointToPoint,
	}
	for _, occ := range parsed.Occurrences {
		if err := p.applyOccurrence(occ); err != nil {
			return SSHCommandArgs{}, err
		}
	}
	pos := make([]string, 0, len(parsed.Positionals)+len(parsed.PassThrough))
	pos = append(pos, parsed.Positionals...)
	pos = append(pos, parsed.PassThrough...)
	return p.finish(pos)
}

func (p *sshFlagParser) applyOccurrence(occ cliflag.Occurrence) error {
	if handled, err := p.applySharedOccurrence(occ); handled || err != nil {
		return err
	}
	if handled, err := p.applySSHPolicyOccurrence(occ); handled || err != nil {
		return err
	}
	return p.applySSHControlOccurrence(occ)
}

func (p *sshFlagParser) applySharedOccurrence(occ cliflag.Occurrence) (bool, error) {
	if handled, err := clikit.ApplyCommonOccurrence(occ, &p.common); handled || err != nil {
		return true, err
	}
	if handled, err := clikit.ApplyCommonSSHOccurrence(occ, &p.layer); handled || err != nil {
		return true, err
	}
	if clikit.ApplyDiagOccurrence(occ, &p.diag) {
		return true, nil
	}
	if handled, err := ApplyForwardOccurrence(occ, &p.forwards, &p.rawTUNs, &p.tunMode); handled || err != nil {
		return true, err
	}
	if handled, err := clikit.ApplyPrivilegeOccurrence(occ, &p.priv, false); handled || err != nil {
		return true, err
	}
	if clikit.ApplyRememberOccurrence(occ, &p.remember) {
		return true, nil
	}
	return false, nil
}

func (p *sshFlagParser) applySSHPolicyOccurrence(occ cliflag.Occurrence) (bool, error) {
	switch occ.ID {
	case "forward-agent":
		p.layer = p.layer.WithForwardAgent(true)
		return true, nil
	case "no-forward-agent":
		p.layer = p.layer.WithForwardAgent(false)
		return true, nil
	case "gateway-ports":
		return true, clikit.ApplyOptionKV(&p.layer, "GatewayPorts", "yes", "-g")
	case "stdin-null":
		return true, clikit.ApplyOptionKV(&p.layer, "StdinNull", "yes", "-n")
	case "subsystem":
		p.subsystem = true
		return true, clikit.ApplyOptionKV(&p.layer, "SessionType", "subsystem", "-s")
	case "escape-char":
		return true, clikit.ApplyOptionKV(&p.layer, "EscapeChar", occ.Value, "-e")
	case "control-path":
		wasUnset := p.layer.Control().Path().IsUnset()
		if err := clikit.ApplyOptionKV(&p.layer, "ControlPath", occ.Value, clikit.OccFlagLabel(occ)); err != nil {
			return true, err
		}
		if wasUnset {
			p.ctlSocket = occ.Value
		}
		return true, nil
	default:
		return false, nil
	}
}

func (p *sshFlagParser) applySSHControlOccurrence(occ cliflag.Occurrence) error {
	switch occ.ID {
	case "tty":
		p.recordTTYFlag()
		return nil
	case "no-tty":
		p.ttyCount = 0
		p.ttyMode = engine.RequestTTYNo
		return nil
	case "no-command":
		p.noCommand = occ.BoolVal
		return nil
	case "background":
		p.background = occ.BoolVal
		return nil
	case "dump-config":
		p.dumpConfig = occ.BoolVal
		return nil
	case "control-master":
		p.recordControlMasterFlag()
		return nil
	case "mux-control":
		return p.applyMuxControlAction(occ.Value)
	case "stdio-forward":
		return p.applyStdioForwardTemplate(occ.Value)
	default:
		return i18n.EF(clikit.ErrUsage, i18n.KeyCLIUnknownLongFlag, i18n.BoundStr("flag", clikit.OccFlagLabel(occ)))
	}
}

func (p *sshFlagParser) recordTTYFlag() {
	p.ttyCount++
	if p.ttyCount >= 2 {
		p.ttyMode = engine.RequestTTYForce
		return
	}
	p.ttyMode = engine.RequestTTYYes
}

func (p *sshFlagParser) recordControlMasterFlag() {
	p.masterCnt++
	if p.masterCnt == 1 && !p.layer.Control().Master().IsSet() {
		p.masterWins = true
	}
}

func (p *sshFlagParser) applyMuxControlAction(val string) error {
	act, err := engine.ParseMuxControlAction(val)
	if err != nil {
		return i18n.WrapS(clikit.ErrUsage, err, i18n.KeyCLIInvalidFlagValue, i18n.Str("flag", "-O"), i18n.BoundStr("value", val))
	}
	p.muxAction = act
	return nil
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
