package sshfmt

import (
	"strings"

	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/cliflag"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/entry/cli/clispec"
	"github.com/wentf9/xops-cli/internal/i18n"
)

type SSHCommandArgs struct {
	Common        clikit.CommonFlags
	TargetSpec    string
	CommandArgs   []string
	CLIOptions    option.OptionLayer
	RequestTTY    engine.RequestTTYMode
	DNSServers    []string
	Policy        engine.PolicyProfile
	JSON          bool
	Diag          clikit.DiagnosticFlags
	Forwards      []engine.ForwardSpec
	TUNMode       engine.TUNMode
	MuxAction     engine.MuxControlAction
	ControlSocket string
	// MasterCount 为 `-M` 出现次数（1 对应 ControlMaster=yes，>=2 对应 ControlMaster=ask）。
	MasterCount          int
	NoCommand            bool
	Background           bool
	StdioForward         string
	ExplicitForwardAgent bool
	ExplicitForwardX11   bool
	Subsystem            bool
	DumpConfig           bool
	Privilege            clikit.PrivilegeFlags
	Remember             clikit.RememberFlags
	ShowHelp             bool
}

type sshFlagParser struct {
	layer      option.OptionLayer
	common     clikit.CommonFlags
	diag       clikit.DiagnosticFlags
	priv       clikit.RawPrivilegeFlags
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
	case "forward-x11":
		p.layer = p.layer.WithForwardX11(true)
		return true, nil
	case "forward-x11-trusted":
		p.layer = p.layer.WithForwardX11(true).WithForwardX11Trusted(true)
		return true, nil
	case "no-forward-x11":
		p.layer = p.layer.WithForwardX11(false)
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
