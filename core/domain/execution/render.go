package execution

import (
	"fmt"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
)

// RenderCommand deterministically renders the remote exec command; for PlanKindScript it emits the stdin-consuming interpreter command paired with StdinPayload().
// PowerShell scripts run via a short -EncodedCommand wrapper reading stdin to bypass the 32K limit, '-Command -' EOF truncation, and GBK mojibake.
func (p CommandPlan) RenderCommand() (string, error) {
	if !p.IsValid() {
		return "", ErrInvalidCommandPlan
	}
	switch p.profile.Interpreter() {
	case InterpreterServer:
		return p.renderServerCommand()
	case InterpreterSH, InterpreterBash, InterpreterZsh:
		return p.renderPOSIXInterpreter()
	case InterpreterFish:
		return p.renderFishInterpreter()
	case InterpreterCsh, InterpreterTcsh:
		return p.renderCshInterpreter()
	case InterpreterPowerShell, InterpreterPwsh:
		return p.renderPowerShellInterpreter()
	case InterpreterCmd:
		return p.renderCmdInterpreter()
	default:
		return "", ErrUnsupportedExecutionCombination
	}
}

// StdinPayload returns the script stdin payload (including WorkDir/Env prologue and PowerShell '& { ... } args' wrapper), or ("", false) for PlanKindCommand.
func (p CommandPlan) StdinPayload() (string, bool) {
	if !p.IsValid() || p.kind != PlanKindScript {
		return "", false
	}
	switch p.profile.Interpreter() {
	case InterpreterSH, InterpreterBash, InterpreterZsh:
		prefix := buildPOSIXPrefixTrusted(p.workDir, p.env)
		if prefix == "" {
			return p.command, true
		}
		return strings.TrimRight(prefix, " ") + "\n" + p.command, true
	case InterpreterFish:
		return p.fishStdinPayload(), true
	case InterpreterCsh, InterpreterTcsh:
		return p.cshStdinPayload(), true
	case InterpreterPowerShell, InterpreterPwsh:
		prologue := buildPowerShellPrologueTrusted(p.workDir, p.env)
		body := p.command
		if len(p.argv) > 0 {
			body = "& {\n" + p.command + "\n} " + joinQuotedTrusted(p.argv, quotePowerShellTrusted)
		} else if len(prologue) > 0 {
			body = "& {\n" + p.command + "\n}"
		}
		if len(prologue) == 0 {
			return body, true
		}
		return strings.Join(prologue, "; ") + "\n" + body, true
	default:
		return "", false
	}
}

func (p CommandPlan) validateScriptStdin() error {
	if p.kind != PlanKindScript {
		return nil
	}
	switch p.profile.Interpreter() {
	case InterpreterSH, InterpreterBash, InterpreterZsh:
		_, err := buildPOSIXPrefix(p.workDir, p.env)
		return err
	case InterpreterFish:
		return p.validateFishScriptStdin()
	case InterpreterCsh, InterpreterTcsh:
		return p.validateCshScriptStdin()
	case InterpreterPowerShell, InterpreterPwsh:
		if _, err := buildPowerShellPrologue(p.workDir, p.env); err != nil {
			return err
		}
		if len(p.argv) > 0 {
			if _, err := joinQuoted(p.argv, QuotePowerShell); err != nil {
				return err
			}
		}
		return nil
	default:
		return ErrUnsupportedExecutionCombination
	}
}

func (p CommandPlan) renderServerCommand() (string, error) {
	dialect := p.profile.Dialect()
	if p.workDir.IsSome() || len(p.env) > 0 || len(p.argv) > 0 {
		if dialect == DialectUnknown || dialect == DialectRaw {
			return "", fmt.Errorf("%w: incompatible launch profile (dialect=%s, interpreter=%s)", ErrUnsupportedExecutionCombination, dialect.String(), InterpreterServer.String())
		}
	}
	if dialect == DialectUnknown || dialect == DialectRaw {
		return p.command, nil
	}
	switch dialect {
	case DialectPOSIX:
		return p.renderPOSIXBody()
	case DialectFish:
		return p.renderFishBody()
	case DialectCsh:
		return p.renderCshBody()
	case DialectPowerShell:
		return p.renderPowerShellBody()
	case DialectCmd:
		return p.renderCmdBody()
	default:
		return "", ErrUnsupportedExecutionCombination
	}
}

func (p CommandPlan) renderPOSIXBody() (string, error) {
	body := p.command
	if len(p.argv) > 0 {
		var err error
		if body, err = joinQuoted(p.argv, QuotePOSIX); err != nil {
			return "", err
		}
	}
	prefix, err := buildPOSIXPrefix(p.workDir, p.env)
	if err != nil {
		return "", err
	}
	return prefix + body, nil
}

func (p CommandPlan) renderPOSIXInterpreter() (string, error) {
	interp := p.profile.Interpreter().String()
	loginFlag := ""
	if p.profile.LoginMode() == LoginModeLogin {
		loginFlag = " -l"
	}
	outerQuote := func(s string) (string, error) { return quoteForUnixDialect(p.profile.Dialect(), s) }
	if p.kind == PlanKindScript {
		base := interp + loginFlag + " -s"
		if len(p.argv) == 0 {
			return base, nil
		}
		quoted, err := joinQuoted(p.argv, outerQuote)
		if err != nil {
			return "", err
		}
		return base + " -- " + quoted, nil
	}
	inner, err := p.renderPOSIXBody()
	if err != nil {
		return "", err
	}
	quoted, err := outerQuote(inner)
	if err != nil {
		return "", err
	}
	return interp + loginFlag + " -c " + quoted, nil
}

func buildPOSIXPrefix(wdOpt algebraic.Option[pathalg.RemotePath], env []envEntry) (string, error) {
	if wd, ok := wdOpt.Get(); ok {
		if _, err := QuotePOSIX(safeDashWorkDir(wd.String())); err != nil {
			return "", err
		}
	}
	for _, kv := range env {
		if _, err := QuotePOSIX(kv.value); err != nil {
			return "", err
		}
	}
	return buildPOSIXPrefixTrusted(wdOpt, env), nil
}

// Map bare "-" to "./-" because POSIX and Fish `cd -- '-'` still target $OLDPWD / dirh.
func safeDashWorkDir(wdPath string) string {
	if wdPath == "-" {
		return "./-"
	}
	return wdPath
}

func buildPOSIXPrefixTrusted(wdOpt algebraic.Option[pathalg.RemotePath], env []envEntry) string {
	var b strings.Builder
	if wd, ok := wdOpt.Get(); ok {
		b.WriteString("cd -- ")
		b.WriteString(quotePOSIXTrusted(safeDashWorkDir(wd.String())))
		b.WriteString(" || exit $?; ")
	}
	for _, kv := range env {
		b.WriteString("export ")
		b.WriteString(kv.key)
		b.WriteByte('=')
		b.WriteString(quotePOSIXTrusted(kv.value))
		b.WriteString(" || exit $?; ")
	}
	return b.String()
}

// Strip Win32-OpenSSH leading '/' ("/C:/..." -> "C:/...") and append '/' to bare drive roots ("C:" -> "C:/")
// so cd /d and Set-Location target the drive root rather than failing or using the drive's current dir.
func renderWindowsWorkDir(wd pathalg.RemotePath) string {
	s := wd.String()
	if wd.IsAbs() {
		if winAbs, ok := wd.AsSFTPWindowsAbs(); ok {
			s = strings.TrimPrefix(winAbs.String(), "/")
		}
	}
	if wd.IsWindowsDriveRoot() {
		return s + "/"
	}
	return s
}

func buildPowerShellPrologue(wdOpt algebraic.Option[pathalg.RemotePath], env []envEntry) ([]string, error) {
	if wd, ok := wdOpt.Get(); ok {
		if _, err := QuotePowerShell(renderWindowsWorkDir(wd)); err != nil {
			return nil, err
		}
	}
	for _, kv := range env {
		if _, err := QuotePowerShell(kv.value); err != nil {
			return nil, err
		}
	}
	return buildPowerShellPrologueTrusted(wdOpt, env), nil
}

func buildPowerShellPrologueTrusted(wdOpt algebraic.Option[pathalg.RemotePath], env []envEntry) []string {
	var lines []string
	if wd, ok := wdOpt.Get(); ok {
		lines = append(lines, "Set-Location -LiteralPath "+quotePowerShellTrusted(renderWindowsWorkDir(wd))+" -ErrorAction Stop")
	}
	for _, kv := range env {
		lines = append(lines, fmt.Sprintf("$env:%s = %s", kv.key, quotePowerShellTrusted(kv.value)))
	}
	return lines
}

// Force UTF-8 (no BOM) stdio and silence ProgressPreference to avoid Windows GBK mojibake and stderr #< CLIXML noise.
const powerShellUTF8Prologue = "[Console]::InputEncoding = [Console]::OutputEncoding = $OutputEncoding = [System.Text.UTF8Encoding]::new($false); $ProgressPreference = 'SilentlyContinue'"

// Compile full stdin via [scriptblock]::Create because PowerShell '-Command -' silently drops multiline/arg blocks at EOF.
const powerShellScriptStdinRunner = powerShellUTF8Prologue + "; & ([scriptblock]::Create([Console]::In.ReadToEnd()))"

func (p CommandPlan) renderPowerShellBody() (string, error) {
	prologue, err := buildPowerShellPrologue(p.workDir, p.env)
	if err != nil {
		return "", err
	}
	lines := make([]string, 0, len(prologue)+2)
	lines = append(lines, powerShellUTF8Prologue)
	lines = append(lines, prologue...)
	body := p.command
	if len(p.argv) > 0 {
		quoted, err := joinQuoted(p.argv, QuotePowerShell)
		if err != nil {
			return "", err
		}
		body = "& " + quoted
	}
	lines = append(lines, body)
	rendered := strings.Join(lines, "; ")
	if p.profile.Interpreter() == InterpreterServer {
		if size := utf16CodeUnitLen(rendered); size > maxWindowsCommandLineChars {
			return "", fmt.Errorf("%w: powershell_command size %d exceeds limit %d", ErrInvalidCommandPlan, size, maxWindowsCommandLineChars)
		}
	}
	return rendered, nil
}

func (p CommandPlan) renderPowerShellInterpreter() (string, error) {
	exe := "powershell.exe"
	if p.profile.Interpreter() == InterpreterPwsh {
		exe = "pwsh"
	}
	if p.kind == PlanKindScript {
		encoded, err := EncodePowerShellUTF16LEBase64(powerShellScriptStdinRunner)
		if err != nil {
			return "", err
		}
		return exe + " -NoProfile -NonInteractive -EncodedCommand " + encoded, nil
	}
	script, err := p.renderPowerShellBody()
	if err != nil {
		return "", err
	}
	encoded, err := EncodePowerShellUTF16LEBase64(script)
	if err != nil {
		return "", err
	}
	cmd := exe + " -NoProfile -NonInteractive -EncodedCommand " + encoded
	limit := maxWindowsCommandLineChars
	if p.profile.Dialect() == DialectCmd {
		limit = maxCmdCommandLineChars
	}
	if size := utf16CodeUnitLen(cmd); size > limit {
		return "", fmt.Errorf("%w: powershell_command size %d exceeds limit %d", ErrInvalidCommandPlan, size, limit)
	}
	return cmd, nil
}

// Parenthesize '(... || exit 1)' so cmd.exe cannot associate 'A || B && C' as 'A || (B && C)' and skip the body.
// cmd.exe (...) groups in the same process (not a subshell), so cd/set side effects persist.
func (p CommandPlan) renderCmdBody() (string, error) {
	if p.kind == PlanKindScript {
		return "", domi18n.EF(ErrUnsupportedExecutionCombination, domi18n.KeyExecutionScriptInterpreter)
	}
	var parts []string
	if wd, ok := p.workDir.Get(); ok {
		q, err := QuoteCmdArg(renderWindowsWorkDir(wd))
		if err != nil {
			return "", err
		}
		parts = append(parts, "(cd /d "+q+" || exit 1)")
	}
	for _, kv := range p.env {
		if err := validateCmdText(kv.value, "cmd_env_value"); err != nil {
			return "", err
		}
		if kv.value == "" {
			// In cmd.exe, `set "K="` returns ERRORLEVEL=1 when K was previously unset; define first then clear.
			parts = append(parts, fmt.Sprintf(`(set "%s=1" && set "%s=" || exit 1)`, kv.key, kv.key))
		} else {
			parts = append(parts, fmt.Sprintf(`(set "%s=%s" || exit 1)`, kv.key, kv.value))
		}
	}
	body := p.command
	if len(p.argv) > 0 {
		var err error
		if body, err = joinQuoted(p.argv, QuoteCmdArg); err != nil {
			return "", err
		}
	}
	parts = append(parts, body)
	rendered := strings.Join(parts, " && ")
	if strings.ContainsAny(rendered, "\r\n") {
		return "", fmt.Errorf("%w: cmd_command contains forbidden control or unquotable characters", ErrInvalidShellQuote)
	}
	if size := utf16CodeUnitLen(rendered); size > maxCmdCommandLineChars {
		return "", fmt.Errorf("%w: cmd_command size %d exceeds limit %d", ErrInvalidCommandPlan, size, maxCmdCommandLineChars)
	}
	return rendered, nil
}

func (p CommandPlan) renderCmdInterpreter() (string, error) {
	if p.profile.Dialect() != DialectCmd {
		return "", fmt.Errorf("%w: incompatible launch profile (dialect=%s, interpreter=%s)", ErrUnsupportedExecutionCombination, p.profile.Dialect().String(), InterpreterCmd.String())
	}
	body, err := p.renderCmdBody()
	if err != nil {
		return "", err
	}
	// Caret-escape outer cmd.exe metacharacters (including wrapper quotes) so outer quote parity stays OFF
	// and inner `cmd.exe /d /s /c` receives `"<body>"` intact as a single command invocation.
	cmd := `cmd.exe /d /s /c ^"` + escapeCmdOuter(body) + `^"`
	if size := utf16CodeUnitLen(cmd); size > maxCmdCommandLineChars {
		return "", fmt.Errorf("%w: cmd_command size %d exceeds limit %d", ErrInvalidCommandPlan, size, maxCmdCommandLineChars)
	}
	return cmd, nil
}

func escapeCmdOuter(s string) string {
	var b strings.Builder
	b.Grow(len(s) + 16)
	for i := range len(s) {
		switch s[i] {
		case '^', '"', '&', '|', '<', '>', '(', ')':
			b.WriteByte('^')
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

func joinQuoted(args []string, quote func(string) (string, error)) (string, error) {
	out := make([]string, len(args))
	for i, arg := range args {
		q, err := quote(arg)
		if err != nil {
			return "", err
		}
		out[i] = q
	}
	return strings.Join(out, " "), nil
}

func joinQuotedTrusted(args []string, quote func(string) string) string {
	out := make([]string, len(args))
	for i, arg := range args {
		out[i] = quote(arg)
	}
	return strings.Join(out, " ")
}
