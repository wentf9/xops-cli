package execution

import (
	"fmt"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
)

func (p CommandPlan) renderFishBody() (string, error) {
	body := p.command
	if len(p.argv) > 0 {
		var err error
		if body, err = joinQuoted(p.argv, QuoteFish); err != nil {
			return "", err
		}
	}
	prefix, err := buildFishPrefix(p.workDir, p.env)
	if err != nil {
		return "", err
	}
	return prefix + body, nil
}

func (p CommandPlan) renderFishInterpreter() (string, error) {
	loginFlag := ""
	if p.profile.LoginMode() == LoginModeLogin {
		loginFlag = " -l"
	}
	if p.kind == PlanKindScript {
		if len(p.argv) == 0 {
			return "fish" + loginFlag, nil
		}
		fishArgs, err := joinQuoted(p.argv, QuoteFish)
		if err != nil {
			return "", err
		}
		quoted, err := quoteForUnixDialect(p.profile.Dialect(), "source - "+fishArgs)
		if err != nil {
			return "", err
		}
		return "fish" + loginFlag + " -c " + quoted, nil
	}
	inner, err := p.renderFishBody()
	if err != nil {
		return "", err
	}
	quoted, err := quoteForUnixDialect(p.profile.Dialect(), inner)
	if err != nil {
		return "", err
	}
	return "fish" + loginFlag + " -c " + quoted, nil
}

func buildFishPrefix(wdOpt algebraic.Option[pathalg.RemotePath], env []envEntry) (string, error) {
	if wd, ok := wdOpt.Get(); ok {
		if _, err := QuoteFish(safeDashWorkDir(wd.String())); err != nil {
			return "", err
		}
	}
	for _, kv := range env {
		if _, err := QuoteFish(kv.value); err != nil {
			return "", err
		}
	}
	return buildFishPrefixTrusted(wdOpt, env), nil
}

func buildFishPrefixTrusted(wdOpt algebraic.Option[pathalg.RemotePath], env []envEntry) string {
	var b strings.Builder
	if wd, ok := wdOpt.Get(); ok {
		b.WriteString("cd -- ")
		b.WriteString(quoteFishTrusted(safeDashWorkDir(wd.String())))
		b.WriteString("; or exit $status; ")
	}
	for _, kv := range env {
		b.WriteString("set -gx ")
		b.WriteString(kv.key)
		b.WriteByte(' ')
		b.WriteString(quoteFishTrusted(kv.value))
		b.WriteString("; or exit $status; ")
	}
	return b.String()
}

func (p CommandPlan) fishStdinPayload() string {
	prefix := buildFishPrefixTrusted(p.workDir, p.env)
	if prefix == "" {
		return p.command
	}
	return strings.TrimSuffix(prefix, "; ") + "\n" + p.command
}

func (p CommandPlan) validateFishScriptStdin() error {
	_, err := buildFishPrefix(p.workDir, p.env)
	return err
}

// Reject CR to match QuoteCsh and separate csh prologue lines with '\n' so block statements remain valid.
func (p CommandPlan) renderCshBody() (string, error) {
	body := p.command
	if len(p.argv) > 0 {
		var err error
		if body, err = joinQuoted(p.argv, QuoteCsh); err != nil {
			return "", err
		}
	} else if strings.ContainsRune(body, '\r') {
		return "", fmt.Errorf("%w: csh_command contains forbidden control or unquotable characters", ErrInvalidShellQuote)
	}
	prefix, err := buildCshPrefix(p.workDir, p.env)
	if err != nil {
		return "", err
	}
	return prefix + body, nil
}

func (p CommandPlan) renderCshInterpreter() (string, error) {
	interp := p.profile.Interpreter().String()
	if p.kind == PlanKindScript {
		if len(p.argv) > 0 {
			return "", fmt.Errorf("%w: incompatible launch profile (dialect=%s, interpreter=%s)", ErrUnsupportedExecutionCombination, p.profile.Dialect().String(), interp)
		}
		return interp + " -s", nil
	}
	inner, err := p.renderCshBody()
	if err != nil {
		return "", err
	}
	quoted, err := quoteForUnixDialect(p.profile.Dialect(), inner)
	if err != nil {
		return "", err
	}
	return interp + " -c " + quoted, nil
}

func buildCshPrefix(wdOpt algebraic.Option[pathalg.RemotePath], env []envEntry) (string, error) {
	if wd, ok := wdOpt.Get(); ok {
		if _, err := QuoteCsh(safeCshWorkDir(wd.String())); err != nil {
			return "", err
		}
	}
	for _, kv := range env {
		if _, err := QuoteCsh(kv.value); err != nil {
			return "", err
		}
	}
	return buildCshPrefixTrusted(wdOpt, env), nil
}

// Prefix leading-'-' relative dirs with "./" because 4.4BSD csh built-in cd does not support "--".
func safeCshWorkDir(wdPath string) string {
	if strings.HasPrefix(wdPath, "-") {
		return "./" + wdPath
	}
	return wdPath
}

func buildCshPrefixTrusted(wdOpt algebraic.Option[pathalg.RemotePath], env []envEntry) string {
	var b strings.Builder
	if wd, ok := wdOpt.Get(); ok {
		b.WriteString("cd ")
		b.WriteString(quoteCshTrusted(safeCshWorkDir(wd.String())))
		b.WriteString(" || exit $status\n")
	}
	for _, kv := range env {
		b.WriteString("setenv ")
		b.WriteString(kv.key)
		b.WriteByte(' ')
		b.WriteString(quoteCshTrusted(kv.value))
		b.WriteString(" || exit $status\n")
	}
	return b.String()
}

func (p CommandPlan) cshStdinPayload() string {
	prefix := buildCshPrefixTrusted(p.workDir, p.env)
	if prefix == "" {
		return p.command
	}
	return prefix + p.command
}

func (p CommandPlan) validateCshScriptStdin() error {
	if len(p.argv) > 0 {
		return fmt.Errorf("%w: incompatible launch profile (dialect=%s, interpreter=%s)", ErrUnsupportedExecutionCombination, p.profile.Dialect().String(), p.profile.Interpreter().String())
	}
	if strings.ContainsRune(p.command, '\r') {
		return fmt.Errorf("%w: csh_script contains forbidden control or unquotable characters", ErrInvalidShellQuote)
	}
	_, err := buildCshPrefix(p.workDir, p.env)
	return err
}
