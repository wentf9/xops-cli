package execution

import (
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
)

// renderFishBody 在 Fish 语法层渲染工作目录切换、导出环境变量与命令/参数载荷。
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

// renderFishInterpreter 在 Unix 外层启动方言上渲染显式 fish 解释器命令行：
//   - PlanKindCommand：fish [-l] -c <outerQuote(fishBody)>；
//   - PlanKindScript（无参）：fish [-l]（从 stdin 读取脚本）；
//   - PlanKindScript（带参）：fish [-l] -c <outerQuote("source - <fishQuote(arg)...>")>。
func (p CommandPlan) renderFishInterpreter() (string, error) {
	loginFlag := pickIf(p.profile.LoginMode() == LoginModeLogin, " -l", "")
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

// buildFishPrefix 发射失败即退出的 Fish 前言（cd 与 set -gx 任一失败立即 exit $status）。
func buildFishPrefix(wdOpt algebraic.Option[pathalg.RemotePath], env []envEntry) (string, error) {
	if wd, ok := wdOpt.Get(); ok {
		if _, err := QuoteFish(wd.String()); err != nil {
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
		b.WriteString(quoteFishTrusted(wd.String()))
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

// renderCshBody 在 C-shell（csh/tcsh）语法层渲染工作目录切换、setenv 环境变量与命令/参数载荷。
// 拒绝 CR（\r）以维持与 QuoteCsh 相同的失败关闭安全边界，并使用换行分隔前言以兼容块语句。
func (p CommandPlan) renderCshBody() (string, error) {
	body := p.command
	if len(p.argv) > 0 {
		var err error
		if body, err = joinQuoted(p.argv, QuoteCsh); err != nil {
			return "", err
		}
	} else if strings.ContainsRune(body, '\r') {
		return "", domi18n.EF(ErrInvalidShellQuote, domi18n.KeyExecutionQuoteForbiddenChar, domi18n.Str("field", "csh_command"))
	}
	prefix, err := buildCshPrefix(p.workDir, p.env)
	if err != nil {
		return "", err
	}
	return prefix + body, nil
}

// renderCshInterpreter 在 Unix 外层启动方言上渲染显式 csh/tcsh 命令行：
//   - PlanKindCommand：<csh|tcsh> -c <outerQuote(cshBody)>；
//   - PlanKindScript（仅零参数）：<csh|tcsh> -s；携带非空 Argv 严格失败关闭。
func (p CommandPlan) renderCshInterpreter() (string, error) {
	interp := p.profile.Interpreter().String()
	if p.kind == PlanKindScript {
		if len(p.argv) > 0 {
			return "", domi18n.EF(ErrUnsupportedExecutionCombination, domi18n.KeyExecutionProfileMismatch, domi18n.Str("dialect", p.profile.Dialect().String()), domi18n.Str("interpreter", interp))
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

// buildCshPrefix 发射失败即退出的 C-shell 前言（cd 与 setenv 任一失败立即 exit $status，并以换行收尾）。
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

// safeCshWorkDir 规避经典 4.4BSD csh 内置 cd 不支持 "--" 选项终止符的限制：
// 对前导 "-" 的相对工作目录补齐 "./" 前缀，防止被误解为选项（绝对路径以 "/" 开头天然安全）。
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
		return domi18n.EF(ErrUnsupportedExecutionCombination, domi18n.KeyExecutionProfileMismatch, domi18n.Str("dialect", p.profile.Dialect().String()), domi18n.Str("interpreter", p.profile.Interpreter().String()))
	}
	_, err := buildCshPrefix(p.workDir, p.env)
	return err
}
