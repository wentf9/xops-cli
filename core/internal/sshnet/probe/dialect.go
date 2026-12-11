package probe

import (
	"path"
	"slices"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/execution"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
)

const (
	// 阶段 1 探针输出前导换行防 rc 横幅粘连；csh 用块级 if ($?shell) 防单行 if 在 unset shell 时提前展开报错。
	stage1ProbePOSIX      = `if :; then printf '\n__XOPS_DIALECT_POSIX__:%s:%s\n' "$(uname -s 2>/dev/null || echo UNAME_FAIL)" "$SHELL"; fi`
	stage1ProbeCmd        = `echo. && echo __XOPS_DIALECT_CMD__:%COMSPEC%`
	stage1ProbePowerShell = `Write-Output ''; ` +
		`Write-Output ('__XOPS_DIALECT_POWERSHELL__:' + $PSVersionTable.PSVersion.ToString()); ` +
		`Write-Output ('__XOPS_PLATFORM__:' + [Environment]::OSVersion.Platform)`
	stage1ProbeFish = `if set -q FISH_VERSION; printf '\n__XOPS_DIALECT_FISH__:%s\n' "$FISH_VERSION"; ` +
		`printf '__XOPS_FISH_OS__:%s\n' (uname -s 2>/dev/null; or echo UNAME_FAIL); ` +
		`printf '__XOPS_FISH_SHELL__:%s\n' "$SHELL"; end`
	stage1ProbeCsh = "echo \"\"\n" +
		"if ($?shell) then\n" +
		"echo \"__XOPS_DIALECT_CSH__:`uname -s || echo UNAME_FAIL`:$shell\"\n" +
		"else\n" +
		"echo \"__XOPS_DIALECT_CSH__:`uname -s || echo UNAME_FAIL`:\"\n" +
		"endif\n"

	// 阶段 2 探针在 csh/tcsh 下经 sh -c（缺 PATH 回退 /bin/sh -c）避 csh foreach 陷阱；PowerShell 首行输出空行防 $PROFILE 吞帧。
	stage2EnumPOSIXBody = `printf "\n"; for i in bash sh zsh fish csh tcsh powershell pwsh cmd; ` +
		`do if command -v "$i" >/dev/null 2>&1; then printf "__XOPS_INTERP__:%s\n" "$i"; fi; done; ` +
		`printf "__XOPS_INTERP_END__\n"`
	stage2EnumPOSIX = `sh -c '` + stage2EnumPOSIXBody + `'`
	stage2EnumFish  = `printf '\n'; for i in bash sh zsh fish csh tcsh powershell pwsh cmd; if command -q $i; printf '__XOPS_INTERP__:%s\n' $i; end; end; printf '__XOPS_INTERP_END__\n'`
	stage2EnumCsh   = `sh -c '` + stage2EnumPOSIXBody + `' || /bin/sh -c '` + stage2EnumPOSIXBody + `'`
	stage2EnumCmd   = `cmd.exe /d /s /c "` +
		`where bash.exe >nul 2>&1 && (echo __XOPS_INTERP__:bash) & ` +
		`where sh.exe >nul 2>&1 && (echo __XOPS_INTERP__:sh) & ` +
		`where zsh.exe >nul 2>&1 && (echo __XOPS_INTERP__:zsh) & ` +
		`where fish.exe >nul 2>&1 && (echo __XOPS_INTERP__:fish) & ` +
		`where csh.exe >nul 2>&1 && (echo __XOPS_INTERP__:csh) & ` +
		`where tcsh.exe >nul 2>&1 && (echo __XOPS_INTERP__:tcsh) & ` +
		`where powershell.exe >nul 2>&1 && (echo __XOPS_INTERP__:powershell) & ` +
		`where pwsh.exe >nul 2>&1 && (echo __XOPS_INTERP__:pwsh) & ` +
		`(echo __XOPS_INTERP__:cmd) & (echo __XOPS_INTERP_END__) & exit /b 0"`
	stage2EnumPowerShell = `& { $previous = $global:PSModuleAutoLoadingPreference; try { ` +
		`[Console]::WriteLine(''); $global:PSModuleAutoLoadingPreference = 'None'; ` +
		`foreach ($i in @('bash','sh','zsh','fish','csh','tcsh','powershell','pwsh','cmd')) { ` +
		`if (Get-Command $i -CommandType Application -ListImported -ErrorAction SilentlyContinue) { ` +
		`[Console]::WriteLine('__XOPS_INTERP__:' + $i) } }; ` +
		`[Console]::WriteLine('__XOPS_INTERP_END__') ` +
		`} finally { $global:PSModuleAutoLoadingPreference = $previous } }`

	framePrefixPOSIX      = "__XOPS_DIALECT_POSIX__:"
	framePrefixFish       = "__XOPS_DIALECT_FISH__:"
	framePrefixFishOS     = "__XOPS_FISH_OS__:"
	framePrefixFishShell  = "__XOPS_FISH_SHELL__:"
	framePrefixCsh        = "__XOPS_DIALECT_CSH__:"
	framePrefixCmd        = "__XOPS_DIALECT_CMD__:"
	framePrefixPowerShell = "__XOPS_DIALECT_POWERSHELL__:"
	framePrefixPlatform   = "__XOPS_PLATFORM__:"
	framePrefixInterp     = "__XOPS_INTERP__:"
	frameInterpEnd        = "__XOPS_INTERP_END__"
)

type stage1ProbeSpec struct {
	dialect execution.LaunchDialect
	command string
}

type stage1Hit struct {
	dialect   execution.LaunchDialect
	osFamily  string
	shellPath string
	rawBanner string
}

func stage1ProbeSequence(preferWindows bool) []stage1ProbeSpec {
	posix := stage1ProbeSpec{dialect: execution.DialectPOSIX, command: stage1ProbePOSIX}
	cmd := stage1ProbeSpec{dialect: execution.DialectCmd, command: stage1ProbeCmd}
	ps := stage1ProbeSpec{dialect: execution.DialectPowerShell, command: stage1ProbePowerShell}
	fish := stage1ProbeSpec{dialect: execution.DialectFish, command: stage1ProbeFish}
	csh := stage1ProbeSpec{dialect: execution.DialectCsh, command: stage1ProbeCsh}
	if preferWindows {
		return []stage1ProbeSpec{cmd, ps, posix, fish, csh}
	}
	return []stage1ProbeSpec{posix, cmd, ps, fish, csh}
}

func stage2EnumCommand(dialect execution.LaunchDialect) (string, error) {
	switch dialect {
	case execution.DialectPOSIX:
		return stage2EnumPOSIX, nil
	case execution.DialectFish:
		return stage2EnumFish, nil
	case execution.DialectCsh:
		return stage2EnumCsh, nil
	case execution.DialectCmd:
		return stage2EnumCmd, nil
	case execution.DialectPowerShell:
		return stage2EnumPowerShell, nil
	default:
		return "", domi18n.EF(ErrProbeFailed, domi18n.KeyProbeStage2DialectUnsup, domi18n.Str("dialect", dialect.String()))
	}
}

func extractSingleFrame(output, prefix string) (string, bool) {
	var frame string
	found := false
	for line := range strings.SplitSeq(output, "\n") {
		line = strings.TrimSuffix(line, "\r")
		val, ok := strings.CutPrefix(line, prefix)
		if !ok {
			continue
		}
		if found || len(val) > maxFrameValueBytes || strings.ContainsAny(val, "\x00\r") {
			return "", false
		}
		frame, found = val, true
	}
	return frame, found
}

func parseStage1Output(dialect execution.LaunchDialect, output string) (stage1Hit, bool) {
	switch dialect {
	case execution.DialectPOSIX:
		return parseUnixColonStage1(output, framePrefixPOSIX, execution.DialectPOSIX, "posix")
	case execution.DialectFish:
		return parseFishStage1(output)
	case execution.DialectCsh:
		return parseUnixColonStage1(output, framePrefixCsh, execution.DialectCsh, "csh")
	case execution.DialectCmd:
		return parseCmdStage1(output)
	case execution.DialectPowerShell:
		return parsePowerShellStage1(output)
	default:
		return stage1Hit{}, false
	}
}

func parseUnixColonStage1(output, prefix string, dialect execution.LaunchDialect, bannerPrefix string) (stage1Hit, bool) {
	frame, ok := extractSingleFrame(output, prefix)
	if !ok {
		return stage1Hit{}, false
	}
	rawOS, shellPath, hasColon := strings.Cut(frame, ":")
	if !hasColon || rawOS == "" || (shellPath != "" && !strings.HasPrefix(shellPath, "/")) {
		return stage1Hit{}, false
	}
	banner := bannerPrefix
	if shellPath != "" {
		banner = bannerPrefix + ":" + shellPath
	}
	return stage1Hit{
		dialect:   dialect,
		osFamily:  normalizeOSFamily(rawOS),
		shellPath: shellPath,
		rawBanner: banner,
	}, true
}

func parseFishStage1(output string) (stage1Hit, bool) {
	ver, verOK := extractSingleFrame(output, framePrefixFish)
	rawOS, osOK := extractSingleFrame(output, framePrefixFishOS)
	shellPath, shellOK := extractSingleFrame(output, framePrefixFishShell)
	if !verOK || !isValidDottedVersion(ver) || !osOK || rawOS == "" || !shellOK {
		return stage1Hit{}, false
	}
	if shellPath != "" && !strings.HasPrefix(shellPath, "/") {
		return stage1Hit{}, false
	}
	return stage1Hit{
		dialect:   execution.DialectFish,
		osFamily:  normalizeOSFamily(rawOS),
		shellPath: shellPath,
		rawBanner: "fish:" + ver,
	}, true
}

func parseCmdStage1(output string) (stage1Hit, bool) {
	frame, ok := extractSingleFrame(output, framePrefixCmd)
	if !ok || len(frame) <= 3 || frame[1] != ':' || (frame[2] != '\\' && frame[2] != '/') {
		return stage1Hit{}, false
	}
	if !strings.HasSuffix(strings.ToLower(frame), "cmd.exe") {
		return stage1Hit{}, false
	}
	return stage1Hit{
		dialect:   execution.DialectCmd,
		osFamily:  "windows",
		shellPath: frame,
		rawBanner: "cmd:" + frame,
	}, true
}

func parsePowerShellStage1(output string) (stage1Hit, bool) {
	ver, ok := extractSingleFrame(output, framePrefixPowerShell)
	if !ok || !isValidDottedVersion(ver) {
		return stage1Hit{}, false
	}
	osFamily := ""
	if plat, found := extractSingleFrame(output, framePrefixPlatform); found {
		osFamily = normalizeOSFamily(plat)
	}
	return stage1Hit{
		dialect:   execution.DialectPowerShell,
		osFamily:  osFamily,
		rawBanner: "powershell:" + ver,
	}, true
}

func isValidDottedVersion(raw string) bool {
	// 兼容 PowerShell 预发布 SemVer 标签（如 7.5.0-preview.3）。
	coreVer, preRel, hasPre := strings.Cut(raw, "-")
	parts := strings.Split(coreVer, ".")
	if len(parts) < 2 || len(parts) > 4 {
		return false
	}
	for _, p := range parts {
		if !isASCIIDigits(p) {
			return false
		}
	}
	if hasPre {
		return isValidPreReleaseTag(preRel)
	}
	return true
}

func isValidPreReleaseTag(tag string) bool {
	if tag == "" || len(tag) > 64 {
		return false
	}
	for seg := range strings.SplitSeq(tag, ".") {
		if !isPreReleaseSegment(seg) {
			return false
		}
	}
	return true
}

func isPreReleaseSegment(seg string) bool {
	if seg == "" {
		return false
	}
	for i := range len(seg) {
		c := seg[i]
		isAlphaNum := (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
		if !isAlphaNum && c != '-' {
			return false
		}
	}
	return true
}

func isASCIIDigits(s string) bool {
	if s == "" || len(s) > 10 {
		return false
	}
	for i := range len(s) {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func parseStage2Interpreters(output string) ([]execution.Interpreter, error) {
	var out []execution.Interpreter
	ended := false
	for line := range strings.SplitSeq(output, "\n") {
		line = strings.TrimSuffix(line, "\r")
		if line == frameInterpEnd {
			if ended {
				return nil, domi18n.EF(ErrProbeFailed, domi18n.KeyProbeFrameInvalid)
			}
			ended = true
			continue
		}
		val, ok := strings.CutPrefix(line, framePrefixInterp)
		if !ok {
			continue
		}
		interp, err := parseAllowedProbeInterpreter(val)
		if ended || err != nil || slices.Contains(out, interp) {
			return nil, domi18n.EF(ErrProbeFailed, domi18n.KeyProbeFrameInvalid)
		}
		out = append(out, interp)
	}
	if !ended {
		return nil, domi18n.EF(ErrProbeFailed, domi18n.KeyProbeFrameInvalid)
	}
	return out, nil
}

func parseAllowedProbeInterpreter(raw string) (execution.Interpreter, error) {
	interp, err := execution.ParseInterpreter(raw)
	if err != nil || interp == execution.InterpreterServer {
		return execution.InterpreterInvalid, ErrProbeFailed
	}
	return interp, nil
}

func selectRecommendedInterpreter(hit stage1Hit, available []execution.Interpreter) (execution.Interpreter, bool) {
	switch hit.dialect {
	case execution.DialectPOSIX, execution.DialectFish, execution.DialectCsh:
		return selectUnixInterpreter(hit, available)
	case execution.DialectCmd:
		return firstAvailableInterpreter(available, execution.InterpreterCmd, execution.InterpreterPowerShell, execution.InterpreterPwsh)
	case execution.DialectPowerShell:
		if hit.osFamily == "windows" {
			return firstAvailableInterpreter(available, execution.InterpreterPowerShell, execution.InterpreterPwsh)
		}
		return firstAvailableInterpreter(available, execution.InterpreterPwsh, execution.InterpreterPowerShell)
	default:
		return execution.InterpreterInvalid, false
	}
}

func selectUnixInterpreter(hit stage1Hit, available []execution.Interpreter) (execution.Interpreter, bool) {
	if pref, ok := preferredUnixInterpreter(hit.dialect, hit.shellPath); ok && slices.Contains(available, pref) {
		return pref, true
	}
	return firstAvailableInterpreter(
		available,
		execution.InterpreterBash,
		execution.InterpreterSH,
		execution.InterpreterZsh,
		execution.InterpreterFish,
		execution.InterpreterTcsh,
		execution.InterpreterCsh,
	)
}

// preferredUnixInterpreter 在阶段 1 确认为 Fish 时优先选 fish，避免继承自父进程的过时 $SHELL 误导。
func preferredUnixInterpreter(dialect execution.LaunchDialect, remoteShellPath string) (execution.Interpreter, bool) {
	if dialect == execution.DialectFish {
		return execution.InterpreterFish, true
	}
	if remoteShellPath != "" {
		if interp, ok := allowlistedUnixShellBase(remoteShellPath); ok {
			return interp, true
		}
	}
	if dialect == execution.DialectCsh {
		return execution.InterpreterCsh, true
	}
	return execution.InterpreterInvalid, false
}

func allowlistedUnixShellBase(remoteShellPath string) (execution.Interpreter, bool) {
	switch path.Base(remoteShellPath) {
	case "bash":
		return execution.InterpreterBash, true
	case "sh", "ash", "dash":
		return execution.InterpreterSH, true
	case "zsh":
		return execution.InterpreterZsh, true
	case "fish":
		return execution.InterpreterFish, true
	case "csh":
		return execution.InterpreterCsh, true
	case "tcsh":
		return execution.InterpreterTcsh, true
	default:
		return execution.InterpreterInvalid, false
	}
}

func firstAvailableInterpreter(available []execution.Interpreter, order ...execution.Interpreter) (execution.Interpreter, bool) {
	for _, cand := range order {
		if slices.Contains(available, cand) {
			return cand, true
		}
	}
	return execution.InterpreterInvalid, false
}

func normalizeOSFamily(raw string) string {
	lower := strings.ToLower(strings.TrimSpace(raw))
	switch {
	case lower == "" || lower == "uname_fail":
		return ""
	case lower == "linux":
		return "linux"
	case lower == "darwin" || lower == "macosx":
		return "darwin"
	case lower == "freebsd":
		return "freebsd"
	case lower == "openbsd":
		return "openbsd"
	case lower == "netbsd":
		return "netbsd"
	case lower == "win32nt" || lower == "windows_nt" || lower == "windows" ||
		strings.HasPrefix(lower, "mingw") || strings.HasPrefix(lower, "msys") || strings.HasPrefix(lower, "cygwin"):
		return "windows"
	case lower == "unix":
		return "unix"
	default:
		return sanitizeOSFamilyToken(lower)
	}
}

func sanitizeOSFamilyToken(lower string) string {
	var b strings.Builder
	for i := range len(lower) {
		c := lower[i]
		if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.' {
			b.WriteByte(c)
		}
	}
	return b.String()
}
