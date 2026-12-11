package termstyle

import "strings"

type EnvSnapshot struct {
	XopsColor     string
	NoColor       string
	ForceColor    string
	CLIColor      string
	CLIColorForce string
	Term          string
	ColorTerm     string
	WTSession     string
	TermProgram   string
}

func (e EnvSnapshot) IsTermDumb() bool {
	return strings.EqualFold(strings.TrimSpace(e.Term), "dumb")
}

type StreamCaps struct {
	IsTTY     bool
	VTEnabled bool
}

type HostCaps struct {
	Env    EnvSnapshot
	Stdout StreamCaps
	Stderr StreamCaps
}

type Policy struct {
	Mode    Mode
	JSONOut bool
	Host    HostCaps
}

func (p Policy) ResolveStdout() Profile {
	return p.ResolveStream(p.Host.Stdout)
}

func (p Policy) ResolveStderr() Profile {
	return p.ResolveStream(p.Host.Stderr)
}

func (p Policy) StdoutStyler() Styler {
	return NewStyler(p.ResolveStdout())
}

func (p Policy) StderrStyler() Styler {
	return NewStyler(p.ResolveStderr())
}

func (p Policy) StylerFor(caps StreamCaps) Styler {
	return NewStyler(p.ResolveStream(caps))
}

func (p Policy) ResolveStream(caps StreamCaps) Profile {
	if p.JSONOut {
		return ProfileNone
	}
	switch p.Mode {
	case ModeNever:
		return ProfileNone
	case ModeAlways:
		return detectForcedTier(p.Host.Env)
	case ModeAuto:
		return resolveStandardAndAuto(p.Host.Env, caps)
	case ModeUnset:
		return resolveFromEnvAndAuto(p.Host.Env, caps)
	default:
		return ProfileNone
	}
}

func resolveFromEnvAndAuto(env EnvSnapshot, caps StreamCaps) Profile {
	if envMode, ok := parseModeKeyword(env.XopsColor); ok {
		switch envMode {
		case ModeNever:
			return ProfileNone
		case ModeAlways:
			return detectForcedTier(env)
		case ModeAuto, ModeUnset:
		default:
			return ProfileNone
		}
	}
	return resolveStandardAndAuto(env, caps)
}

func resolveStandardAndAuto(env EnvSnapshot, caps StreamCaps) Profile {
	if isStandardDisabled(env) {
		return ProfileNone
	}
	if forced, ok := resolveStandardForce(env); ok {
		return forced
	}
	if !caps.IsTTY || !caps.VTEnabled {
		return ProfileNone
	}
	return detectTerminalTier(env)
}

func isStandardDisabled(env EnvSnapshot) bool {
	if strings.TrimSpace(env.NoColor) != "" {
		return true
	}
	if env.IsTermDumb() {
		return true
	}
	return strings.TrimSpace(env.CLIColor) == "0" && !isForceFlagActive(env.CLIColorForce)
}

func resolveStandardForce(env EnvSnapshot) (Profile, bool) {
	if fc := strings.TrimSpace(env.ForceColor); fc != "" && fc != "0" {
		switch fc {
		case "1":
			return ProfileANSI16, true
		case "2":
			return ProfileANSI256, true
		case "3":
			return ProfileTrueColor, true
		default:
			return detectForcedTier(env), true
		}
	}
	if isForceFlagActive(env.CLIColorForce) {
		return detectForcedTier(env), true
	}
	return ProfileNone, false
}

func isForceFlagActive(raw string) bool {
	v := strings.TrimSpace(raw)
	return v != "" && v != "0"
}

func detectForcedTier(env EnvSnapshot) Profile {
	return detectTerminalTier(env)
}

func detectTerminalTier(env EnvSnapshot) Profile {
	if isTrueColorEnv(env) {
		return ProfileTrueColor
	}
	if strings.Contains(strings.ToLower(strings.TrimSpace(env.Term)), "256color") {
		return ProfileANSI256
	}
	return ProfileANSI16
}

func isTrueColorEnv(env EnvSnapshot) bool {
	ct := strings.ToLower(strings.TrimSpace(env.ColorTerm))
	if strings.Contains(ct, "truecolor") || strings.Contains(ct, "24bit") {
		return true
	}
	if strings.TrimSpace(env.WTSession) != "" {
		return true
	}
	if isTrueColorTermProgram(env.TermProgram) {
		return true
	}
	term := strings.ToLower(strings.TrimSpace(env.Term))
	return strings.Contains(term, "truecolor") ||
		strings.Contains(term, "24bit") ||
		strings.Contains(term, "direct")
}

func isTrueColorTermProgram(raw string) bool {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "iterm.app", "wezterm", "ghostty", "vscode", "alacritty", "kitty", "hyper", "rio", "warpterminal":
		return true
	default:
		return false
	}
}
