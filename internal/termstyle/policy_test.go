package termstyle

import "testing"

func TestPolicyZeroValueFailClosed(t *testing.T) {
	var p Policy
	if got := p.ResolveStdout(); got != ProfileNone {
		t.Fatalf("zero Policy.ResolveStdout() = %v, want ProfileNone", got)
	}
	if got := p.ResolveStderr(); got != ProfileNone {
		t.Fatalf("zero Policy.ResolveStderr() = %v, want ProfileNone", got)
	}
	if got := p.ResolveStream(StreamCaps{}); got != ProfileNone {
		t.Fatalf("zero Policy.ResolveStream({}) = %v, want ProfileNone", got)
	}
	if p.StdoutStyler().Enabled() || p.StderrStyler().Enabled() || p.StylerFor(StreamCaps{}).Enabled() {
		t.Fatal("zero Policy must always return disabled Stylers")
	}
}

func TestPolicyPrecedenceP0AndP1(t *testing.T) {
	tty := StreamCaps{IsTTY: true, VTEnabled: true}
	pipe := StreamCaps{}
	cases := []struct {
		name   string
		policy Policy
		caps   StreamCaps
		want   Profile
	}{
		{
			name: "P0_JSONOut_overrides_ModeAlways_and_forces",
			policy: Policy{
				Mode:    ModeAlways,
				JSONOut: true,
				Host: HostCaps{
					Env: EnvSnapshot{
						XopsColor:     "always",
						ForceColor:    "3",
						CLIColorForce: "1",
						ColorTerm:     "truecolor",
					},
				},
			},
			caps: tty,
			want: ProfileNone,
		},
		{
			name: "P1_ModeNever_overrides_FORCE_COLOR_and_CLICOLOR_FORCE",
			policy: Policy{
				Mode: ModeNever,
				Host: HostCaps{
					Env: EnvSnapshot{
						XopsColor:     "always",
						ForceColor:    "3",
						CLIColorForce: "1",
						ColorTerm:     "truecolor",
					},
				},
			},
			caps: tty,
			want: ProfileNone,
		},
		{
			name: "P1_ModeAlways_overrides_NO_COLOR_dumb_and_nonTTY",
			policy: Policy{
				Mode: ModeAlways,
				Host: HostCaps{
					Env: EnvSnapshot{
						NoColor:  "1",
						Term:     "dumb",
						CLIColor: "0",
					},
				},
			},
			caps: pipe,
			want: ProfileANSI16,
		},
		{
			name: "P1_ModeAlways_upgrades_tier_from_env",
			policy: Policy{
				Mode: ModeAlways,
				Host: HostCaps{
					Env: EnvSnapshot{NoColor: "1", ColorTerm: "truecolor"},
				},
			},
			caps: pipe,
			want: ProfileTrueColor,
		},
		{
			name: "P1_ModeAuto_overrides_XOPS_COLOR_always_on_pipe",
			policy: Policy{
				Mode: ModeAuto,
				Host: HostCaps{
					Env: EnvSnapshot{XopsColor: "always"},
				},
			},
			caps: pipe,
			want: ProfileNone,
		},
		{
			name: "P1_ModeAuto_overrides_XOPS_COLOR_never_on_TTY",
			policy: Policy{
				Mode: ModeAuto,
				Host: HostCaps{
					Env: EnvSnapshot{XopsColor: "never", Term: "xterm-256color"},
				},
			},
			caps: tty,
			want: ProfileANSI256,
		},
		{
			name: "P1_invalid_Mode_fails_closed",
			policy: Policy{
				Mode: Mode(99),
				Host: HostCaps{
					Env: EnvSnapshot{ForceColor: "3", ColorTerm: "truecolor"},
				},
			},
			caps: tty,
			want: ProfileNone,
		},
	}
	runPolicyCases(t, cases)
}

func TestPolicyPrecedenceP2ToP5(t *testing.T) {
	tty := StreamCaps{IsTTY: true, VTEnabled: true}
	pipe := StreamCaps{}
	cases := []struct {
		name   string
		policy Policy
		caps   StreamCaps
		want   Profile
	}{
		{
			name:   "P2_XOPS_COLOR_never_overrides_FORCE_COLOR",
			policy: Policy{Host: HostCaps{Env: EnvSnapshot{XopsColor: " NEVER ", ForceColor: "3"}}},
			caps:   tty,
			want:   ProfileNone,
		},
		{
			name:   "P2_XOPS_COLOR_always_overrides_NO_COLOR_and_pipe",
			policy: Policy{Host: HostCaps{Env: EnvSnapshot{XopsColor: "Always", NoColor: "1", Term: "xterm-256color"}}},
			caps:   pipe,
			want:   ProfileANSI256,
		},
		{
			name:   "P2_XOPS_COLOR_auto_and_invalid_fall_through_to_P3_P5",
			policy: Policy{Host: HostCaps{Env: EnvSnapshot{XopsColor: "bogus"}}},
			caps:   tty,
			want:   ProfileANSI16,
		},
		{
			name:   "P2_XOPS_COLOR_invalid_falls_through_to_P3_NO_COLOR",
			policy: Policy{Host: HostCaps{Env: EnvSnapshot{XopsColor: "bogus", NoColor: "1"}}},
			caps:   tty,
			want:   ProfileNone,
		},
		{
			name:   "P2_XOPS_COLOR_auto_respects_NO_COLOR",
			policy: Policy{Host: HostCaps{Env: EnvSnapshot{XopsColor: "auto", NoColor: "1"}}},
			caps:   tty,
			want:   ProfileNone,
		},
		{
			name:   "P3_NO_COLOR_empty_does_not_disable",
			policy: Policy{Host: HostCaps{Env: EnvSnapshot{NoColor: ""}}},
			caps:   tty,
			want:   ProfileANSI16,
		},
		{
			name:   "P3_NO_COLOR_whitespace_does_not_disable",
			policy: Policy{Host: HostCaps{Env: EnvSnapshot{NoColor: "   "}}},
			caps:   tty,
			want:   ProfileANSI16,
		},
		{
			name:   "P3_NO_COLOR_nonempty_beats_FORCE_COLOR_and_CLICOLOR_FORCE",
			policy: Policy{Host: HostCaps{Env: EnvSnapshot{NoColor: "1", ForceColor: "3", CLIColorForce: "1"}}},
			caps:   tty,
			want:   ProfileNone,
		},
		{
			name:   "P3_NO_COLOR_zero_char_still_disables_per_spec",
			policy: Policy{Host: HostCaps{Env: EnvSnapshot{NoColor: "0"}}},
			caps:   tty,
			want:   ProfileNone,
		},
		{
			name:   "P3_TERM_dumb_case_insensitive_beats_FORCE_COLOR",
			policy: Policy{Host: HostCaps{Env: EnvSnapshot{Term: " DUMB ", ForceColor: "2", CLIColorForce: "1"}}},
			caps:   tty,
			want:   ProfileNone,
		},
		{
			name:   "P3_CLICOLOR_0_without_CLICOLOR_FORCE_disables",
			policy: Policy{Host: HostCaps{Env: EnvSnapshot{CLIColor: "0", CLIColorForce: "0"}}},
			caps:   tty,
			want:   ProfileNone,
		},
		{
			name:   "P3_CLICOLOR_0_beats_FORCE_COLOR_when_CLICOLOR_FORCE_empty",
			policy: Policy{Host: HostCaps{Env: EnvSnapshot{CLIColor: "0", ForceColor: "1", CLIColorForce: ""}}},
			caps:   tty,
			want:   ProfileNone,
		},
		{
			name:   "P3_CLICOLOR_0_overridden_by_CLICOLOR_FORCE_nonZero",
			policy: Policy{Host: HostCaps{Env: EnvSnapshot{CLIColor: "0", CLIColorForce: "1"}}},
			caps:   pipe,
			want:   ProfileANSI16,
		},
		{
			name:   "P3_NO_COLOR_still_beats_CLICOLOR_0_with_CLICOLOR_FORCE",
			policy: Policy{Host: HostCaps{Env: EnvSnapshot{NoColor: "1", CLIColor: "0", CLIColorForce: "1"}}},
			caps:   tty,
			want:   ProfileNone,
		},
		{
			name:   "P4_FORCE_COLOR_0_does_not_force_on_pipe",
			policy: Policy{Host: HostCaps{Env: EnvSnapshot{ForceColor: "0"}}},
			caps:   pipe,
			want:   ProfileNone,
		},
		{
			name:   "P4_FORCE_COLOR_0_does_not_disable_on_TTY",
			policy: Policy{Host: HostCaps{Env: EnvSnapshot{ForceColor: "0"}}},
			caps:   tty,
			want:   ProfileANSI16,
		},
		{
			name:   "P4_FORCE_COLOR_1_pins_ANSI16",
			policy: Policy{Host: HostCaps{Env: EnvSnapshot{ForceColor: "1", ColorTerm: "truecolor"}}},
			caps:   pipe,
			want:   ProfileANSI16,
		},
		{
			name:   "P4_FORCE_COLOR_2_pins_ANSI256",
			policy: Policy{Host: HostCaps{Env: EnvSnapshot{ForceColor: "2", ColorTerm: "truecolor"}}},
			caps:   pipe,
			want:   ProfileANSI256,
		},
		{
			name:   "P4_FORCE_COLOR_3_pins_TrueColor",
			policy: Policy{Host: HostCaps{Env: EnvSnapshot{ForceColor: "3"}}},
			caps:   pipe,
			want:   ProfileTrueColor,
		},
		{
			name:   "P4_FORCE_COLOR_true_detects_forced_tier",
			policy: Policy{Host: HostCaps{Env: EnvSnapshot{ForceColor: "true", Term: "xterm-256color"}}},
			caps:   pipe,
			want:   ProfileANSI256,
		},
		{
			name:   "P4_CLICOLOR_FORCE_0_does_not_force",
			policy: Policy{Host: HostCaps{Env: EnvSnapshot{CLIColorForce: "0"}}},
			caps:   pipe,
			want:   ProfileNone,
		},
		{
			name:   "P4_CLICOLOR_FORCE_1_forces_tier_on_pipe",
			policy: Policy{Host: HostCaps{Env: EnvSnapshot{ForceColor: "0", CLIColorForce: "1", ColorTerm: "24bit"}}},
			caps:   pipe,
			want:   ProfileTrueColor,
		},
		{
			name:   "P5_TTY_without_VT_fails_closed",
			policy: Policy{Host: HostCaps{Env: EnvSnapshot{ColorTerm: "truecolor"}}},
			caps:   StreamCaps{IsTTY: true, VTEnabled: false},
			want:   ProfileNone,
		},
		{
			name:   "P5_VT_without_TTY_fails_closed",
			policy: Policy{Host: HostCaps{Env: EnvSnapshot{ColorTerm: "truecolor"}}},
			caps:   StreamCaps{IsTTY: false, VTEnabled: true},
			want:   ProfileNone,
		},
		{
			name:   "P5_TTY_with_VT_plain_env_defaults_ANSI16",
			policy: Policy{},
			caps:   tty,
			want:   ProfileANSI16,
		},
	}
	runPolicyCases(t, cases)
}

func TestPolicyTerminalTierDetection(t *testing.T) {
	tty := StreamCaps{IsTTY: true, VTEnabled: true}
	cases := []struct {
		name string
		env  EnvSnapshot
		want Profile
	}{
		{name: "COLORTERM_truecolor", env: EnvSnapshot{ColorTerm: "truecolor"}, want: ProfileTrueColor},
		{name: "COLORTERM_24bit_upper", env: EnvSnapshot{ColorTerm: "24BIT"}, want: ProfileTrueColor},
		{name: "WT_SESSION", env: EnvSnapshot{WTSession: "00000000-0000-0000-0000-000000000001"}, want: ProfileTrueColor},
		{name: "TERM_PROGRAM_iterm", env: EnvSnapshot{TermProgram: "iTerm.app"}, want: ProfileTrueColor},
		{name: "TERM_PROGRAM_wezterm", env: EnvSnapshot{TermProgram: "WezTerm"}, want: ProfileTrueColor},
		{name: "TERM_PROGRAM_ghostty", env: EnvSnapshot{TermProgram: "ghostty"}, want: ProfileTrueColor},
		{name: "TERM_PROGRAM_vscode", env: EnvSnapshot{TermProgram: "vscode"}, want: ProfileTrueColor},
		{name: "TERM_PROGRAM_alacritty", env: EnvSnapshot{TermProgram: "Alacritty"}, want: ProfileTrueColor},
		{name: "TERM_PROGRAM_kitty", env: EnvSnapshot{TermProgram: "kitty"}, want: ProfileTrueColor},
		{name: "TERM_PROGRAM_hyper", env: EnvSnapshot{TermProgram: "Hyper"}, want: ProfileTrueColor},
		{name: "TERM_PROGRAM_rio", env: EnvSnapshot{TermProgram: "rio"}, want: ProfileTrueColor},
		{name: "TERM_PROGRAM_warp", env: EnvSnapshot{TermProgram: "WarpTerminal"}, want: ProfileTrueColor},
		{name: "TERM_truecolor", env: EnvSnapshot{Term: "xterm-truecolor"}, want: ProfileTrueColor},
		{name: "TERM_24bit", env: EnvSnapshot{Term: "screen-24bit"}, want: ProfileTrueColor},
		{name: "TERM_direct", env: EnvSnapshot{Term: "xterm-direct"}, want: ProfileTrueColor},
		{name: "TERM_256color", env: EnvSnapshot{Term: "xterm-256color"}, want: ProfileANSI256},
		{name: "TERM_256color_upper", env: EnvSnapshot{Term: "TMUX-256COLOR"}, want: ProfileANSI256},
		{name: "TERM_xterm_basic", env: EnvSnapshot{Term: "xterm", TermProgram: "Apple_Terminal"}, want: ProfileANSI16},
		{name: "empty_env", env: EnvSnapshot{}, want: ProfileANSI16},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := Policy{Host: HostCaps{Env: tc.env}}
			if got := p.ResolveStream(tty); got != tc.want {
				t.Errorf("ResolveStream(tty) = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestPolicyIndependentStreams(t *testing.T) {
	p := Policy{
		Host: HostCaps{
			Env:    EnvSnapshot{Term: "xterm-256color"},
			Stdout: StreamCaps{IsTTY: false, VTEnabled: false},
			Stderr: StreamCaps{IsTTY: true, VTEnabled: true},
		},
	}
	if got := p.ResolveStdout(); got != ProfileNone {
		t.Errorf("ResolveStdout() = %v, want ProfileNone", got)
	}
	if got := p.ResolveStderr(); got != ProfileANSI256 {
		t.Errorf("ResolveStderr() = %v, want ProfileANSI256", got)
	}
	if p.StdoutStyler().Enabled() {
		t.Error("StdoutStyler() should be disabled when stdout is piped")
	}
	if !p.StderrStyler().Enabled() || p.StderrStyler().Profile() != ProfileANSI256 {
		t.Errorf("StderrStyler() = (%v, %v), want (true, ProfileANSI256)", p.StderrStyler().Enabled(), p.StderrStyler().Profile())
	}

	custom := StreamCaps{IsTTY: true, VTEnabled: true}
	if st := p.StylerFor(custom); !st.Enabled() || st.Profile() != ProfileANSI256 {
		t.Errorf("StylerFor(custom) = (%v, %v), want (true, ProfileANSI256)", st.Enabled(), st.Profile())
	}

	rev := Policy{
		Host: HostCaps{
			Env:    EnvSnapshot{ColorTerm: "truecolor"},
			Stdout: StreamCaps{IsTTY: true, VTEnabled: true},
			Stderr: StreamCaps{IsTTY: false, VTEnabled: false},
		},
	}
	if got := rev.ResolveStdout(); got != ProfileTrueColor {
		t.Errorf("rev.ResolveStdout() = %v, want ProfileTrueColor", got)
	}
	if got := rev.ResolveStderr(); got != ProfileNone {
		t.Errorf("rev.ResolveStderr() = %v, want ProfileNone", got)
	}
}

func TestEnvSnapshotIsTermDumb(t *testing.T) {
	cases := []struct {
		term string
		want bool
	}{
		{term: "dumb", want: true},
		{term: "DUMB", want: true},
		{term: "  Dumb\t", want: true},
		{term: "", want: false},
		{term: "xterm", want: false},
		{term: "dumb-color", want: false},
	}
	for _, tc := range cases {
		env := EnvSnapshot{Term: tc.term}
		if got := env.IsTermDumb(); got != tc.want {
			t.Errorf("EnvSnapshot{Term: %q}.IsTermDumb() = %v, want %v", tc.term, got, tc.want)
		}
	}
}

func runPolicyCases(t *testing.T, cases []struct {
	name   string
	policy Policy
	caps   StreamCaps
	want   Profile
}) {
	t.Helper()
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.policy.ResolveStream(tc.caps); got != tc.want {
				t.Errorf("ResolveStream() = %v, want %v", got, tc.want)
			}
		})
	}
}
