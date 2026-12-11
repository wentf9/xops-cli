package priv

import (
	"errors"
	"testing"
	"unicode/utf8"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/ports"
)

func TestSanitizePreReadyDiag_8BitOSCAndSTStripping(t *testing.T) {
	cases := []struct {
		name     string
		raw      string
		maxBytes int
		want     string
	}{
		{
			name:     "7bit_osc_terminated_by_8bit_st",
			raw:      "\x1b]0;spoofed-title\u009creal diag",
			maxBytes: 128,
			want:     "real diag",
		},
		{
			name:     "8bit_osc_terminated_by_8bit_st_and_bel_and_7bit_st",
			raw:      "\u009d0;title-a\u009cok \u009d2;title-b\x07mid \u009d0;title-c\x1b\\end",
			maxBytes: 128,
			want:     "ok mid end",
		},
		{
			name:     "unterminated_8bit_osc_stripped_to_eof",
			raw:      "before \u009d0;unterminated-secret-title",
			maxBytes: 128,
			want:     "before",
		},
		{
			name:     "strips_tokens_and_csi_and_respects_budget",
			raw:      "\x1b[31m[tok]\x1b[0m \u009b1merr\u009b0m",
			maxBytes: 12,
			want:     "err",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := sanitizePreReadyDiag(tc.raw, []string{"[tok]"}, tc.maxBytes)
			if got != tc.want {
				t.Fatalf("sanitizePreReadyDiag(%q) = %q, want %q", tc.raw, got, tc.want)
			}
			if len(got) > tc.maxBytes || !utf8.ValidString(got) {
				t.Fatalf("净化结果超限或非法 UTF-8: len=%d max=%d out=%q", len(got), tc.maxBytes, got)
			}
		})
	}
}

func TestClassifyPreReadyDiagnostic_RCStartupNoiseAndPrecedence(t *testing.T) {
	t.Run("rc_noise_with_password_required_never_not_found", assertRCNoiseNeverNotFound)
	t.Run("unknown_user_beats_non127_text_not_found", assertUnknownUserBeatsNon127NotFound)
	t.Run("genuine_target_and_wrapper_not_found_still_matched", assertGenuineMissingCommandsMatched)
	t.Run("bare_env_and_non_escalation_paths_not_matched", assertBareEnvAndNonEscalationNotMatched)
}

func assertRCNoiseNeverNotFound(t *testing.T) {
	for _, tc := range []struct {
		name   string
		method ports.PrivilegeMethod
		diag   string
	}{
		{"zshenv_aliases_sudo_req", ports.PrivilegeMethodSudo, "zsh:.: no such file or directory: /home/u/.aliases\nsudo: a password is required\n"},
		{"tcsh_mesg_sudo_req", ports.PrivilegeMethodSudo, "tcsh: mesg: Command not found.\nsudo: a password is required\n"},
		{"csh_bare_mesg_doas_req", ports.PrivilegeMethodDoas, "mesg: Command not found.\ndoas: Authorization required\n"},
		{"sh_zshenv_substring_env", ports.PrivilegeMethodSudo, "sh: /home/u/.zshenv: No such file or directory\nsudo: a password is required\n"},
		{"bash_sudoer_substring", ports.PrivilegeMethodSudo, "bash: /home/sudoer/.bashrc: No such file or directory\nsudo: a password is required\n"},
		{"env_unrelated_tool_with_pwd_req", ports.PrivilegeMethodDoas, "env: 'fortune': No such file or directory\ndoas: Authorization required\n"},
	} {
		got := classifyPreReadyDiagnostic(preReadyDiagInput{
			Method: tc.method, Diag: tc.diag, PreSendDiag: tc.diag, ExitCode: 1, HasExitCode: true,
		})
		if got != nil {
			t.Fatalf("%s 不得归类为非口令硬错误，实际=%v", tc.name, got)
		}
	}
}

func assertUnknownUserBeatsNon127NotFound(t *testing.T) {
	diag := "sh: /bin/sh: not found\nsudo: unknown user: ghost\n"
	got := classifyPreReadyDiagnostic(preReadyDiagInput{
		Method: ports.PrivilegeMethodSudo, Diag: diag, PreSendDiag: diag, ExitCode: 1, HasExitCode: true,
	})
	if !errors.Is(got, ports.ErrInvalidArgument) || !domi18n.HasErrorID(got, domi18n.KeyPrivUnknownUser) {
		t.Fatalf("非 127 退出码下 unknown user 必须优先于文本缺命令匹配，实际=%v", got)
	}
}

func assertGenuineMissingCommandsMatched(t *testing.T) {
	for _, tc := range []struct {
		name   string
		method ports.PrivilegeMethod
		diag   string
	}{
		{"sh_usr_bin_env_missing", ports.PrivilegeMethodSudo, "sh: /usr/bin/env: not found\n"},
		{"sh_rel_bin_env_missing", ports.PrivilegeMethodSudo, "sh: bin/env: not found\n"},
		{"csh_bin_sh_missing", ports.PrivilegeMethodDoas, "tcsh: /bin/sh: Command not found.\n"},
		{"env_doas_missing", ports.PrivilegeMethodDoas, "/usr/bin/env: 'doas': No such file or directory\n"},
		{"env_utf8_single_curly_doas", ports.PrivilegeMethodDoas, "env: \u2018doas\u2019: No such file or directory\n"},
		{"env_utf8_double_curly_sudo", ports.PrivilegeMethodSudo, "/usr/bin/env: \u201csudo\u201d: No such file or directory\n"},
		{"env_utf8_guillemet_su", ports.PrivilegeMethodSu, "env: \u00absu\u00bb: No such file or directory\n"},
		{"abs_usr_bin_env_no_such_file", ports.PrivilegeMethodSudo, "/usr/bin/env: No such file or directory.\n"},
		{"abs_bin_sh_no_such_file", ports.PrivilegeMethodDoas, "/bin/sh: No such file or directory.\n"},
		{"sudo_bin_sh_command_not_found", ports.PrivilegeMethodSudo, "sudo: /bin/sh: command not found\n"},
		{"sudo_rs_usr_bin_env_command_not_found", ports.PrivilegeMethodSudo, "sudo-rs: /usr/bin/env: command not found\n"},
		{"fish_sudo_missing", ports.PrivilegeMethodSudo, "fish: Unknown command: sudo\n"},
	} {
		got := classifyPreReadyDiagnostic(preReadyDiagInput{
			Method: tc.method, Diag: tc.diag, PreSendDiag: tc.diag, ExitCode: 1, HasExitCode: true,
		})
		if !errors.Is(got, ports.ErrNotFound) || !domi18n.HasErrorID(got, domi18n.KeyPrivCommandNotFound) {
			t.Fatalf("%s 期望 ErrNotFound+KeyPrivCommandNotFound，实际=%v", tc.name, got)
		}
	}
}

func assertBareEnvAndNonEscalationNotMatched(t *testing.T) {
	for _, tc := range []struct {
		name   string
		method ports.PrivilegeMethod
		diag   string
	}{
		{"zsh_bare_env_non_match", ports.PrivilegeMethodSudo, "zsh:.: no such file or directory: env\n"},
		{"zsh_bare_env_with_pwd_req", ports.PrivilegeMethodSudo, "zsh:.: no such file or directory: env\nsudo: a password is required\n"},
		{"env_utf8_curly_unrelated", ports.PrivilegeMethodDoas, "env: \u2018fortune\u2019: No such file or directory\n"},
		{"bare_env_no_such_file", ports.PrivilegeMethodSudo, "env: No such file or directory.\n"},
		{"bare_sh_no_such_file", ports.PrivilegeMethodSudo, "sh: No such file or directory.\n"},
		{"sudo_etc_sudoers_no_such_file", ports.PrivilegeMethodSudo, "sudo: /etc/sudoers: No such file or directory\n"},
		{"sudo_sftp_server_command_not_found", ports.PrivilegeMethodSudo, "sudo: /usr/libexec/sftp-server: command not found\n"},
	} {
		got := classifyPreReadyDiagnostic(preReadyDiagInput{
			Method: tc.method, Diag: tc.diag, PreSendDiag: tc.diag, ExitCode: 1, HasExitCode: true,
		})
		if got != nil {
			t.Fatalf("%s 不得误判为缺提权命令，实际=%v", tc.name, got)
		}
	}
}
