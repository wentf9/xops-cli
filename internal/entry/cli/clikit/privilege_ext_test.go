package clikit_test

import (
	"errors"
	"strings"
	"testing"
	"time"

	"go.uber.org/goleak"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/cliflag"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/i18n"
)

func parsePrivSlice(args []string, allowSFTPServer bool) (clikit.PrivilegeFlags, error) {
	return parsePrivSliceWith(args, allowSFTPServer, clikit.RawPrivilegeFlags{})
}

func parsePrivSliceWith(args []string, allowSFTPServer bool, pf clikit.RawPrivilegeFlags) (clikit.PrivilegeFlags, error) {
	spec := cliflag.CommandSpec{
		Name:       "priv-test",
		StopPolicy: cliflag.StopAtDash,
		Flags:      cliflag.PrivilegeFlagDefs(allowSFTPServer),
	}
	parsed, err := cliflag.Parse(spec, args)
	if err != nil {
		return clikit.PrivilegeFlags{}, err
	}
	if len(parsed.Positionals) > 0 {
		return clikit.PrivilegeFlags{}, clikit.ErrUsage
	}
	for _, occ := range parsed.Occurrences {
		handled, err := clikit.ApplyPrivilegeOccurrence(occ, &pf, allowSFTPServer)
		if err != nil {
			return clikit.PrivilegeFlags{}, err
		}
		if !handled {
			return clikit.PrivilegeFlags{}, clikit.ErrUsage
		}
	}
	return clikit.FinalizePrivilegeFlags(pf)
}

func TestPrivilegeFlags_UnifiedParseAndProjections(t *testing.T) {
	defer goleak.VerifyNone(t)

	pf, err := parsePrivSlice([]string{
		"--sudo", "--non-interactive", "--sudo-user", "ops",
		"--privilege-password-ref", "offline/sudo-pass",
		"--privilege-timeout", "45s",
		"--sftp-server", "/usr/libexec/openssh/sftp-server",
	}, true)
	if err != nil {
		t.Fatalf("FinalizePrivilegeFlags failed: %v", err)
	}
	if !pf.IsActive() || pf.IsPlainShortcut() {
		t.Fatalf("expected active non-plain privilege flags: %+v", pf)
	}
	assertTransferPrivilegeProjection(t, pf)
	sess := clikit.ToSessionPrivilegeFields(pf)
	if sess.Policy.IsNone() || sess.TargetUser.IsNone() || sess.PasswordRef.IsNone() || sess.Timeout.IsNone() || sess.PromptMode != engine.PrivilegePromptUnset {
		t.Fatalf("unexpected session privilege projection: %+v", sess)
	}

	pfPrompt, err := parsePrivSlice([]string{"--sudo", "--prompt-password"}, false)
	if err != nil {
		t.Fatalf("parse --sudo --prompt-password failed: %v", err)
	}
	if clikit.PromptModeFromBool(true) != engine.PrivilegePromptForce || clikit.PromptModeFromBool(false) != engine.PrivilegePromptUnset {
		t.Fatal("PromptModeFromBool 投影契约失配")
	}
	if got := clikit.ToSessionPrivilegeFields(pfPrompt).PromptMode; got != engine.PrivilegePromptForce {
		t.Fatalf("SessionPrivilegeFields.PromptMode = %v, want PrivilegePromptForce", got)
	}
	if got := clikit.ToTransferPrivilegeOptions(pfPrompt).PromptMode; got != engine.PrivilegePromptForce {
		t.Fatalf("TransferPrivilegeOptions.PromptMode = %v, want PrivilegePromptForce", got)
	}

	assertPrivShortcutAndNoneProjection(t)
}

func assertPrivShortcutAndNoneProjection(t *testing.T) {
	t.Helper()
	pfPriv, err := parsePrivSlice([]string{"--priv", "--non-interactive", "--sftp-server", "/usr/libexec/sftp-server"}, true)
	if err != nil {
		t.Fatalf("parse --priv failed: %v", err)
	}
	if !pfPriv.IsActive() || !pfPriv.UseNodeDefault || pfPriv.IsPlainShortcut() {
		t.Fatalf("expected active UseNodeDefault: %+v", pfPriv)
	}
	xfrPriv := clikit.ToTransferPrivilegeOptions(pfPriv)
	if !xfrPriv.UseNodeDefault || !xfrPriv.IsActive() {
		t.Fatalf("TransferPrivilegeOptions must preserve UseNodeDefault: %+v", xfrPriv)
	}
	sessPriv := clikit.ToSessionPrivilegeFields(pfPriv)
	if !sessPriv.UseNodeDefault {
		t.Fatalf("SessionPrivilegeFields must preserve UseNodeDefault: %+v", sessPriv)
	}
	pfNone, err := parsePrivSlice([]string{"--privilege", "none"}, true)
	if err != nil {
		t.Fatalf("parse --privilege none failed: %v", err)
	}
	xfrNone := clikit.ToTransferPrivilegeOptions(pfNone)
	if xfrNone.IsActive() {
		t.Fatalf("--privilege none must not be active: %+v", xfrNone)
	}
	if pol, ok := xfrNone.Policy.Get(); !ok || pol.Method() != inventory.PrivilegePolicyNone {
		t.Fatalf("ToTransferPrivilegeOptions must preserve explicit Some(PrivilegePolicyNone), got=%+v", xfrNone)
	}
}

func assertTransferPrivilegeProjection(t *testing.T, pf clikit.PrivilegeFlags) {
	t.Helper()
	xfr := clikit.ToTransferPrivilegeOptions(pf)
	if !xfr.IsActive() {
		t.Fatal("TransferPrivilegeOptions must be active")
	}
	if pol, ok := xfr.Policy.Get(); !ok || pol.Method() != inventory.PrivilegePolicySudo || !pol.NonInteractive() {
		t.Fatalf("unexpected transfer policy: ok=%v pol=%v", ok, pol)
	}
	if u, ok := xfr.TargetUser.Get(); !ok || u.String() != "ops" {
		t.Fatalf("unexpected TargetUser: ok=%v u=%s", ok, u)
	}
	if ref, ok := xfr.PasswordRef.Get(); !ok || ref.String() != "offline/sudo-pass" {
		t.Fatalf("unexpected PasswordRef: ok=%v ref=%s", ok, ref)
	}
	if d, ok := xfr.Timeout.Get(); !ok || d.Std() != 45*time.Second {
		t.Fatalf("unexpected Timeout: ok=%v d=%v", ok, d)
	}
	if sp, ok := xfr.SFTPServerPath.Get(); !ok || sp.String() != "/usr/libexec/openssh/sftp-server" {
		t.Fatalf("unexpected SFTPServerPath: ok=%v sp=%s", ok, sp)
	}
	if xfr.PromptMode != engine.PrivilegePromptUnset {
		t.Fatalf("unexpected PromptMode: got=%v want=PrivilegePromptUnset", xfr.PromptMode)
	}
}

func TestPrivilegeFlags_ConflictsAndUnsafeSFTPServerRejected(t *testing.T) {
	defer goleak.VerifyNone(t)

	cases := []struct {
		name            string
		args            []string
		allowSFTPServer bool
	}{
		{"shortcut_conflict", []string{"--sudo", "--doas"}, false},
		{"shortcut_and_privilege", []string{"--sudo", "--privilege", "auto"}, false},
		{"priv_and_shortcut", []string{"--priv", "--sudo"}, false},
		{"priv_and_privilege", []string{"--priv", "--privilege", "sudo"}, false},
		{"ref_and_prompt", []string{"--sudo", "--password-ref", "offline/pw", "--prompt-password"}, false},
		{"prompt_and_noninteractive", []string{"--sudo", "--prompt-password", "--non-interactive"}, false},
		{"sftp_server_disallowed", []string{"--sudo", "--sftp-server", "/usr/libexec/sftp-server"}, false},
		{"sftp_server_without_priv", []string{"--sftp-server", "/usr/libexec/sftp-server"}, true},
		{"sftp_server_relative", []string{"--sudo", "--sftp-server", "relative/sftp-server"}, true},
		{"sftp_server_shell_meta", []string{"--sudo", "--sftp-server", "/usr/bin/sftp;id"}, true},
		{"sftp_server_whitespace", []string{"--sudo", "--sftp-server", "/usr/bin/sftp server"}, true},
		{"privilege_none_with_ref", []string{"--privilege", "none", "--password-ref", "offline/pw"}, false},
		{"privilege_none_with_user", []string{"--privilege", "none", "--privilege-user", "ops"}, false},
		{"privilege_none_with_prompt", []string{"--privilege", "none", "--prompt-password"}, false},
		{"privilege_none_with_timeout", []string{"--privilege", "none", "--privilege-timeout", "15s"}, false},
		{"empty_privilege", []string{"--privilege", ""}, false},
		{"blank_privilege", []string{"--privilege", "   "}, false},
		{"empty_privilege_user", []string{"--sudo", "--privilege-user", ""}, false},
		{"blank_sudo_user", []string{"--sudo", "--sudo-user", "  "}, false},
		{"empty_password_ref", []string{"--sudo", "--privilege-password-ref", ""}, false},
		{"blank_password_ref", []string{"--sudo", "--password-ref", "\t "}, false},
		{"empty_prompt_pattern", []string{"--su", "--privilege-prompt-pattern", ""}, false},
		{"blank_prompt_pattern", []string{"--su", "--privilege-prompt-pattern", "   "}, false},
		{"empty_sftp_server", []string{"--sudo", "--sftp-server", ""}, true},
		{"blank_sftp_server", []string{"--sudo", "--sftp-server", "   "}, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := parsePrivSlice(tc.args, tc.allowSFTPServer); !errors.Is(err, clikit.ErrUsage) {
				t.Fatalf("case %s expected ErrUsage, got %v", tc.name, err)
			}
		})
	}

	for _, occ := range []cliflag.Occurrence{
		{ID: "privilege", RawFlag: "--privilege", Value: ""},
		{ID: "privilege", RawFlag: "--privilege", Value: "   "},
		{ID: "privilege-user", RawFlag: "--privilege-user", Value: ""},
		{ID: "privilege-user", RawFlag: "--privilege-user", Value: " \t "},
		{ID: "privilege-password-ref", RawFlag: "--privilege-password-ref", Value: "  "},
		{ID: "privilege-prompt-pattern", RawFlag: "--privilege-prompt-pattern", Value: "   "},
		{ID: "sftp-server", RawFlag: "--sftp-server", Value: ""},
		{ID: "sftp-server", RawFlag: "--sftp-server", Value: "   "},
	} {
		var pf clikit.RawPrivilegeFlags
		if handled, err := clikit.ApplyPrivilegeOccurrence(occ, &pf, true); !handled || !errors.Is(err, clikit.ErrUsage) {
			t.Fatalf("ApplyPrivilegeOccurrence(%s=%q) expected handled+ErrUsage, got handled=%v err=%v", occ.ID, occ.Value, handled, err)
		}
	}
}

func TestPrivilegeFlags_OrphanModifiersRequireActiveOrExternalMethod(t *testing.T) {
	defer goleak.VerifyNone(t)

	orphans := []struct {
		name string
		args []string
	}{
		{"orphan_privilege_user", []string{"--privilege-user", "root"}},
		{"orphan_sudo_user", []string{"--sudo-user", "ops"}},
		{"orphan_password_ref", []string{"--password-ref", "offline/pw"}},
		{"orphan_privilege_password_ref", []string{"--privilege-password-ref", "offline/pw"}},
		{"orphan_prompt_password", []string{"--prompt-password"}},
		{"orphan_privilege_timeout", []string{"--privilege-timeout", "20s"}},
	}
	for _, tc := range orphans {
		t.Run(tc.name, func(t *testing.T) {
			_, err := parsePrivSlice(tc.args, true)
			if !errors.Is(err, clikit.ErrUsage) || !domi18n.HasErrorID(err, i18n.KeyCLIMissingRequiredFlag) {
				t.Fatalf("case %s expected ErrUsage+KeyCLIMissingRequiredFlag, got %v", tc.name, err)
			}

			extPF := clikit.RawPrivilegeFlags{HasExternalMethod: true}
			if _, fErr := parsePrivSliceWith(tc.args, true, extPF); fErr != nil {
				t.Fatalf("case %s with HasExternalMethod=true should succeed, got %v", tc.name, fErr)
			}
		})
	}
}

func TestRuntime_TTYHooksFailClosed(t *testing.T) {
	defer goleak.VerifyNone(t)

	var nilRT *clikit.Runtime
	if nilRT.IsStdinTTY() || nilRT.IsStderrTTY() {
		t.Fatal("nil runtime must fail closed to false")
	}
	rt := &clikit.Runtime{Stdin: strings.NewReader("")}
	if rt.IsStdinTTY() || rt.IsStderrTTY() {
		t.Fatal("nil TTY hooks must fail closed to false")
	}
	rt.Hooks.StdinIsTTY = func() bool { return true }
	rt.Hooks.StderrIsTTY = func() bool { return true }
	if !rt.IsStdinTTY() || !rt.IsStderrTTY() {
		t.Fatal("injected TTY hooks must return true")
	}
}

func TestPrivilegeFlags_HasAnyInputTracksExplicitFalseFlags(t *testing.T) {
	defer goleak.VerifyNone(t)
	assertExplicitFalseViaOccurrences(t)
	assertExplicitFalseViaCliflagParse(t)

	var deniedPF clikit.RawPrivilegeFlags
	if handled, err := clikit.ApplyPrivilegeOccurrence(
		cliflag.Occurrence{ID: "sftp-server", RawFlag: "--sftp-server", Value: "/bin/sftp"},
		&deniedPF, false,
	); handled || err != nil || deniedPF.HasAnyInput() {
		t.Fatalf("allowSFTPServer=false 不得处理或置位 SawAnyInput: handled=%v err=%v pf=%+v", handled, err, deniedPF)
	}
}

func assertExplicitFalseViaOccurrences(t *testing.T) {
	t.Helper()
	for _, id := range []string{"priv", "sudo", "su", "doas", "privilege-non-interactive", "prompt-password"} {
		var pf clikit.RawPrivilegeFlags
		handled, err := clikit.ApplyPrivilegeOccurrence(cliflag.Occurrence{
			ID: id, RawFlag: "--" + id, BoolVal: false,
		}, &pf, true)
		if !handled || err != nil {
			t.Fatalf("ApplyPrivilegeOccurrence(%s=false): handled=%v err=%v", id, handled, err)
		}
		if !pf.HasAnyInput() || !pf.SawAnyInput || pf.IsActive() {
			t.Fatalf("ApplyPrivilegeOccurrence(%s=false) 期望 HasAnyInput=true IsActive=false，实际=%+v", id, pf)
		}
	}
}

func assertExplicitFalseViaCliflagParse(t *testing.T) {
	t.Helper()
	spec := cliflag.CommandSpec{
		Name:       "priv-test",
		StopPolicy: cliflag.StopAtDash,
		Flags:      cliflag.PrivilegeFlagDefs(true),
	}
	for _, tok := range []string{
		"--priv=false", "--sudo=false", "--su=false", "--doas=false",
		"--non-interactive=false", "--privilege-non-interactive=false", "--prompt-password=false",
	} {
		parsed, err := cliflag.Parse(spec, []string{tok})
		if err != nil || len(parsed.Occurrences) != 1 {
			t.Fatalf("cliflag.Parse(%s): err=%v occ=%+v", tok, err, parsed.Occurrences)
		}
		var pf clikit.RawPrivilegeFlags
		handled, err := clikit.ApplyPrivilegeOccurrence(parsed.Occurrences[0], &pf, true)
		if !handled || err != nil {
			t.Fatalf("ApplyPrivilegeOccurrence(%s): handled=%v err=%v", tok, handled, err)
		}
		if !pf.HasAnyInput() || !pf.SawAnyInput || pf.IsActive() {
			t.Fatalf("ApplyPrivilegeOccurrence(%s) 期望 HasAnyInput=true IsActive=false，实际=%+v", tok, pf)
		}
	}
}
