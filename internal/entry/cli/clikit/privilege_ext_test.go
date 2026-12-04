package clikit_test

import (
	"errors"
	"strings"
	"testing"
	"time"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
)

func parsePrivSlice(args []string, allowSFTPServer bool) (clikit.PrivilegeFlags, error) {
	var pf clikit.PrivilegeFlags
	cur := clikit.NewFlagCursor(args)
	for cur.HasNext() {
		tok := cur.Next()
		name, inlineVal, hasEq := clikit.SplitLongFlag(tok)
		handled, err := clikit.ParsePrivilegeLongFlag(cur, name, inlineVal, hasEq, &pf, allowSFTPServer)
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

	// 验证 --prompt-password 投影为 engine.PrivilegePromptForce，未设置时投影为 engine.PrivilegePromptUnset。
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
		{"ref_and_prompt", []string{"--sudo", "--password-ref", "offline/pw", "--prompt-password"}, false},
		{"prompt_and_noninteractive", []string{"--sudo", "--prompt-password", "--non-interactive"}, false},
		{"sftp_server_disallowed", []string{"--sudo", "--sftp-server", "/usr/libexec/sftp-server"}, false},
		{"sftp_server_without_priv", []string{"--sftp-server", "/usr/libexec/sftp-server"}, true},
		{"sftp_server_relative", []string{"--sudo", "--sftp-server", "relative/sftp-server"}, true},
		{"sftp_server_shell_meta", []string{"--sudo", "--sftp-server", "/usr/bin/sftp;id"}, true},
		{"sftp_server_whitespace", []string{"--sudo", "--sftp-server", "/usr/bin/sftp server"}, true},
		{"privilege_none_with_ref", []string{"--privilege", "none", "--password-ref", "offline/pw"}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := parsePrivSlice(tc.args, tc.allowSFTPServer); !errors.Is(err, clikit.ErrUsage) {
				t.Fatalf("case %s expected ErrUsage, got %v", tc.name, err)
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
