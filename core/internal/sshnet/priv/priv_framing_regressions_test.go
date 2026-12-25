package priv

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/ports"
)

func TestMatchKeywordPrompt_UTF8LengthChangingNoPanicOrDuplicate(t *testing.T) {
	defer goleak.VerifyNone(t)

	// U+023A ('Ⱥ'): 2 bytes (0xC8 0xBA) -> 3 bytes 'ⱥ' (0xE2 0xB1 0xA5) in Go bytes.ToLower; panics on unpatched slice sc.pending[pEnd:].
	expandingA := []byte("\u023apassword:")
	s, e, found, _ := matchKeywordPrompt(expandingA, "password:")
	if !found || s != 2 || e != len(expandingA) {
		t.Fatalf("matchKeywordPrompt(Ⱥpassword:) = (%d,%d,%v), want (2,%d,true)", s, e, found, len(expandingA))
	}
	st0 := newSharedHandshakeState(ports.PrivilegeMethodSu, handshakeTokens{prompt: "p", ready: "[r]"}, 0, nil)
	sc0 := newStreamScanner(st0, &bytes.Buffer{}, true)
	if err := sc0.feed(context.Background(), expandingA); err != nil {
		t.Fatalf("feed(Ⱥpassword:) unexpected error: %v", err)
	}
	if len(st0.promptCh) != 1 || len(sc0.pending) != 0 {
		t.Fatalf("Ⱥpassword: promptCh=%d pending=%q, want 1 and empty", len(st0.promptCh), sc0.pending)
	}

	// U+0130 ('İ'): 2 bytes -> 1 byte ('i') in Go bytes.ToLower; must preserve exact byte offset 2..11.
	dottedI := []byte("\u0130password:")
	s1, e1, found1, _ := matchKeywordPrompt(dottedI, "password:")
	if !found1 || s1 != 2 || e1 != len(dottedI) {
		t.Fatalf("matchKeywordPrompt(İpassword:) = (%d,%d,%v), want (2,%d,true)", s1, e1, found1, len(dottedI))
	}
	st1 := newSharedHandshakeState(ports.PrivilegeMethodSu, handshakeTokens{prompt: "p", ready: "[r]"}, 0, nil)
	sc1 := newStreamScanner(st1, &bytes.Buffer{}, true)
	if err := sc1.feed(context.Background(), dottedI); err != nil {
		t.Fatalf("feed(İpassword:) unexpected error: %v", err)
	}
	if len(st1.promptCh) != 1 || len(sc1.pending) != 0 {
		t.Fatalf("İpassword: promptCh=%d pending=%q, want 1 and empty", len(st1.promptCh), sc1.pending)
	}

	// 5x U+212A ('K'): 15 bytes -> 5 bytes in Go bytes.ToLower; must consume entire "Password: " once.
	kelvin := []byte("\u212a\u212a\u212a\u212a\u212aPassword: ")
	st2 := newSharedHandshakeState(ports.PrivilegeMethodDoas, handshakeTokens{prompt: "p", ready: "[r]"}, 0, nil)
	sc2 := newStreamScanner(st2, &bytes.Buffer{}, true)
	if err := sc2.feed(context.Background(), kelvin); err != nil {
		t.Fatalf("feed(Kx5 Password: ) unexpected error: %v", err)
	}
	if len(st2.promptCh) != 1 || len(sc2.pending) != 0 {
		t.Fatalf("Kx5 Password: must emit exactly 1 prompt and leave empty pending: promptCh=%d pending=%q", len(st2.promptCh), sc2.pending)
	}
}

func TestControlScanner_PendingBoundedUnderNeedMoreNoiseFlood(t *testing.T) {
	defer goleak.VerifyNone(t)
	toks := handshakeTokens{
		prompt: "[xops-priv-prompt-0123456789abcdef0123456789abcdef]",
		ready:  "[xops-priv-ready-0123456789abcdef0123456789abcdef]",
	}
	maxKeep := max(len(toks.ready), len(toks.prompt)) + defaultKeepTailHoldBytes

	for _, tc := range []struct {
		name   string
		method ports.PrivilegeMethod
		tail   byte
	}{
		{"su_partial_p", ports.PrivilegeMethodSu, 'p'},
		{"sudo_partial_bracket", ports.PrivilegeMethodSudo, '['},
	} {
		t.Run(tc.name, func(t *testing.T) {
			st := newSharedHandshakeState(tc.method, toks, 0, nil)
			sc := newStreamScanner(st, &bytes.Buffer{}, true)
			chunk := append(bytes.Repeat([]byte("x"), 1023), tc.tail)
			for i := range 32 {
				if err := sc.feed(context.Background(), chunk); err != nil {
					t.Fatalf("chunk %d: unexpected err: %v", i, err)
				}
				if len(sc.pending) > maxKeep {
					t.Fatalf("chunk %d: sc.pending grew unbounded to %d > keep=%d", i, len(sc.pending), maxKeep)
				}
			}
			// Flooding past 256 KiB without ready must fail closed with noiseOverflow.
			var overflowErr error
			for range 300 {
				if err := sc.feed(context.Background(), chunk); err != nil {
					overflowErr = err
					break
				}
			}
			if !errors.Is(overflowErr, errHandshakeEndedBeforeReady) {
				t.Fatalf("expected errHandshakeEndedBeforeReady on >256KiB noise flood, got %v", overflowErr)
			}
		})
	}
}

func TestSanitizePreReadyDiag_ANSISplitNestedAndSFTPNonce(t *testing.T) {
	const hexNonce = "0123456789abcdef0123456789abcdef"
	const sftpReadyWithNL = "XOPS_PRIV_SFTP_READY:" + hexNonce + "\n"

	cases := []struct {
		name      string
		raw       string
		tokens    []string
		maxBytes  int
		want      string
		forbidSub string
	}{
		{
			name:      "ansi_split_token_must_not_reassemble",
			raw:       "\x1b[31m[to\x1b[0mk]\x1b[0m denied",
			tokens:    []string{"[tok]"},
			maxBytes:  64,
			want:      "denied",
			forbidSub: "[tok]",
		},
		{
			name:      "nested_token_fixed_point_stripped",
			raw:       "[[tok]tok] denied",
			tokens:    []string{"[tok]"},
			maxBytes:  64,
			want:      "denied",
			forbidSub: "[tok]",
		},
		{
			name:      "sftp_crlf_ready_marker_stripped_without_nl",
			raw:       "XOPS_PRIV_SFTP_READY:" + hexNonce + "\r\nsudo: denied",
			tokens:    []string{sftpReadyWithNL, hexNonce},
			maxBytes:  128,
			want:      "sudo: denied",
			forbidSub: hexNonce,
		},
		{
			name:      "sftp_truncated_ready_marker_without_nl_stripped",
			raw:       "XOPS_PRIV_SFTP_READY:" + hexNonce,
			tokens:    []string{sftpReadyWithNL, hexNonce},
			maxBytes:  128,
			want:      "",
			forbidSub: hexNonce,
		},
		{
			name:      "ansi_split_sftp_nonce_stripped",
			raw:       "XOPS_PRIV_SFTP_READY:01234567\x1b[31m89abcdef0123456789abcdef\x1b[0m err",
			tokens:    []string{sftpReadyWithNL, hexNonce},
			maxBytes:  128,
			want:      "err",
			forbidSub: hexNonce,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := sanitizePreReadyDiag(tc.raw, tc.tokens, tc.maxBytes)
			if got != tc.want {
				t.Fatalf("sanitizePreReadyDiag = %q, want %q", got, tc.want)
			}
			if tc.forbidSub != "" && strings.Contains(got, tc.forbidSub) {
				t.Fatalf("sanitized output %q leaked forbidden token %q", got, tc.forbidSub)
			}
		})
	}
}

func TestDiagnosticClassifiers_ANSIColoredLines(t *testing.T) {
	if !isCommandNotFoundDiagnostic(ports.PrivilegeMethodSudo, "\x1b[31mbash\x1b[0m: \x1b[1msudo\x1b[0m: command not found\n") {
		t.Fatal("ANSI-colored bash command not found must be detected")
	}
	if !isCommandNotFoundDiagnostic(ports.PrivilegeMethodSudo, "\x1b[31mfish\x1b[0m: Unknown command: \x1b[1msudo\x1b[0m\n") {
		t.Fatal("ANSI-colored fish unknown command must be detected")
	}
	if !isPermissionPolicyDeniedDiagnostic(ports.PrivilegeMethodDoas, "\x1b[31mdoas\x1b[0m: Operation not permitted\n") {
		t.Fatal("ANSI-colored doas policy denial must be detected")
	}
	if !isPermissionPolicyDeniedDiagnostic(ports.PrivilegeMethodSudo, "\x1b[31mops\x1b[0m is \x1b[1mnot in the\x1b[0m sudoers file.\n") {
		t.Fatal("ANSI-colored sudoers denial must be detected")
	}
	if isPermissionPolicyDeniedDiagnostic(ports.PrivilegeMethodSudo, "\x1b]0;ops is not in the sudoers\x07sudo: a password is required\n") {
		t.Fatal("OSC title spoofing must not trigger permission policy denial")
	}
}

func TestRenderedCommands_NeverContainLiteralSentinels(t *testing.T) {
	assertExecRenderedSentinelsHidden(t)
	assertStreamRenderedSentinelsHidden(t)
}

func assertExecRenderedSentinelsHidden(t *testing.T) {
	t.Helper()
	tokens, err := generateHandshakeTokens(nil)
	if err != nil {
		t.Fatalf("generateHandshakeTokens: %v", err)
	}
	for _, d := range []execution.LaunchDialect{execution.DialectPOSIX, execution.DialectFish, execution.DialectCsh} {
		prof, pErr := execution.NewLaunchProfile(execution.LaunchProfileSpec{
			Dialect:     algebraic.Some(d),
			Interpreter: execution.InterpreterServer,
			Login:       execution.LoginModeInherit,
		})
		if pErr != nil {
			t.Fatalf("NewLaunchProfile(%s): %v", d, pErr)
		}
		cmdPlan, cErr := execution.NewCommandPlan(execution.CommandPlanSpec{
			Kind:    execution.PlanKindCommand,
			Profile: prof,
			Command: "id",
		})
		if cErr != nil {
			t.Fatalf("NewCommandPlan(%s): %v", d, cErr)
		}
		req, rErr := ports.NewPrivilegeRequest(ports.PrivilegeRequestSpec{
			Method:  ports.PrivilegeMethodSudo,
			Command: cmdPlan,
		})
		if rErr != nil {
			t.Fatalf("NewPrivilegeRequest(%s): %v", d, rErr)
		}
		plan, _, _, bErr := buildEscalationPlan(req, tokens)
		if bErr != nil {
			t.Fatalf("buildEscalationPlan(%s): %v", d, bErr)
		}
		rendered, _ := plan.RenderCommand()
		if strings.Contains(rendered, tokens.ready) || strings.Contains(rendered, tokens.prompt) {
			t.Fatalf("buildEscalationPlan(%s) embedded literal sentinel: %s", d, rendered)
		}
		wantSplitPrompt := "sudo -S -p '[xops-priv-prompt-''" + tokens.promptHex + "]'"
		if !strings.Contains(rendered, wantSplitPrompt) {
			t.Fatalf("buildEscalationPlan(%s) must split sudo -p via adjacent quotes %q: %s", d, wantSplitPrompt, rendered)
		}
	}
}

func assertStreamRenderedSentinelsHidden(t *testing.T) {
	t.Helper()
	for _, mode := range []ports.PrivilegeStreamMode{
		ports.PrivilegeStreamModeInteractiveShell,
		ports.PrivilegeStreamModeCommand,
		ports.PrivilegeStreamModeSFTPServer,
	} {
		stoks, sErr := generateStreamTokens(nil, mode)
		if sErr != nil {
			t.Fatalf("generateStreamTokens(%s): %v", mode, sErr)
		}
		spec := ports.PrivilegeStreamRequestSpec{Method: ports.PrivilegeMethodSudo, Mode: mode}
		if mode == ports.PrivilegeStreamModeCommand {
			cmdPlan, _ := execution.NewCommandPlan(execution.CommandPlanSpec{
				Kind:    execution.PlanKindCommand,
				Profile: execution.DefaultServerLaunchProfile(),
				Command: "id",
			})
			spec.Command = algebraic.Some(cmdPlan)
		}
		assertSingleStreamSentinelHidden(t, mode.String(), spec, stoks)
		if mode == ports.PrivilegeStreamModeSFTPServer {
			expPath, _ := pathalg.ParseRemotePath("/opt/custom/sftp-server")
			spec.SFTPServerPath = algebraic.Some(expPath)
			assertSingleStreamSentinelHidden(t, "sftp_explicit_path", spec, stoks)
		}
	}
}

func assertSingleStreamSentinelHidden(t *testing.T, label string, sp ports.PrivilegeStreamRequestSpec, stoks streamTokens) {
	t.Helper()
	req, rErr := ports.NewPrivilegeStreamRequest(sp)
	if rErr != nil {
		t.Fatalf("NewPrivilegeStreamRequest(%s): %v", label, rErr)
	}
	plan, bErr := buildStreamEscalationPlan(req, stoks)
	if bErr != nil {
		t.Fatalf("buildStreamEscalationPlan(%s): %v", label, bErr)
	}
	rendered, _ := plan.RenderCommand()
	readyCore := strings.TrimRight(stoks.readyMarker, "\r\n")
	if strings.Contains(rendered, readyCore) {
		t.Fatalf("%s must not embed literal ready token %q: %s", label, readyCore, rendered)
	}
	if stoks.notFoundMarker != "" && strings.Contains(rendered, stoks.notFoundMarker) {
		t.Fatalf("%s must not embed literal notFound token %q: %s", label, stoks.notFoundMarker, rendered)
	}
	if strings.Contains(rendered, stoks.prompt) {
		t.Fatalf("%s must not embed literal prompt token %q: %s", label, stoks.prompt, rendered)
	}
}
