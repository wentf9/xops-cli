package sesspriv

import (
	"context"
	"errors"
	"io"
	"io/fs"
	"testing"
	"time"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/usecase/session/internal/sessplan"
	"github.com/wentf9/xops-cli/core/ports"
)

func TestResolvePrivilegePlan_ExplicitConflictsRejectAmbiguousFields(t *testing.T) {
	shProf, err := execution.POSIXLaunchProfile(execution.InterpreterSH, execution.LoginModeDisabled)
	if err != nil {
		t.Fatalf("POSIXLaunchProfile: %v", err)
	}
	cmdPlan, err := execution.NewCommandPlan(execution.CommandPlanSpec{
		Kind: execution.PlanKindCommand, Profile: shProf, Command: "id",
	})
	if err != nil {
		t.Fatalf("NewCommandPlan: %v", err)
	}
	privReq, err := ports.NewPrivilegeRequest(ports.PrivilegeRequestSpec{
		Method: ports.PrivilegeMethodSudo, Command: cmdPlan, NonInteractive: true,
	})
	if err != nil {
		t.Fatalf("NewPrivilegeRequest: %v", err)
	}
	opsUser, err := option.ParseUsername("ops")
	if err != nil {
		t.Fatalf("ParseUsername: %v", err)
	}
	nonePol, err := inventory.NewPrivilegePolicy(inventory.PrivilegePolicySpec{Method: inventory.PrivilegePolicyNone})
	if err != nil {
		t.Fatalf("NewPrivilegePolicy(none): %v", err)
	}

	cases := []struct {
		name string
		in   PrivilegePlanInput
	}{
		{
			name: "explicit_privilege_with_target_user",
			in:   PrivilegePlanInput{Privilege: privReq, TargetUser: algebraic.Some(opsUser)},
		},
		{
			name: "explicit_privilege_with_timeout",
			in:   PrivilegePlanInput{Privilege: privReq, Timeout: algebraic.Some(algebraic.FromStdDuration(5 * time.Second))},
		},
		{
			name: "explicit_privilege_with_policy_none",
			in:   PrivilegePlanInput{Privilege: privReq, Policy: algebraic.Some(nonePol)},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := ResolvePrivilegePlan(tc.in); !errors.Is(err, sessplan.ErrInvalidRequest) {
				t.Fatalf("%s expected ErrInvalidRequest, got=%v", tc.name, err)
			}
		})
	}
}

func TestValidatePolicyPrivilegePreApproval_AutoAndCommandIntent(t *testing.T) {
	// Pre-approval helper must reject PromptPattern on auto and sudo even without a bound CommandPlan.
	if err := validatePolicyPrivilegePreApproval(
		AutoPrivilegeMethodSpec(), algebraic.None[option.Username](), algebraic.None[algebraic.Duration](), false, algebraic.Some("Pass:"),
	); !errors.Is(err, sessplan.ErrInvalidRequest) {
		t.Fatalf("auto + PromptPattern expected ErrInvalidRequest, got=%v", err)
	}
	if err := validatePolicyPrivilegePreApproval(
		ConcretePrivilegeMethodSpec(ports.PrivilegeMethodSudo), algebraic.None[option.Username](), algebraic.None[algebraic.Duration](), false, algebraic.Some("Pass:"),
	); !errors.Is(err, sessplan.ErrInvalidRequest) {
		t.Fatalf("sudo + PromptPattern expected ErrInvalidRequest, got=%v", err)
	}
	if err := validatePolicyPrivilegePreApproval(
		ConcretePrivilegeMethodSpec(ports.PrivilegeMethodSu), algebraic.None[option.Username](), algebraic.None[algebraic.Duration](), false, algebraic.Some("[invalid"),
	); !errors.Is(err, sessplan.ErrInvalidRequest) {
		t.Fatalf("su + invalid regex PromptPattern expected ErrInvalidRequest, got=%v", err)
	}
	// Valid unbound CommandIntent + su Policy + PromptPattern must pass pre-approval validation.
	intent, err := execution.NewCommandIntent(execution.CommandIntentSpec{Kind: execution.PlanKindCommand, Command: "whoami"})
	if err != nil {
		t.Fatalf("NewCommandIntent: %v", err)
	}
	suPol, err := inventory.NewPrivilegePolicy(inventory.PrivilegePolicySpec{
		Method: inventory.PrivilegePolicySu, PromptPattern: algebraic.Some("Passwort:"),
	})
	if err != nil {
		t.Fatalf("NewPrivilegePolicy: %v", err)
	}
	resolved, err := ResolvePrivilegePlan(PrivilegePlanInput{
		Policy: algebraic.Some(suPol), CommandIntent: algebraic.Some(intent), HasShellProbe: true,
	})
	if err != nil || resolved.PromptPattern.OrElse("") != "Passwort:" {
		t.Fatalf("valid unbound CommandIntent + su PromptPattern failed: res=%+v err=%v", resolved, err)
	}
}

type fakeWinSpillRemoteFS struct {
	ports.RemoteFSPort
	cwd        pathalg.RemotePath
	lastWrite  pathalg.RemotePath
	mkdirCalls int
}

func (f *fakeWinSpillRemoteFS) RealPath(_ context.Context, _ pathalg.RemotePath) (pathalg.RemotePath, error) {
	return f.cwd, nil
}
func (f *fakeWinSpillRemoteFS) Lstat(_ context.Context, _ pathalg.RemotePath) (ports.RemoteFileStat, error) {
	return algebraic.Zero[ports.RemoteFileStat](), ports.ErrNotFound
}
func (f *fakeWinSpillRemoteFS) MkdirAll(_ context.Context, _ pathalg.RemotePath, _ fs.FileMode) error {
	f.mkdirCalls++
	return nil
}
func (f *fakeWinSpillRemoteFS) WriteFileAtomic(_ context.Context, p pathalg.RemotePath, _ ports.RemoteWriteSpec, r io.Reader) (ports.RemoteFileStat, error) {
	f.lastWrite = p
	_, err := io.Copy(io.Discard, r)
	return algebraic.Zero[ports.RemoteFileStat](), err
}
func (f *fakeWinSpillRemoteFS) Close() error { return nil }

func TestWriteRemoteSpillFile_WinSFTPCaseInsensitiveBindingMatch(t *testing.T) {
	ctx := context.Background()
	cwdLower, err := pathalg.ParseRemotePath("/C:/users/alice")
	if err != nil {
		t.Fatalf("ParseRemotePath: %v", err)
	}
	binding, err := security.NewOperationBinding(security.OperationBindingSpec{
		Capability:     security.CapabilityExecute,
		Tool:           "session",
		Action:         "exec",
		NodeID:         "win-01",
		CanonicalPaths: []string{"/C:/Users/Alice/.cache/xops-mcp"},
		RecursivePaths: []string{"/C:/Users/Alice/.cache/xops-mcp"},
	})
	if err != nil {
		t.Fatalf("NewOperationBinding: %v", err)
	}

	rfsMatch := &fakeWinSpillRemoteFS{cwd: cwdLower}
	fp, err := writeRemoteSpillFile(ctx, rfsMatch, binding, true, "art1", []byte("payload"))
	if err != nil {
		t.Fatalf("Win32 ASCII case variant should match authorized binding, got err=%v", err)
	}
	if fp.String() != "/C:/users/alice/.cache/xops-mcp/exec-art1.log" {
		t.Fatalf("unexpected spill path: %s", fp.String())
	}

	// Drifted home directory must still fail closed with gate.ErrScopeEscalated.
	cwdDrift, _ := pathalg.ParseRemotePath("/C:/Users/Bob")
	rfsDrift := &fakeWinSpillRemoteFS{cwd: cwdDrift}
	if _, err := writeRemoteSpillFile(ctx, rfsDrift, binding, true, "art2", []byte("payload")); !errors.Is(err, gate.ErrScopeEscalated) {
		t.Fatalf("drifted Win32 home expected gate.ErrScopeEscalated, got=%v", err)
	}

	// Non-ASCII Kelvin 'K' (U+212A) must NOT fold to ASCII 'k'/'K'.
	cwdKelvin, _ := pathalg.ParseRemotePath("/C:/Users/\u212aevin")
	bindK, _ := security.NewOperationBinding(security.OperationBindingSpec{
		Capability:     security.CapabilityExecute,
		Tool:           "session",
		Action:         "exec",
		NodeID:         "win-01",
		CanonicalPaths: []string{"/C:/Users/kevin/.cache/xops-mcp"},
		RecursivePaths: []string{"/C:/Users/kevin/.cache/xops-mcp"},
	})
	rfsKelvin := &fakeWinSpillRemoteFS{cwd: cwdKelvin}
	if _, err := writeRemoteSpillFile(ctx, rfsKelvin, bindK, true, "art3", []byte("payload")); !errors.Is(err, gate.ErrScopeEscalated) {
		t.Fatalf("non-ASCII Kelvin path must NOT match ASCII binding, got=%v", err)
	}
}
