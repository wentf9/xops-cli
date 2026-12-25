package sesspriv

import (
	"context"
	"errors"
	"io"
	"io/fs"
	"slices"
	"testing"
	"time"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/plan"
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
	// Production MakeSessionCanonicalizer binds spillDir and exec-<artifactID>.log in CanonicalPaths only.
	binding, err := security.NewOperationBinding(security.OperationBindingSpec{
		Capability: security.CapabilityExecute,
		Tool:       "session",
		Action:     "exec",
		NodeID:     "win-01",
		CanonicalPaths: []string{
			"/C:/Users/Alice/.cache/xops-mcp",
			"/C:/Users/Alice/.cache/xops-mcp/exec-art1.log",
		},
	})
	if err != nil {
		t.Fatalf("NewOperationBinding: %v", err)
	}

	rfsMatch := &fakeWinSpillRemoteFS{cwd: cwdLower}
	fp, err := writeRemoteSpillFile(ctx, rfsMatch, binding, true, "art1", []byte("payload"))
	if err != nil {
		t.Fatalf("Win32 ASCII case variant should match authorized CanonicalPaths binding, got err=%v", err)
	}
	if fp.String() != "/C:/users/alice/.cache/xops-mcp/exec-art1.log" {
		t.Fatalf("unexpected spill path: %s", fp.String())
	}

	// Drifted artifactID must fail closed BEFORE creating directories or writing files.
	rfsArtDrift := &fakeWinSpillRemoteFS{cwd: cwdLower}
	if _, err := writeRemoteSpillFile(ctx, rfsArtDrift, binding, true, "art2", []byte("payload")); !errors.Is(err, gate.ErrScopeEscalated) {
		t.Fatalf("drifted artifactID expected gate.ErrScopeEscalated, got=%v", err)
	}
	if rfsArtDrift.mkdirCalls != 0 || rfsArtDrift.lastWrite.IsValid() {
		t.Fatalf("unauthorized artifactID must not touch RemoteFS: mkdir=%d lastWrite=%v", rfsArtDrift.mkdirCalls, rfsArtDrift.lastWrite)
	}

	// Binding containing only spillDir (missing exec-<artifactID>.log) must fail closed under strictVerify.
	dirOnlyBind, err := security.NewOperationBinding(security.OperationBindingSpec{
		Capability:     security.CapabilityExecute,
		Tool:           "session",
		Action:         "exec",
		NodeID:         "win-01",
		CanonicalPaths: []string{"/C:/Users/Alice/.cache/xops-mcp"},
	})
	if err != nil {
		t.Fatalf("NewOperationBinding(dirOnly): %v", err)
	}
	rfsDirOnly := &fakeWinSpillRemoteFS{cwd: cwdLower}
	if _, err := writeRemoteSpillFile(ctx, rfsDirOnly, dirOnlyBind, true, "art1", []byte("payload")); !errors.Is(err, gate.ErrScopeEscalated) {
		t.Fatalf("dir-only CanonicalPaths binding expected gate.ErrScopeEscalated, got=%v", err)
	}
	if rfsDirOnly.mkdirCalls != 0 || rfsDirOnly.lastWrite.IsValid() {
		t.Fatalf("dir-only binding must not touch RemoteFS: mkdir=%d lastWrite=%v", rfsDirOnly.mkdirCalls, rfsDirOnly.lastWrite)
	}

	// Empty or unsafe artifactID must fail closed with ErrInvalidRequest before touching RemoteFS.
	for _, badID := range []string{"", "../escape", "bad id"} {
		rfsBad := &fakeWinSpillRemoteFS{cwd: cwdLower}
		if _, err := writeRemoteSpillFile(ctx, rfsBad, binding, true, badID, []byte("payload")); !errors.Is(err, sessplan.ErrInvalidRequest) {
			t.Fatalf("bad artifactID %q expected ErrInvalidRequest, got=%v", badID, err)
		}
		if rfsBad.mkdirCalls != 0 || rfsBad.lastWrite.IsValid() {
			t.Fatalf("bad artifactID %q must not touch RemoteFS: mkdir=%d lastWrite=%v", badID, rfsBad.mkdirCalls, rfsBad.lastWrite)
		}
	}

	// Explicit RecursivePaths authorization for spillDir continues to authorize both dir and child file.
	recBind, err := security.NewOperationBinding(security.OperationBindingSpec{
		Capability:     security.CapabilityExecute,
		Tool:           "session",
		Action:         "exec",
		NodeID:         "win-01",
		RecursivePaths: []string{"/C:/Users/Alice/.cache/xops-mcp"},
	})
	if err != nil {
		t.Fatalf("NewOperationBinding(recBind): %v", err)
	}
	rfsRec := &fakeWinSpillRemoteFS{cwd: cwdLower}
	if _, err := writeRemoteSpillFile(ctx, rfsRec, recBind, true, "art1", []byte("payload")); err != nil {
		t.Fatalf("explicit RecursivePaths binding should authorize spill file, got err=%v", err)
	}

	// Drifted home directory must still fail closed with gate.ErrScopeEscalated.
	cwdDrift, _ := pathalg.ParseRemotePath("/C:/Users/Bob")
	rfsDrift := &fakeWinSpillRemoteFS{cwd: cwdDrift}
	if _, err := writeRemoteSpillFile(ctx, rfsDrift, binding, true, "art1", []byte("payload")); !errors.Is(err, gate.ErrScopeEscalated) {
		t.Fatalf("drifted Win32 home expected gate.ErrScopeEscalated, got=%v", err)
	}

	// Non-ASCII Kelvin 'K' (U+212A) must NOT fold to ASCII 'k'/'K'.
	cwdKelvin, _ := pathalg.ParseRemotePath("/C:/Users/\u212aevin")
	bindK, _ := security.NewOperationBinding(security.OperationBindingSpec{
		Capability: security.CapabilityExecute,
		Tool:       "session",
		Action:     "exec",
		NodeID:     "win-01",
		CanonicalPaths: []string{
			"/C:/Users/kevin/.cache/xops-mcp",
			"/C:/Users/kevin/.cache/xops-mcp/exec-art3.log",
		},
	})
	rfsKelvin := &fakeWinSpillRemoteFS{cwd: cwdKelvin}
	if _, err := writeRemoteSpillFile(ctx, rfsKelvin, bindK, true, "art3", []byte("payload")); !errors.Is(err, gate.ErrScopeEscalated) {
		t.Fatalf("non-ASCII Kelvin path must NOT match ASCII binding, got=%v", err)
	}
}

func TestRemoteSpill_EmptyOrUnsafeArtifactIDFailsClosedAtCanonicalizerAndGate(t *testing.T) {
	ctx := context.Background()
	cwd, err := pathalg.ParseRemotePath("/home/alice")
	if err != nil {
		t.Fatalf("ParseRemotePath: %v", err)
	}
	rfs := &fakeWinSpillRemoteFS{cwd: cwd}
	zeroPlan := algebraic.Zero[plan.SealedConnectionPlan]()
	zeroWD := algebraic.Zero[pathalg.RemotePath]()
	for _, badID := range []string{"", "../evil", "bad/slash", "space id"} {
		if _, _, _, err := probeCanonicalOnRemoteFS(ctx, rfs, zeroWD, false, true, badID); !errors.Is(err, sessplan.ErrInvalidRequest) {
			t.Fatalf("probeCanonicalOnRemoteFS(spill=true, id=%q) expected ErrInvalidRequest, got=%v", badID, err)
		}
		if _, _, _, err := probeSessionCanonicalPaths(ctx, nil, zeroPlan, zeroWD, false, true, badID); !errors.Is(err, sessplan.ErrInvalidRequest) {
			t.Fatalf("probeSessionCanonicalPaths(spill=true, id=%q) expected ErrInvalidRequest, got=%v", badID, err)
		}
		if _, _, err := BuildSessionGateReq(SessionGateInput{SpillEnabled: true, SpillArtifactID: badID}); !errors.Is(err, sessplan.ErrInvalidRequest) {
			t.Fatalf("BuildSessionGateReq(spill=true, id=%q) expected ErrInvalidRequest, got=%v", badID, err)
		}
		if _, err := BuildPrivilegeGateRequest(PrivilegeGateInput{SpillEnabled: true, SpillArtifactID: badID}); !errors.Is(err, sessplan.ErrInvalidRequest) {
			t.Fatalf("BuildPrivilegeGateRequest(spill=true, id=%q) expected ErrInvalidRequest, got=%v", badID, err)
		}
	}
}

func TestMergeSessionCanonicalPaths_SpillUsesExactFilePathsWithoutRecursivePollution(t *testing.T) {
	baseBind, err := security.NewOperationBinding(security.OperationBindingSpec{
		Capability:     security.CapabilityExecute,
		Tool:           "session",
		Action:         "exec",
		NodeID:         "web-01",
		CanonicalPaths: []string{"/srv/work", RemoteSpillLexicalPlaceholder},
		RecursivePaths: []string{"/tmp/user-rec"},
	})
	if err != nil {
		t.Fatalf("NewOperationBinding: %v", err)
	}
	spillDir, err := pathalg.ParseRemotePath("/home/alice/.cache/xops-mcp")
	if err != nil {
		t.Fatalf("ParseRemotePath(dir): %v", err)
	}
	spillFile, err := joinSpillFile(spillDir, "art42")
	if err != nil {
		t.Fatalf("joinSpillFile: %v", err)
	}

	canPaths, recPaths := mergeSessionCanonicalPaths(baseBind, nil, nil, nil, spillDir, spillFile, true)
	if slices.Contains(canPaths, RemoteSpillLexicalPlaceholder) {
		t.Fatalf("lexical placeholder must be stripped from canonical paths: %v", canPaths)
	}
	if !slices.Contains(canPaths, "/home/alice/.cache/xops-mcp") || !slices.Contains(canPaths, "/home/alice/.cache/xops-mcp/exec-art42.log") {
		t.Fatalf("expected spill dir and exact spill file in canonical paths, got=%v", canPaths)
	}
	if !slices.Equal(recPaths, []string{"/tmp/user-rec"}) {
		t.Fatalf("remote spill must not pollute recursive paths, got=%v", recPaths)
	}

	// File-level protected rule targeting the spill log must still match via CanonicalPaths.
	pol, err := gate.NewGuardrailPolicyFromPatterns(security.RiskDangerous, []string{"/home/alice/.cache/xops-mcp/*.log"})
	if err != nil {
		t.Fatalf("NewGuardrailPolicyFromPatterns: %v", err)
	}
	scoped, anyProt, err := pol.MatchScopedPaths(canPaths, recPaths)
	if err != nil || !anyProt {
		t.Fatalf("file-level protected rule on spill log must match: anyProt=%v scoped=%v err=%v", anyProt, scoped, err)
	}
}
