package ports

import (
	jsonv2 "encoding/json/v2"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
)

func assertOutOfRangeEnum[T interface {
	IsValid() bool
	String() string
	AppendText([]byte) ([]byte, error)
	MarshalText() ([]byte, error)
}](t *testing.T, name string, vals ...T) {
	t.Helper()
	for _, v := range vals {
		if v.IsValid() || v.String() != "invalid" {
			t.Fatalf("%s 越界值须返回 invalid: valid=%v str=%q", name, v.IsValid(), v.String())
		}
		if _, err := v.AppendText(nil); err == nil {
			t.Fatalf("%s 越界值 AppendText 必须失败关闭", name)
		}
		if _, err := v.MarshalText(); err == nil {
			t.Fatalf("%s 越界值 MarshalText 必须失败关闭", name)
		}
		if _, err := jsonv2.Marshal(v); err == nil {
			t.Fatalf("%s 越界值 jsonv2.Marshal 必须失败关闭", name)
		}
	}
}

func TestOutOfRangeEnumsFailClosedWithoutPanic(t *testing.T) {
	assertOutOfRangeEnum(t, "LockMode", LockMode(99), LockMode(255))
	assertOutOfRangeEnum(t, "HostTrustStatus", HostTrustStatus(99), HostTrustStatus(255))
	assertOutOfRangeEnum(t, "ForwardDirection", ForwardDirection(99), ForwardDirection(255))
	assertOutOfRangeEnum(t, "ForwardEndpointKind", ForwardEndpointKind(99), ForwardEndpointKind(255))
	assertOutOfRangeEnum(t, "MuxControlAction", MuxControlAction(99), MuxControlAction(255))
	assertOutOfRangeEnum(t, "RemoteFileType", RemoteFileType(99), RemoteFileType(255))
	assertOutOfRangeEnum(t, "AuditPhase", AuditPhase(99), AuditPhase(255))
	assertOutOfRangeEnum(t, "AuditOutcome", AuditOutcome(99), AuditOutcome(255))
	assertOutOfRangeEnum(t, "VaultState", VaultState(99), VaultState(255))
	assertOutOfRangeEnum(t, "TUNMode", TUNMode(99), TUNMode(255))
	assertOutOfRangeEnum(t, "VaultUnlockMode", VaultUnlockMode(99), VaultUnlockMode(255))
	assertOutOfRangeEnum(t, "PrivilegeMethod", PrivilegeMethod(99), PrivilegeMethod(255))
	assertOutOfRangeEnum(t, "PrivilegeStreamMode", PrivilegeStreamMode(99), PrivilegeStreamMode(255))
	assertOutOfRangeEnum(t, "PrivilegePromptMode", PrivilegePromptMode(99), PrivilegePromptMode(255))
	assertOutOfRangeEnum(t, "ApprovalChannel", ApprovalChannel(99), ApprovalChannel(255))
	assertOutOfRangeEnum(t, "ApprovalDecisionKind", ApprovalDecisionKind(99), ApprovalDecisionKind(255))
	for _, bad := range []ApprovalDecisionKind{ApprovalDecisionKind(99), ApprovalDecisionKind(255)} {
		if bad.IsZero() || bad.Approved() || bad.Canceled() || !bad.Denied() || !bad.Verdict().Denied() {
			t.Fatalf("越界 ApprovalDecisionKind(%d) 须 fail-closed 为拒绝态", bad)
		}
	}
	for _, bad := range []PrivilegePromptMode{PrivilegePromptMode(99), PrivilegePromptMode(255)} {
		if bad.IsZero() || bad.Effective() != PrivilegePromptDeny || bad.BindingString() != "deny" {
			t.Fatalf("越界 PrivilegePromptMode(%d) 须 fail-closed 为 deny: eff=%v bind=%q", bad, bad.Effective(), bad.BindingString())
		}
	}
}

func TestValidateExecStreamsForPlan(t *testing.T) {
	shellCmd, err := execution.NewCommandPlan(execution.CommandPlanSpec{
		Profile: execution.DefaultServerLaunchProfile(),
		Kind:    execution.PlanKindCommand,
		Command: "echo hi",
	})
	if err != nil {
		t.Fatalf("NewCommandPlan(command): %v", err)
	}
	shProf, err := execution.NewLaunchProfile(execution.LaunchProfileSpec{
		Dialect:     algebraic.Some(execution.DialectPOSIX),
		Interpreter: execution.InterpreterSH,
		Login:       execution.LoginModeInherit,
	})
	if err != nil {
		t.Fatalf("NewLaunchProfile(sh): %v", err)
	}
	scriptCmd, err := execution.NewCommandPlan(execution.CommandPlanSpec{
		Profile: shProf,
		Kind:    execution.PlanKindScript,
		Command: "echo hi\n",
	})
	if err != nil {
		t.Fatalf("NewCommandPlan(script): %v", err)
	}
	if err := ValidateExecStreamsForPlan(shellCmd, ExecStreams{Stdin: strings.NewReader("in")}, true); err != nil {
		t.Fatalf("non-script plan must allow stdin/pipe: %v", err)
	}
	if err := ValidateExecStreamsForPlan(scriptCmd, ExecStreams{}, false); err != nil {
		t.Fatalf("script plan without extra stdin must pass: %v", err)
	}
	if err := ValidateExecStreamsForPlan(scriptCmd, ExecStreams{Stdin: strings.NewReader("extra")}, false); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("script plan + streams.Stdin = %v, want ErrInvalidArgument", err)
	}
	if err := ValidateExecStreamsForPlan(scriptCmd, ExecStreams{}, true); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("script plan + stdinPipeTaken = %v, want ErrInvalidArgument", err)
	}
}

func TestForgedX11AndMuxServeOptionsFailClosed(t *testing.T) {
	forgedSpec := X11ForwardSpec{
		trusted: true,
		timeout: algebraic.FromStdDuration(10 * time.Second),
		valid:   true,
	}
	if forgedSpec.IsValid() || forgedSpec.Trusted() || forgedSpec.Timeout().Std() != 0 {
		t.Fatalf("forged trusted X11ForwardSpec with non-zero timeout must fail closed: %+v", forgedSpec)
	}
	forgedMux := MuxServeOptions{
		s: MuxServeOptionsSpec{
			HopCount:          1,
			ForwardX11Enabled: false,
			ForwardX11Trusted: true,
		},
		valid: true,
	}
	if forgedMux.IsValid() || forgedMux.ForwardX11Enabled() || forgedMux.ForwardX11Trusted() {
		t.Fatalf("forged MuxServeOptions with !ForwardX11Enabled && ForwardX11Trusted must fail closed: %+v", forgedMux)
	}
}
