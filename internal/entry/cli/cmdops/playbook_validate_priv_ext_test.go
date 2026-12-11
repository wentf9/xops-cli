package cmdops_test

import (
	"context"
	"testing"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/entry/cli/cmdops"
)

func TestRunPlaybook_ValidateRejectsPrivilegeFlags(t *testing.T) {
	defer goleak.VerifyNone(t)

	yamlDoc := "version: 2\nid: pb-val\nname: pb\non_error: fail_fast\ntarget:\n  all: true\nsteps:\n  - id: s1\n    name: s1\n    action:\n      kind: shell\n      command: id\n"
	for _, args := range [][]string{
		{"validate", "--stdin", "--sudo"},
		{"validate", "--stdin", "--sudo=false"},
		{"validate", "--stdin", "--su=false"},
		{"validate", "--stdin", "--doas=false"},
		{"validate", "--stdin", "--priv"},
		{"validate", "--stdin", "--priv=false"},
		{"validate", "--stdin", "--privilege", "sudo"},
		{"validate", "--stdin", "--privilege-user", "ops"},
		{"validate", "--stdin", "--password-ref", "offline/pw"},
		{"validate", "--stdin", "--prompt-password"},
		{"validate", "--stdin", "--prompt-password=false"},
		{"validate", "--stdin", "--privilege-password-ref", "offline/pw"},
		{"validate", "--stdin", "--prompt-privilege-password"},
		{"validate", "--stdin", "--privilege-non-interactive"},
		{"validate", "--stdin", "--privilege-non-interactive=false"},
		{"validate", "--stdin", "--privilege-prompt-pattern", "^Pass:"},
	} {
		rt, _, _ := newOpsRuntime(&opsStub{}, yamlDoc)
		if code := cmdops.RunPlaybook(context.Background(), rt, args); code != clikit.ExitUsage {
			t.Fatalf("playbook %v 应返回 ExitUsage，实际=%d", args, code)
		}
	}
}
