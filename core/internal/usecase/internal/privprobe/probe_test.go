package privprobe_test

import (
	"testing"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/internal/usecase/internal/privprobe"
	"github.com/wentf9/xops-cli/core/ports"
)

func TestResolveNodeOrAutoPolicy(t *testing.T) {
	nodeDoas, _ := inventory.NewPrivilegePolicy(inventory.PrivilegePolicySpec{Method: inventory.PrivilegePolicyDoas})
	nodeNone, _ := inventory.NewPrivilegePolicy(inventory.PrivilegePolicySpec{Method: inventory.PrivilegePolicyNone})
	cliSudo, _ := inventory.NewPrivilegePolicy(inventory.PrivilegePolicySpec{Method: inventory.PrivilegePolicySudo})
	cliAutoNI, _ := inventory.NewPrivilegePolicy(inventory.PrivilegePolicySpec{Method: inventory.PrivilegePolicyAuto, NonInteractive: true})

	got := privprobe.ResolveNodeOrAutoPolicy(algebraic.None[inventory.PrivilegePolicy](), false, algebraic.Some(nodeDoas))
	if got.IsSome() {
		t.Fatalf("未传 --priv 不得继承节点策略，实际 %+v", got)
	}
	got = privprobe.ResolveNodeOrAutoPolicy(algebraic.Some(cliAutoNI), true, algebraic.Some(nodeDoas))
	pol, ok := got.Get()
	if !ok || pol.Method() != inventory.PrivilegePolicyDoas || !pol.NonInteractive() {
		t.Fatalf("--priv 应沿用节点 doas 并叠加 CLI NonInteractive，实际 %+v", got)
	}
	for _, np := range []algebraic.Option[inventory.PrivilegePolicy]{algebraic.None[inventory.PrivilegePolicy](), algebraic.Some(nodeNone)} {
		got = privprobe.ResolveNodeOrAutoPolicy(algebraic.Some(cliAutoNI), true, np)
		pol, ok = got.Get()
		if !ok || pol.Method() != inventory.PrivilegePolicyAuto || !pol.NonInteractive() {
			t.Fatalf("--priv 对无配置/none 节点应回落 auto，实际 %+v", got)
		}
	}
	got = privprobe.ResolveNodeOrAutoPolicy(algebraic.Some(cliSudo), false, algebraic.Some(nodeDoas))
	pol, ok = got.Get()
	if !ok || pol.Method() != inventory.PrivilegePolicySudo {
		t.Fatalf("显式 --sudo 应覆盖节点策略，实际 %+v", got)
	}
}

func TestParseShellAndSFTPProbeOutput(t *testing.T) {
	if m, ok := privprobe.ParseShellProbeOutput("MOTD\nXOPS_PRIV=doas\n"); !ok || m != ports.PrivilegeMethodDoas {
		t.Fatalf("ParseShellProbeOutput(doas) = (%v, %v)", m, ok)
	}
	if _, ok := privprobe.ParseShellProbeOutput("XOPS_PRIV=none\n"); ok {
		t.Fatal("XOPS_PRIV=none 必须失败关闭")
	}
	res, err := privprobe.ParseSFTPProbeOutput("XOPS_PRIV=doas_nopass\n", false)
	if err != nil || res.Method != ports.PrivilegeMethodDoas || !res.NonInteractive {
		t.Fatalf("ParseSFTPProbeOutput(doas_nopass) = (%+v, %v)", res, err)
	}
	if _, err := privprobe.ParseSFTPProbeOutput("XOPS_PRIV=doas\n", false); err == nil {
		t.Fatal("非免密且非 NonInteractive 的 doas 应被 SFTP 拒绝")
	}
	res, err = privprobe.ParseSFTPProbeOutput("XOPS_PRIV=doas\n", true)
	if err != nil || res.Method != ports.PrivilegeMethodDoas || !res.NonInteractive {
		t.Fatalf("ParseSFTPProbeOutput(doas, nonInteractive=true) = (%+v, %v)", res, err)
	}
}
