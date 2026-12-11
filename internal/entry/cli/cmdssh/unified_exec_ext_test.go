package cmdssh_test

import (
	"bytes"
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/entry/cli/cmdssh"
)

func TestRunExec_SingleTargetExclusionAndDNSServerPropagation(t *testing.T) {
	defer goleak.VerifyNone(t)

	stub := &p3SSHStub{}
	rt, _, _ := newP3Runtime(stub, "", true, nil)
	_ = cmdssh.RunExec(context.Background(), rt, []string{"--exclude-nodes", "web1", "web1", "hostname"})
	sel, ok := stub.lastBatchReq.Selection.Get()
	if !ok {
		t.Fatal("单目标叠加 --exclude-nodes 必须路由至 BatchExec 并携带 Selection，不得静默绕过走单机 Exec")
	}
	if !slices.Equal(sel.Targets, []string{"web1"}) || !slices.Equal(sel.ExcludeNodes, []string{"web1"}) {
		t.Fatalf("Selection 内容失配: targets=%v exclude=%v", sel.Targets, sel.ExcludeNodes)
	}

	rtNoTarget, _, _ := newP3Runtime(&p3SSHStub{}, "", true, nil)
	if code := cmdssh.RunExec(context.Background(), rtNoTarget, []string{"--exclude-nodes", "web1", "--", "hostname"}); code != clikit.ExitUsage {
		t.Fatalf("缺失包含目标应返回 ExitUsage，实际=%d", code)
	}

	var gotInit clikit.EngineInitOptions
	var out, errBuf bytes.Buffer
	rtDNS := &clikit.Runtime{
		Stdin:           strings.NewReader(""),
		Stdout:          &out,
		Stderr:          &errBuf,
		ShutdownTimeout: time.Second,
		EngineFactory: func(_ context.Context, opts clikit.EngineInitOptions) (clikit.EngineHandle, error) {
			gotInit = opts
			return sshHandle(&p3SSHStub{}), nil
		},
	}
	if code := cmdssh.RunSSH(context.Background(), rtDNS, []string{"--dns-server", "10.0.0.53", "web", "id"}); code != clikit.ExitOK {
		t.Fatalf("ssh --dns-server 失败: code=%d stderr=%q", code, errBuf.String())
	}
	if !slices.Equal(gotInit.DNSServers, []string{"10.0.0.53:53"}) {
		t.Fatalf("ssh --dns-server 未透传至 EngineInitOptions: got=%v", gotInit.DNSServers)
	}
}

func TestRunExec_RejectsEmptyOrCommaOnlyCSVSelectors(t *testing.T) {
	defer goleak.VerifyNone(t)

	for _, args := range [][]string{
		{"--target", "", "--", "id"},
		{"--targets", ",", "--", "id"},
		{"--targets", "web1,,web2", "--", "id"},
		{"--nodes", "", "--", "id"},
		{"--nodes", "web1,", "--", "id"},
		{"--exclude-nodes", ",", "web1", "--", "id"},
		{"--tags", "", "--", "id"},
		{"--tags", ",", "--", "id"},
		{"--tags", "prod,,web", "--", "id"},
		{"--exclude-tags", "", "--all", "--", "id"},
		{"--exclude-tags", ",", "--all", "--", "id"},
	} {
		rt, _, _ := newP3Runtime(&p3SSHStub{}, "", true, nil)
		if code := cmdssh.RunExec(context.Background(), rt, args); code != clikit.ExitUsage {
			t.Fatalf("exec %v 应返回 ExitUsage，实际=%d", args, code)
		}
	}
}
