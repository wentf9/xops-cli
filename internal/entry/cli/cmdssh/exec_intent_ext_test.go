package cmdssh_test

import (
	"context"
	"testing"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/entry/cli/cmdssh"
)

func TestRunExec_WorkDirAndEnvWithoutDialectUsesCommandIntent(t *testing.T) {
	defer goleak.VerifyNone(t)

	stub1 := &p3SSHStub{}
	rt1, _, err1 := newP3Runtime(stub1, "", true, nil)
	if code := cmdssh.RunExec(context.Background(), rt1, []string{"--workdir", "/srv/app", "--env", "APP_ENV=prod", "node1", "--", "pwd"}); code != clikit.ExitOK {
		t.Fatalf("单机 --workdir/--env 失败: code=%d stderr=%q", code, err1.String())
	}
	in1, ok1 := stub1.lastExecReq.CommandIntent.Get()
	if !ok1 || stub1.lastExecReq.CommandPlan.IsSome() || in1.Command() != "pwd" || in1.Env()["APP_ENV"] != "prod" {
		t.Fatalf("单机应透传 CommandIntent 而非提前绑定 CommandPlan: ok=%v plan=%v intent=%+v", ok1, stub1.lastExecReq.CommandPlan, in1)
	}

	stub2 := &p3SSHStub{}
	rt2, _, err2 := newP3Runtime(stub2, "", true, nil)
	if code := cmdssh.RunExec(context.Background(), rt2, []string{"--sudo", "--workdir", "/srv/app", "--env", "APP_ENV=prod", "node1", "--", "id"}); code != clikit.ExitOK {
		t.Fatalf("单机 --sudo --workdir/--env 失败: code=%d stderr=%q", code, err2.String())
	}
	pol2, okPol := stub2.lastPrivReq.Policy.Get()
	in2, okIn2 := stub2.lastPrivReq.CommandIntent.Get()
	if !okPol || pol2.Method() != inventory.PrivilegePolicySudo || !okIn2 || stub2.lastPrivReq.Privilege.IsValid() || in2.Env()["APP_ENV"] != "prod" {
		t.Fatalf("单机 --sudo 应透传 Policy(sudo)+CommandIntent: pol=%+v intent=%+v priv=%+v", stub2.lastPrivReq.Policy, stub2.lastPrivReq.CommandIntent, stub2.lastPrivReq.Privilege)
	}

	stub3 := &p3SSHStub{}
	rt3, _, err3 := newP3Runtime(stub3, "", true, nil)
	_ = cmdssh.RunExec(context.Background(), rt3, []string{"--nodes", "ubuntu,win", "--workdir", "/tmp", "--env", "K=V", "--", "echo ok"})
	if err3.Len() != 0 {
		t.Fatalf("批量 --workdir/--env 不应产生参数解析错误: stderr=%q", err3.String())
	}
	in3, okIn3 := stub3.lastBatchReq.CommandIntent.Get()
	if !okIn3 || stub3.lastBatchReq.Command.IsValid() || in3.Command() != "echo ok" || in3.Env()["K"] != "V" {
		t.Fatalf("批量模式应透传 CommandIntent: ok=%v cmd=%+v intent=%+v", okIn3, stub3.lastBatchReq.Command, in3)
	}
}
