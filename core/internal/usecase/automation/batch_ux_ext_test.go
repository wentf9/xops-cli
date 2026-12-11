package automation_test

import (
	"bytes"
	"context"
	jsonv2 "encoding/json/v2"
	"io"
	"strings"
	"testing"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/internal/usecase/automation"
	"github.com/wentf9/xops-cli/core/ports"
)

func TestBatchExec_UXFieldsAliasTransformAndOutDir(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	rig := newAutoRig(t, autoRigOpts{})
	defer rig.close()
	rig.dialer.onCmd = func(_ context.Context, nodeID string, _ execution.CommandPlan, _ []byte, stdout, stderr io.Writer) (execution.ExecutionOutcome, error) {
		if nodeID == "wuyue-10-0-0-50-22" {
			_, _ = io.WriteString(stdout, "Linux ubuntu\n")
			return execution.NewOutcomeCompleted(execution.NewExitCode(0), false)
		}
		_, _ = io.WriteString(stderr, "RAW_WIN_ERR\r\n")
		return execution.NewOutcomeCompleted(execution.NewExitCode(1), false)
	}

	nOK := makeTargetNodeWithDisplay(t, "wuyue-10-0-0-50-22", "ubuntu", "10.0.0.50:22")
	nFail := makeTargetNodeWithDisplay(t, "wentf-10-0-0-46-22", "win", "10.0.0.46:22")
	outDir, err := pathalg.ParseLocalDir("/tmp/xops-batch-ux-out")
	mustOK(t, err, "ParseLocalDir")

	var gotLabels map[inventory.NodeID]string
	rep, runErr := rig.svc.BatchExec(ctx, automation.BatchExecRequest{
		Targets:   []automation.TargetNode{nOK, nFail},
		Command:   makeCmdPlan(t, "uname -a"),
		OutputDir: algebraic.Some(outDir),
		OutputTransform: func(raw []byte) []byte {
			return bytes.ReplaceAll(raw, []byte("RAW_WIN_ERR"), []byte("已解码中文错误"))
		},
		OnTargetsResolved: func(labels map[inventory.NodeID]string) {
			gotLabels = labels
		},
	})
	if runErr == nil || !rep.IsValid() {
		t.Fatalf("混合成败批量执行期望有效报告与错误: rep.Valid=%v err=%v", rep.IsValid(), runErr)
	}
	if gotLabels[nOK.NodeID()] != "ubuntu" || gotLabels[nFail.NodeID()] != "win" {
		t.Fatalf("OnTargetsResolved 别名映射失配: got=%v", gotLabels)
	}

	rawJSON, err := rep.CanonicalJSON()
	mustOK(t, err, "CanonicalJSON")
	var parsed struct {
		Results []struct {
			NodeID        string `json:"node_id"`
			DisplayTarget string `json:"display_target"`
			ExitCode      *int   `json:"exit_code"`
			Stdout        string `json:"stdout"`
			Stderr        string `json:"stderr"`
			StdoutFile    string `json:"stdout_file"`
			StderrFile    string `json:"stderr_file"`
		} `json:"results"`
	}
	mustOK(t, jsonv2.Unmarshal(rawJSON, &parsed), "Unmarshal BatchExecReport JSON")
	if len(parsed.Results) != 2 {
		t.Fatalf("结果条数 = %d, want 2", len(parsed.Results))
	}
	byAlias := map[string]int{}
	for i, r := range parsed.Results {
		byAlias[r.DisplayTarget] = i
	}
	okRow := parsed.Results[byAlias["ubuntu"]]
	if okRow.ExitCode == nil || *okRow.ExitCode != 0 || okRow.Stdout != "Linux ubuntu\n" || okRow.StdoutFile != "node-ubuntu.stdout.log" {
		t.Fatalf("ubuntu JSON 行失配: %+v", okRow)
	}
	failRow := parsed.Results[byAlias["win"]]
	if failRow.ExitCode == nil || *failRow.ExitCode != 1 || !strings.Contains(failRow.Stderr, "已解码中文错误") || failRow.StderrFile != "node-win.stderr.log" {
		t.Fatalf("win JSON 行失配: %+v", failRow)
	}

	dest, err := pathalg.ParseLocalRootedDest("node-win.stderr.log")
	mustOK(t, err, "ParseLocalRootedDest")
	limits, _ := ports.NewReadLimits(4096)
	var saved []byte
	mustOK(t, rig.scopedFS.WithRoot(outDir, func(root ports.RootHandle) error {
		var rErr error
		saved, rErr = root.ReadAllBounded(dest, limits)
		return rErr
	}), "WithRoot read node-win.stderr.log")
	if !strings.Contains(string(saved), "已解码中文错误") {
		t.Fatalf("--out-dir 别名文件 node-win.stderr.log 内容失配: got=%q", string(saved))
	}
}

func makeTargetNodeWithDisplay(t *testing.T, nodeName, displayTarget, host string) automation.TargetNode {
	t.Helper()
	base := makeTargetNode(t, nodeName, host)
	tn, err := automation.NewTargetNode(automation.TargetNodeSpec{
		NodeID:        base.NodeID(),
		DisplayTarget: displayTarget,
		Plan:          base.Plan(),
	})
	mustOK(t, err, "NewTargetNode")
	return tn
}
