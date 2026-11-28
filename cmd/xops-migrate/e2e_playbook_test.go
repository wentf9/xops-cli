package main

import (
	"bytes"
	"context"
	jsonv2 "encoding/json/v2"
	"os"
	"path/filepath"
	"testing"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/internal/migrate/wizard"
)

// E2E-4: 旧 Playbook 阻断、--expand-vars 静态展开与真实 v2 Playbook 解析器 + xops playbook validate 实机校验。
func TestE2E4_LegacyPlaybooks_BlockExpandAndRealV2Validate(t *testing.T) {
	defer goleak.VerifyNone(t)

	xopsBin := buildRealXopsBinary(t)
	pbDir := migrateTestdataDir(t, "legacy_playbooks")
	cfgPath := migrateTestdataDir(t, "offline_vault_dual", "keyfile_case", "xops_config.yaml")

	// 1. sudo_copy_blocked.yaml 恒定阻断。
	var sudoOut, sudoErr bytes.Buffer
	sudoCode := runCLI(context.Background(), []string{"playbook", "-i", filepath.Join(pbDir, "sudo_copy_blocked.yaml"), "--json"}, cliDeps{
		Stdout: &sudoOut, Stderr: &sudoErr, Env: newTestEnv(t, nil),
	})
	if sudoCode == exitOK {
		t.Fatalf("copy/template+sudo 必须阻断: out=%s", sudoOut.String())
	}
	var sudoRep wizard.PlaybookReportJSON
	if err := jsonv2.Unmarshal(sudoOut.Bytes(), &sudoRep); err != nil || !hasFindingCategory(sudoRep.Findings, "blocking", "playbook_sudo_copy") {
		t.Fatalf("期望 playbook_sudo_copy 阻断: err=%v rep=%+v", err, sudoRep)
	}

	// 2. deploy_with_vars.yaml 无 --config / --expand-vars 阻断；加上后成功输出并过真实 v2 校验。
	deployIn := filepath.Join(pbDir, "deploy_with_vars.yaml")
	var blockOut, blockErr bytes.Buffer
	blockCode := runCLI(context.Background(), []string{"playbook", "-i", deployIn, "--non-interactive", "--json"}, cliDeps{
		Stdout: &blockOut, Stderr: &blockErr, Env: newTestEnv(t, nil),
	})
	if blockCode == exitOK {
		t.Fatalf("缺少 --config 与 --expand-vars 应阻断: out=%s", blockOut.String())
	}
	var blockRep wizard.PlaybookReportJSON
	if err := jsonv2.Unmarshal(blockOut.Bytes(), &blockRep); err != nil ||
		!hasFindingCategory(blockRep.Findings, "blocking", "playbook_hosts_target") ||
		!hasFindingCategory(blockRep.Findings, "blocking", "playbook_template") {
		t.Fatalf("阻断报告应同时含 playbook_hosts_target 与 playbook_template: err=%v rep=%+v", err, blockRep)
	}

	outDeploy := filepath.Join(t.TempDir(), "deploy_v2.yaml")
	var okOut, okErr bytes.Buffer
	okCode := runCLI(context.Background(), []string{
		"playbook", "-i", deployIn, "--config", cfgPath, "--expand-vars", "-o", outDeploy, "--json",
	}, cliDeps{
		Stdout: &okOut, Stderr: &okErr, Env: newTestEnv(t, nil),
	})
	if okCode != exitOK {
		t.Fatalf("deploy_with_vars 转换失败: code=%d out=%s err=%s", okCode, okOut.String(), okErr.String())
	}
	verifyConvertedPlaybookFile(t, xopsBin, outDeploy, 5)

	// 3. clean_v1.yaml 零额外标志直转并过真实 v2 校验。
	outClean := filepath.Join(t.TempDir(), "clean_v2.yaml")
	var cleanOut, cleanErr bytes.Buffer
	cleanCode := runCLI(context.Background(), []string{
		"playbook", filepath.Join(pbDir, "clean_v1.yaml"), "-o", outClean,
	}, cliDeps{
		Stdout: &cleanOut, Stderr: &cleanErr, Env: newTestEnv(t, nil),
	})
	if cleanCode != exitOK {
		t.Fatalf("clean_v1 转换失败: code=%d out=%s err=%s", cleanCode, cleanOut.String(), cleanErr.String())
	}
	verifyConvertedPlaybookFile(t, xopsBin, outClean, 3)

	// 4. 不提供 --output 仅输出只读规划报告（零写盘）。
	var planOnlyOut, planOnlyErr bytes.Buffer
	planOnlyCode := runCLI(context.Background(), []string{
		"playbook", "-i", filepath.Join(pbDir, "clean_v1.yaml"), "--json",
	}, cliDeps{
		Stdout: &planOnlyOut, Stderr: &planOnlyErr, Env: newTestEnv(t, nil),
	})
	if planOnlyCode != exitOK {
		t.Fatalf("playbook 仅规划模式失败: code=%d out=%s err=%s", planOnlyCode, planOnlyOut.String(), planOnlyErr.String())
	}
	var planOnlyRep wizard.PlaybookReportJSON
	if err := jsonv2.Unmarshal(planOnlyOut.Bytes(), &planOnlyRep); err != nil || !planOnlyRep.OK || planOnlyRep.StepsCount != 3 {
		t.Fatalf("playbook 规划报告异常: err=%v rep=%+v", err, planOnlyRep)
	}
}

func verifyConvertedPlaybookFile(t *testing.T, xopsBin, path string, wantSteps int) {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("读转换后 Playbook(%s) 失败: %v", path, err)
	}
	pb := decodeV2PlaybookStrict(t, raw)
	if pb.Steps().Len() != wantSteps {
		t.Fatalf("步骤数异常: got=%d want=%d", pb.Steps().Len(), wantSteps)
	}
	// 实机运行真实 `xops playbook validate --json <path>`。
	valOut, valErr := runRealXopsCommand(t, xopsBin, t.TempDir(), "playbook", "validate", "--json", path)
	if valErr != nil {
		t.Fatalf("真实 xops playbook validate 失败: %v\noutput=%s", valErr, valOut)
	}
	var valView struct {
		OK      bool   `json:"ok"`
		Version uint32 `json:"version"`
		Steps   int    `json:"steps"`
	}
	if err := jsonv2.Unmarshal([]byte(valOut), &valView); err != nil || !valView.OK || valView.Version != 2 || valView.Steps != wantSteps {
		t.Fatalf("xops playbook validate 响应异常: err=%v view=%+v raw=%s", err, valView, valOut)
	}
}
