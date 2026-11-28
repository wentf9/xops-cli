package main

import (
	"bytes"
	"context"
	jsonv2 "encoding/json/v2"
	"errors"
	"os"
	"path/filepath"
	"strings"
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

	// 4. --json 且不提供 --output（及显式 -o -）保持纯 JSON 报告至 stdout 且绝不写名为 "-" 的文件。
	assertPlaybookJSONWithoutFile(t, pbDir)

	// 5. 非 --json 模式下缺省 --output 与显式 -o - 均向 stdout 输出合法 v2 Playbook YAML、摘要路由至 stderr、绝不创建 "-" 文件。
	assertPlaybookStdoutYAMLAndNoDashFile(t, xopsBin, pbDir)
}

func assertPlaybookJSONWithoutFile(t *testing.T, pbDir string) {
	t.Helper()
	workDir := t.TempDir()
	wd := mustParseLocalDir(t, workDir)
	for _, extraArgs := range [][]string{{"--json"}, {"-o", "-", "--json"}} {
		var planOnlyOut, planOnlyErr bytes.Buffer
		args := append([]string{"playbook", "-i", filepath.Join(pbDir, "clean_v1.yaml")}, extraArgs...)
		planOnlyCode := runCLI(context.Background(), args, cliDeps{
			Stdout: &planOnlyOut, Stderr: &planOnlyErr, WorkDir: wd, Env: newTestEnv(t, nil),
		})
		if planOnlyCode != exitOK {
			t.Fatalf("playbook %v 失败: code=%d out=%s err=%s", extraArgs, planOnlyCode, planOnlyOut.String(), planOnlyErr.String())
		}
		var planOnlyRep wizard.PlaybookReportJSON
		if err := jsonv2.Unmarshal(planOnlyOut.Bytes(), &planOnlyRep); err != nil || !planOnlyRep.OK || planOnlyRep.StepsCount != 3 {
			t.Fatalf("playbook JSON 规划报告异常: err=%v rep=%+v", err, planOnlyRep)
		}
		assertNoDashFileCreated(t, workDir)
	}
}

func assertPlaybookStdoutYAMLAndNoDashFile(t *testing.T, xopsBin, pbDir string) {
	t.Helper()
	workDir := t.TempDir()
	wd := mustParseLocalDir(t, workDir)
	for _, tc := range []struct {
		name string
		args []string
	}{
		{"default_stdout", []string{"playbook", filepath.Join(pbDir, "clean_v1.yaml")}},
		{"dash_short_flag", []string{"playbook", filepath.Join(pbDir, "clean_v1.yaml"), "-o", "-"}},
		{"dash_long_flag", []string{"playbook", filepath.Join(pbDir, "clean_v1.yaml"), "--output=-"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			code := runCLI(context.Background(), tc.args, cliDeps{
				Stdout: &stdout, Stderr: &stderr, WorkDir: wd, Env: newTestEnv(t, nil),
			})
			if code != exitOK {
				t.Fatalf("%s 失败: code=%d stdout=%s stderr=%s", tc.name, code, stdout.String(), stderr.String())
			}
			pb := decodeV2PlaybookStrict(t, stdout.Bytes())
			if pb.Steps().Len() != 3 {
				t.Fatalf("%s stdout v2 Playbook 步骤数异常: got=%d want=3", tc.name, pb.Steps().Len())
			}
			if !strings.Contains(stderr.String(), "playbook migrated:") || !strings.Contains(stderr.String(), "stdout") {
				t.Fatalf("%s 人类摘要应路由至 stderr: stderr=%q", tc.name, stderr.String())
			}
			tmpPB := filepath.Join(t.TempDir(), tc.name+".yaml")
			if err := os.WriteFile(tmpPB, stdout.Bytes(), 0o600); err != nil {
				t.Fatalf("写临时校验 Playbook 失败: %v", err)
			}
			verifyConvertedPlaybookFile(t, xopsBin, tmpPB, 3)
			assertNoDashFileCreated(t, workDir)
		})
	}
}

func assertNoDashFileCreated(t *testing.T, dir string) {
	t.Helper()
	if _, err := os.Lstat(filepath.Join(dir, "-")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("严禁在工作目录 %q 创建名为 '-' 的文件: statErr=%v", dir, err)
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
