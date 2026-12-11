package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/wentf9/xops-cli/internal/host/sys/interact"
	"github.com/wentf9/xops-cli/internal/migrate/wizard"
	"go.uber.org/goleak"
)

func TestBuildPrompter_WrapCancelablePipeCancelsPromptly(t *testing.T) {
	defer goleak.VerifyNone(t)

	rPipe, wPipe, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe 失败: %v", err)
	}
	defer func() {
		_ = rPipe.Close()
		_ = wPipe.Close()
	}()

	var stderr bytes.Buffer
	rt := &cliRuntime{
		stdin:  rPipe,
		stderr: &stderr,
	}
	p := rt.buildPrompter(true)
	if !p.IsInteractive() {
		t.Fatal("buildPrompter(true) 应处于交互态")
	}

	start := time.Now()
	timeoutCtx, cancel := context.WithTimeout(context.Background(), 40*time.Millisecond)
	defer cancel()
	if _, err := p.Confirm(timeoutCtx, "Proceed? ", false); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("阻塞管道超时 Confirm 期望 context.DeadlineExceeded, got=%v", err)
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("阻塞管道超时唤醒过慢: %v", elapsed)
	}

	if _, err := io.WriteString(wPipe, "yes\nnext-passphrase\n"); err != nil {
		t.Fatalf("写入管道失败: %v", err)
	}
	ok, err := p.Confirm(context.Background(), "Proceed? ", false)
	if err != nil || !ok {
		t.Fatalf("管道 Confirm = (%v, %v), want (true, nil)", ok, err)
	}
	var rest [len("next-passphrase\n")]byte
	if _, err := io.ReadFull(rPipe, rest[:]); err != nil {
		t.Fatalf("读取管道剩余字节失败: %v", err)
	}
	if string(rest[:]) != "next-passphrase\n" {
		t.Fatalf("管道后续字节被预读撕裂: got=%q, want=%q", string(rest[:]), "next-passphrase\\n")
	}
}

func TestBuildPrompter_RegularFilePreservesMultiLineAnswers(t *testing.T) {
	defer goleak.VerifyNone(t)

	tmp, err := os.CreateTemp(t.TempDir(), "migrate-answers-*")
	if err != nil {
		t.Fatalf("os.CreateTemp 失败: %v", err)
	}
	defer func() { _ = tmp.Close() }()
	if _, err := io.WriteString(tmp, "yes\n2\n"); err != nil {
		t.Fatalf("写入临时文件失败: %v", err)
	}
	if _, err := tmp.Seek(0, io.SeekStart); err != nil {
		t.Fatalf("Seek 失败: %v", err)
	}

	var stderr bytes.Buffer
	rt := &cliRuntime{
		stdin:  tmp,
		stderr: &stderr,
	}
	p := rt.buildPrompter(true)
	ok, err := p.Confirm(context.Background(), "c1: ", false)
	if err != nil || !ok {
		t.Fatalf("磁盘文件首次 Confirm = (%v, %v), want (true, nil)", ok, err)
	}
	idx, err := p.Choose(context.Background(), "c2: ", []string{"opt1", "opt2"})
	if err != nil || idx != 1 {
		t.Fatalf("磁盘文件二次 Choose = (%d, %v), want (1, nil)", idx, err)
	}
}

func TestPrompterStreamTTY_RedirectedStreamsIgnoreInteractionFallback(t *testing.T) {
	defer goleak.VerifyNone(t)

	rPipe, wPipe, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe 失败: %v", err)
	}
	defer func() {
		_ = rPipe.Close()
		_ = wPipe.Close()
	}()

	ui, err := interact.NewStreamInteraction(interact.StreamSpec{
		In:          strings.NewReader(""),
		Out:         &bytes.Buffer{},
		Interactive: true,
	})
	if err != nil {
		t.Fatalf("NewStreamInteraction 失败: %v", err)
	}
	if !ui.CanInteract() {
		t.Fatal("测试前置：Interaction.CanInteract 应为 true")
	}

	rt := &cliRuntime{
		deps:   cliDeps{Interaction: ui},
		stdin:  rPipe,
		stderr: &bytes.Buffer{},
	}
	if rt.prompterStreamTTY() {
		t.Fatal("stdin/stderr 为非 TTY 时 prompterStreamTTY 不得复用 Interaction.CanInteract()")
	}
	if p := rt.buildPrompter(rt.prompterStreamTTY()); p.IsInteractive() {
		t.Fatal("重定向流构造的 Prompter 不得处于交互态")
	}

	trueVal := true
	rtOverride := &cliRuntime{
		deps:   cliDeps{Interaction: ui, IsTTY: &trueVal},
		stdin:  rPipe,
		stderr: &bytes.Buffer{},
	}
	if !rtOverride.prompterStreamTTY() {
		t.Fatal("显式注入 deps.IsTTY=true 时应生效")
	}

	assertRedirectedPlanAndPlaybookStayNonInteractive(t, ui)
}

func assertRedirectedPlanAndPlaybookStayNonInteractive(t *testing.T, ui *interact.Interaction) {
	t.Helper()
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "xops_config.yaml")
	const lossyCfg = "schema_version: 2\nhosts:\n  \"主机 1\":\n    address: 192.0.2.10\n" +
		"identities:\n  i1:\n    user: ops\n    auth_type: agent\n" +
		"nodes:\n  n1:\n    host_ref: \"主机 1\"\n    identity_ref: i1\n"
	if err := os.WriteFile(cfgPath, []byte(lossyCfg), 0o600); err != nil {
		t.Fatalf("写测试配置失败: %v", err)
	}
	pbPath := filepath.Join(dir, "deploy.yaml")
	const lossyPB = "name: deploy-vars\ntargets:\n  nodes: [web1]\nvars:\n  AppDir: /opt/app\nsteps:\n  - name: restart\n    shell: \"cd {{ .AppDir }} && ./run.sh\"\n"
	if err := os.WriteFile(pbPath, []byte(lossyPB), 0o600); err != nil {
		t.Fatalf("写测试 Playbook 失败: %v", err)
	}

	planIn := strings.NewReader("y\n")
	var planOut, planErr bytes.Buffer
	planCode := runCLI(context.Background(), []string{"plan", "--source", cfgPath}, cliDeps{
		Stdin:       planIn,
		Stdout:      &planOut,
		Stderr:      &planErr,
		Interaction: ui,
		Env:         newTestEnv(t, nil),
	})
	if planCode == exitOK || planIn.Len() != len("y\n") {
		t.Fatalf("重定向流下 plan 应按非交互阻断且不得读取 stdin: code=%d unread=%d err=%q", planCode, planIn.Len(), planErr.String())
	}

	pbIn := strings.NewReader("y\n")
	var pbOut, pbErr bytes.Buffer
	pbCode := runCLI(context.Background(), []string{"playbook", "-i", pbPath}, cliDeps{
		Stdin:       pbIn,
		Stdout:      &pbOut,
		Stderr:      &pbErr,
		Interaction: ui,
		Env:         newTestEnv(t, nil),
	})
	if pbCode == exitOK || pbIn.Len() != len("y\n") {
		t.Fatalf("重定向流下 playbook 应按非交互阻断且不得读取 stdin: code=%d unread=%d err=%q", pbCode, pbIn.Len(), pbErr.String())
	}
}

func TestDecoupledInteractivity_InjectedPrompterAndInteraction(t *testing.T) {
	defer goleak.VerifyNone(t)

	t.Run("injected_prompter_with_buffer_streams_stays_interactive", verifyInjectedPrompterInteractive)
	t.Run("injected_interaction_with_buffer_streams_prompts_passphrase", verifyInjectedInteractionPlanPrompt)
	t.Run("apply_yes_with_redirected_stderr_prompts_secrets", verifyApplyYesRedirectedStderrPromptsSecrets)
}

func verifyInjectedPrompterInteractive(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "xops_config.yaml")
	const lossyCfg = "schema_version: 2\nhosts:\n  \"主机 1\":\n    address: 192.0.2.10\n" +
		"identities:\n  i1:\n    user: ops\n    auth_type: agent\n" +
		"nodes:\n  n1:\n    host_ref: \"主机 1\"\n    identity_ref: i1\n"
	if err := os.WriteFile(cfgPath, []byte(lossyCfg), 0o600); err != nil {
		t.Fatalf("写测试配置失败: %v", err)
	}
	pbPath := filepath.Join(dir, "deploy.yaml")
	const lossyPB = "name: deploy-vars\ntargets:\n  nodes: [web1]\nvars:\n  AppDir: /opt/app\nsteps:\n  - name: restart\n    shell: \"cd {{ .AppDir }} && ./run.sh\"\n"
	if err := os.WriteFile(pbPath, []byte(lossyPB), 0o600); err != nil {
		t.Fatalf("写测试 Playbook 失败: %v", err)
	}

	var pErr bytes.Buffer
	planPrompter := wizard.NewLinePrompter(strings.NewReader("y\n"), &pErr, true)
	rt := &cliRuntime{
		deps:   cliDeps{Prompter: planPrompter},
		stdin:  &bytes.Buffer{},
		stderr: &bytes.Buffer{},
	}
	if !rt.prompterStreamTTY() {
		t.Fatal("注入交互式 deps.Prompter 且 deps.IsTTY==nil 时 prompterStreamTTY 应返回 true")
	}
	falseVal := false
	rtFalse := &cliRuntime{
		deps:   cliDeps{Prompter: planPrompter, IsTTY: &falseVal},
		stdin:  &bytes.Buffer{},
		stderr: &bytes.Buffer{},
	}
	if rtFalse.prompterStreamTTY() {
		t.Fatal("显式 deps.IsTTY=false 应优先于 deps.Prompter.IsInteractive()")
	}

	var planOut, planErr bytes.Buffer
	planCode := runCLI(context.Background(), []string{"plan", "--source", cfgPath}, cliDeps{
		Stdin:    &bytes.Buffer{},
		Stdout:   &planOut,
		Stderr:   &planErr,
		Prompter: planPrompter,
		Env:      newTestEnv(t, nil),
	})
	if planCode != exitOK {
		t.Fatalf("注入交互式 Prompter + 缓冲流执行 plan 失败: code=%d out=%q err=%q", planCode, planOut.String(), planErr.String())
	}

	var pbOut, pbErr, pbPromptOut bytes.Buffer
	pbCode := runCLI(context.Background(), []string{"playbook", "-i", pbPath}, cliDeps{
		Stdin:    &bytes.Buffer{},
		Stdout:   &pbOut,
		Stderr:   &pbErr,
		Prompter: wizard.NewLinePrompter(strings.NewReader("y\n"), &pbPromptOut, true),
		Env:      newTestEnv(t, nil),
	})
	if pbCode != exitOK {
		t.Fatalf("注入交互式 Prompter + 缓冲流执行 playbook 失败: code=%d out=%q err=%q", pbCode, pbOut.String(), pbErr.String())
	}
}

func verifyInjectedInteractionPlanPrompt(t *testing.T) {
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	srcDir := filepath.Join(t.TempDir(), "prompt-interact-plan")
	copyDirTree(t, migrateTestdataDir(t, "offline_vault_dual", "prompt_case"), srcDir)
	writeEncryptedTestEd25519Key(t, filepath.Join(srcDir, "enc_id_ed25519"), "xops-test-db-login-01")

	const cleanEncCfg = `
schema_version: 2
credential:
  default_store: offline
  stores:
    offline:
      type: encrypted-file
      path: credentials
      unlock: prompt
hosts:
  h1:
    address: 192.0.2.80
identities:
  enc_id:
    user: ops
    auth_type: key
    key_path: enc_id_ed25519
    passphrase_ref: { store_id: offline, item_id: db_login_pw }
nodes:
  n1:
    host_ref: h1
    identity_ref: enc_id
`
	if err := os.WriteFile(filepath.Join(srcDir, "xops_config.yaml"), []byte(cleanEncCfg), 0o600); err != nil {
		t.Fatalf("写加密私钥测试配置失败: %v", err)
	}

	var promptOut, out, errBuf bytes.Buffer
	ui, err := interact.NewStreamInteraction(interact.StreamSpec{
		In:          strings.NewReader("xops-test-legacy-passphrase\n"),
		Out:         &promptOut,
		Interactive: true,
	})
	if err != nil {
		t.Fatalf("NewStreamInteraction 失败: %v", err)
	}
	code := runCLI(context.Background(), []string{"plan", "--source-dir", srcDir}, cliDeps{
		Stdin:       &bytes.Buffer{},
		Stdout:      &out,
		Stderr:      &errBuf,
		Interaction: ui,
		Clock:       fixedClock{now: now},
		Env:         newTestEnv(t, nil),
	})
	if code != exitOK || promptOut.Len() == 0 {
		t.Fatalf("注入 Interaction + 缓冲流执行 plan 应提示口令并补算指纹成功: code=%d prompt=%q out=%q err=%q",
			code, promptOut.String(), out.String(), errBuf.String())
	}

	var nonIntPrompt, nonIntOut, nonIntErr bytes.Buffer
	uiNoPrompt, err := interact.NewStreamInteraction(interact.StreamSpec{
		In:          strings.NewReader("xops-test-legacy-passphrase\n"),
		Out:         &nonIntPrompt,
		Interactive: true,
	})
	if err != nil {
		t.Fatalf("NewStreamInteraction(non-interactive) 失败: %v", err)
	}
	_ = runCLI(context.Background(), []string{"plan", "--source-dir", srcDir, "--non-interactive"}, cliDeps{
		Stdin:       &bytes.Buffer{},
		Stdout:      &nonIntOut,
		Stderr:      &nonIntErr,
		Interaction: uiNoPrompt,
		Clock:       fixedClock{now: now},
		Env:         newTestEnv(t, nil),
	})
	if nonIntPrompt.Len() != 0 {
		t.Fatalf("--non-interactive 禁止调用 Interaction 提示口令: prompt=%q", nonIntPrompt.String())
	}
}

func verifyApplyYesRedirectedStderrPromptsSecrets(t *testing.T) {
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	srcDir := filepath.Join(t.TempDir(), "prompt-apply-src")
	targetDir := filepath.Join(t.TempDir(), "prompt-apply-dst")
	copyDirTree(t, migrateTestdataDir(t, "offline_vault_dual", "prompt_case"), srcDir)

	errLogFile, err := os.CreateTemp(t.TempDir(), "stderr-redirect-*.log")
	if err != nil {
		t.Fatalf("创建重定向 stderr 临时文件失败: %v", err)
	}
	defer func() { _ = errLogFile.Close() }()

	var promptOut, out bytes.Buffer
	ui, err := interact.NewStreamInteraction(interact.StreamSpec{
		In:          strings.NewReader("new-v2-secret-pass!\nnew-v2-secret-pass!\nxops-test-legacy-passphrase\n"),
		Out:         &promptOut,
		Interactive: true,
	})
	if err != nil {
		t.Fatalf("NewStreamInteraction 失败: %v", err)
	}
	code := runCLI(context.Background(), []string{"apply", "--yes", "--source-dir", srcDir, "--target-dir", targetDir}, cliDeps{
		Stdin:       &bytes.Buffer{},
		Stdout:      &out,
		Stderr:      errLogFile,
		Interaction: ui,
		Clock:       fixedClock{now: now},
		Env:         newTestEnv(t, nil),
	})
	if code != exitOK {
		errLogBytes, _ := os.ReadFile(errLogFile.Name())
		t.Fatalf("apply --yes 在重定向 stderr 下应通过 Interaction 提示旧/新主口令并完成迁移: code=%d prompt=%q out=%q stderr=%q",
			code, promptOut.String(), out.String(), string(errLogBytes))
	}
	rendered := promptOut.String()
	if !strings.Contains(rendered, "unlock legacy") || !strings.Contains(rendered, "new v2 offline vault") {
		t.Fatalf("apply --yes 应同时经 Interaction 完成旧库解锁与新库设密提示: prompt=%q", rendered)
	}
	if _, statErr := os.Stat(filepath.Join(targetDir, "config.yaml")); statErr != nil {
		t.Fatalf("迁移目标 config.yaml 未生成: %v", statErr)
	}
}
