package main

import (
	"bytes"
	"context"
	jsonv2 "encoding/json/v2"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/entry/cli"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/entry/cli/cmdasset"
	"github.com/wentf9/xops-cli/internal/i18n"
)

// TestE2E_ConfigImportFileSymlinkPolicyAndTildeExpansion 端到端验证 ADR-021 R-B9 与 Minor #3：
//  1. 本地符号链接文件执行 `config import --file` 时默认严格拒载（SymlinkReject）且零资产落盘；
//  2. 显式 `--symlink-policy reject` 亦拒载；
//  3. 显式 `--symlink-policy follow_operator_source` 放行并成功导入 OpenSSH 与 CSV 资产；
//  4. 字面量 `~/...` 经组合根 ResolveHomeDir 正确展开并导入，绝不误拼 `<cwd>/~/...`。
func TestE2E_ConfigImportFileSymlinkPolicyAndTildeExpansion(t *testing.T) {
	defer goleak.VerifyNone(t)
	homeDir, xopsHome := setupIsolatedRootEnv(t)

	srcDir := filepath.Join(t.TempDir(), "import-src")
	if err := os.MkdirAll(srcDir, 0o700); err != nil {
		t.Fatalf("MkdirAll(srcDir): %v", err)
	}
	sshTarget := filepath.Join(srcDir, "real_ssh_config")
	if err := os.WriteFile(sshTarget, []byte("Host web-link\n  HostName 10.30.1.10\n  User ops\n"), 0o600); err != nil {
		t.Fatalf("WriteFile(real_ssh_config): %v", err)
	}
	csvTarget := filepath.Join(srcDir, "real_hosts.csv")
	if err := os.WriteFile(csvTarget, []byte("id,address,port,user\ncsv-link,10.30.2.20,22,deploy\n"), 0o600); err != nil {
		t.Fatalf("WriteFile(real_hosts.csv): %v", err)
	}

	sshLink := filepath.Join(srcDir, "ssh_config.link")
	csvLink := filepath.Join(srcDir, "hosts_csv.link")
	if err := os.Symlink(sshTarget, sshLink); err != nil {
		if runtime.GOOS == "windows" {
			t.Skipf("Windows 环境无符号链接创建权限，跳过软链 E2E: %v", err)
		}
		t.Fatalf("os.Symlink(ssh): %v", err)
	}
	if err := os.Symlink(csvTarget, csvLink); err != nil {
		t.Fatalf("os.Symlink(csv): %v", err)
	}

	assertConfigImportSymlinkRejectAndAllow(t, "openssh", sshLink, "web-link")
	assertConfigImportSymlinkRejectAndAllow(t, "csv", csvLink, "csv-link")

	// 4. 验证字面量 ~/configs/tilde.csv 经组合根注入的 ResolveHomeDir 正确展开。
	tildeDir := filepath.Join(filepath.FromSlash(homeDir.String()), "configs")
	if err := os.MkdirAll(tildeDir, 0o700); err != nil {
		t.Fatalf("MkdirAll(tildeDir): %v", err)
	}
	if err := os.WriteFile(filepath.Join(tildeDir, "tilde.csv"), []byte("id,address,port,user\ntilde-node,10.30.3.30,22,ops\n"), 0o600); err != nil {
		t.Fatalf("WriteFile(tilde.csv): %v", err)
	}
	var tOut, tErr bytes.Buffer
	if code := runProcessWithContext(context.Background(), []string{
		"--lang", "en", "config", "import", "--format", "csv", "--file", "~/configs/tilde.csv",
	}, strings.NewReader(""), &tOut, &tErr); code != 0 {
		t.Fatalf("config import --file ~/configs/tilde.csv 失败: code=%d stderr=%q", code, tErr.String())
	}
	assertE2ENodeExists(t, "tilde-node", true)
	assertZeroRemainingLocks(t, xopsHome)
}

func assertConfigImportSymlinkRejectAndAllow(t *testing.T, format, linkPath, wantNodeID string) {
	t.Helper()
	// 默认策略（SymlinkReject）必须拒载本地符号链接文件。
	var outDef, errDef bytes.Buffer
	if code := runProcessWithContext(context.Background(), []string{
		"--lang", "en", "config", "import", "--format", format, "--file", linkPath,
	}, strings.NewReader(""), &outDef, &errDef); code == 0 {
		t.Fatalf("config import (%s) 默认策略必须拒绝符号链接: stdout=%q", format, outDef.String())
	}
	assertE2ENodeExists(t, wantNodeID, false)

	// 显式 --symlink-policy reject 必须拒载。
	var outRej, errRej bytes.Buffer
	if code := runProcessWithContext(context.Background(), []string{
		"--lang", "en", "config", "import", "--format", format, "--file", linkPath, "--symlink-policy", "reject",
	}, strings.NewReader(""), &outRej, &errRej); code == 0 {
		t.Fatalf("config import (%s) --symlink-policy reject 必须拒绝符号链接: stdout=%q", format, outRej.String())
	}

	// 显式 --symlink-policy follow_operator_source 放行并成功落盘。
	var outAllow, errAllow bytes.Buffer
	if code := runProcessWithContext(context.Background(), []string{
		"--lang", "en", "config", "import", "--format", format, "--file", linkPath, "--symlink-policy", "follow_operator_source",
	}, strings.NewReader(""), &outAllow, &errAllow); code != 0 {
		t.Fatalf("config import (%s) --symlink-policy follow_operator_source 失败: code=%d stderr=%q", format, code, errAllow.String())
	}
	assertE2ENodeExists(t, wantNodeID, true)
}

func assertE2ENodeExists(t *testing.T, nodeID string, want bool) {
	t.Helper()
	var out, errBuf bytes.Buffer
	if code := runProcessWithContext(context.Background(), []string{
		"hosts", "list", "--kind", "nodes", "--json",
	}, strings.NewReader(""), &out, &errBuf); code != 0 {
		t.Fatalf("hosts list --json 失败: code=%d stderr=%q", code, errBuf.String())
	}
	var parsed struct {
		Nodes []struct {
			ID string `json:"id"`
		} `json:"nodes"`
	}
	if err := jsonv2.Unmarshal(out.Bytes(), &parsed); err != nil {
		t.Fatalf("Unmarshal hosts list: %v raw=%q", err, out.String())
	}
	found := false
	for _, n := range parsed.Nodes {
		if n.ID == nodeID {
			found = true
			break
		}
	}
	if found != want {
		t.Fatalf("节点 %s 存在状态=%v，期望=%v (raw=%q)", nodeID, found, want, out.String())
	}
}

// TestE2E_RememberAdHocRuleNoIdentityProfileWithDefaultIdentity 端到端验证 ADR-021 R-B10：
// 当 AdHocRule 命中未声明 IdentityRef 的 Profile 且图谱配置了 Graph.DefaultIdentity（ops）时，
// `clikit.RememberConnectedTarget` 对 `alice@10.20.1.5` 单次提交后，落盘节点保留 Profile 并绑定实际连通用户 `alice`，绝不错绑 `ops`。
func TestE2E_RememberAdHocRuleNoIdentityProfileWithDefaultIdentity(t *testing.T) {
	defer goleak.VerifyNone(t)
	_, xopsHome := setupIsolatedRootEnv(t)
	ctx := context.Background()

	cfgYAML := `version: 2
inventory:
  default_identity: id-default
  identities:
    id-default:
      user: ops
      auth:
        kind: agent
  profiles:
    prof-no-ident:
      tags:
        - corp
adhoc_rules:
  - name: corp-vpc
    cidrs:
      - 10.20.0.0/16
    profile: prof-no-ident
`
	writeConfigYAML(t, xopsHome, cfgYAML)

	rt, err := wireRuntime(ctx, cli.EngineInitOptions{}, runtimeModeCLI, strings.NewReader(""), io.Discard)
	if err != nil {
		t.Fatalf("wireRuntime(CLI): %v", err)
	}
	closed := false
	defer func() {
		if !closed {
			_ = rt.Close(ctx)
		}
	}()

	res, err := clikit.RememberConnectedTarget(
		ctx, nil, rt.engine, "alice@10.20.1.5", option.UnsetOptionLayer(),
		clikit.RememberFlags{Enabled: true, NodeID: algebraic.None[inventory.NodeID]()}, true,
	)
	if err != nil {
		t.Fatalf("RememberConnectedTarget: %v", err)
	}
	if len(res.Node().Profiles()) != 1 || res.Node().Profiles()[0].String() != "prof-no-ident" {
		t.Fatalf("保存节点须保留命中模板 prof-no-ident，实际=%v", res.Node().Profiles())
	}
	if res.Identity().User().String() != "alice" || res.Identity().ID().String() == "id-default" {
		t.Fatalf("绝不得错绑 Graph.DefaultIdentity(ops)，期望绑定 alice，实际 id=%s user=%s", res.Identity().ID(), res.Identity().User())
	}
	closed = true
	if cErr := rt.Close(ctx); cErr != nil {
		t.Fatalf("rt.Close: %v", cErr)
	}
	assertZeroRemainingLocks(t, xopsHome)
}

type probeOverrideRunner struct {
	*engine.Engine
	shellRes engine.ShellProbeResult
	privRes  engine.PrivilegeMethod
}

func (r *probeOverrideRunner) ProbeShell(context.Context, engine.ProbeShellRequest) (engine.ShellProbeResult, error) {
	return r.shellRes, nil
}

func (r *probeOverrideRunner) ProbePrivilegeMethod(context.Context, engine.ProbeShellRequest) (engine.PrivilegeMethod, error) {
	return r.privRes, nil
}

// TestE2E_HostsProbePrivilegeSave_R_M7_RealEngine 基于真实 Engine 与落盘 config.yaml 端到端验证 R-M7：
//   - Case 3A（模板持 sudo+PrivilegePasswordRef，探测 sudo）：保存成功、Execution 落盘且保持 Node.Privilege == None（不切断模板密码引用）；
//   - Case 3B 冲突（模板持 sudo+PrivilegePasswordRef，探测 doas）：失败关闭、OK=false/Saved=false、不调用 UpdateNode（Revision 不变）。
func TestE2E_HostsProbePrivilegeSave_R_M7_RealEngine(t *testing.T) {
	defer goleak.VerifyNone(t)
	_, xopsHome := setupIsolatedRootEnv(t)
	ctx := context.Background()

	cfgYAML := `version: 2
vault:
  default_store: offline
  stores:
    offline:
      kind: offline_aead
      path: vault
inventory:
  hosts:
    h-rm7:
      address: 10.40.1.5
      port: 22
  identities:
    id-rm7:
      user: ops
      auth:
        kind: agent
  profiles:
    p-sudo-ref:
      privilege:
        method: sudo
        non_interactive: true
      privilege_password_ref:
        store: offline
        item: prod-sudo
  nodes:
    web-rm7:
      host: h-rm7
      identity: id-rm7
      profiles:
        - p-sudo-ref
`
	writeConfigYAML(t, xopsHome, cfgYAML)

	rt, err := wireRuntime(ctx, cli.EngineInitOptions{}, runtimeModeCLI, strings.NewReader(""), io.Discard)
	if err != nil {
		t.Fatalf("wireRuntime(CLI): %v", err)
	}
	closed := false
	defer func() {
		if !closed {
			_ = rt.Close(ctx)
		}
	}()

	cat, err := i18n.LoadCatalog()
	if err != nil {
		t.Fatalf("LoadCatalog: %v", err)
	}
	posixRes, err := ports.NewShellProbeResult(ports.ShellProbeResultSpec{
		Dialect: execution.DialectPOSIX, Interpreter: execution.InterpreterBash, OSFamily: "linux", ProbeStage: 1,
	})
	if err != nil {
		t.Fatalf("NewShellProbeResult: %v", err)
	}
	nid, _ := inventory.ParseNodeID("web-rm7")

	revAfter3A := assertProbeRM7E2ECase3A(t, ctx, rt.engine, cat, posixRes, nid)
	assertProbeRM7E2ECase3B(t, ctx, rt.engine, cat, posixRes, nid, revAfter3A)

	closed = true
	if cErr := rt.Close(ctx); cErr != nil {
		t.Fatalf("rt.Close: %v", cErr)
	}
	assertZeroRemainingLocks(t, xopsHome)
}

func newProbeOverrideCLIRuntime(eng *engine.Engine, cat *i18n.Catalog, shellRes engine.ShellProbeResult, privRes engine.PrivilegeMethod) (*clikit.Runtime, *bytes.Buffer, *bytes.Buffer) {
	var out, errBuf bytes.Buffer
	rt := &clikit.Runtime{
		Stdin: strings.NewReader(""), Stdout: &out, Stderr: &errBuf,
		ShutdownTimeout: time.Second, Catalog: cat, Localizer: cat.For(domi18n.LocaleEn),
		EngineFactory: func(context.Context, clikit.EngineInitOptions) (clikit.EngineHandle, error) {
			return clikit.EngineHandle{
				Runner: &probeOverrideRunner{Engine: eng, shellRes: shellRes, privRes: privRes},
				Close:  func(context.Context) error { return nil },
			}, nil
		},
	}
	return rt, &out, &errBuf
}

func assertProbeRM7E2ECase3A(
	t *testing.T,
	ctx context.Context,
	eng *engine.Engine,
	cat *i18n.Catalog,
	posixRes engine.ShellProbeResult,
	nid inventory.NodeID,
) engine.Revision {
	t.Helper()
	cliRT, out, errBuf := newProbeOverrideCLIRuntime(eng, cat, posixRes, engine.PrivilegeMethodSudo)
	if code := cmdasset.RunHosts(ctx, cliRT, []string{"probe", "web-rm7", "--privilege", "--save", "--json"}); code != clikit.ExitOK {
		t.Fatalf("Case 3A hosts probe --privilege --save 失败: code=%d stdout=%q stderr=%q", code, out.String(), errBuf.String())
	}
	savedNode, revAfter3A, err := eng.GetNode(ctx, nid, engine.InventoryQueryRequest{})
	if err != nil {
		t.Fatalf("GetNode(after 3A): %v", err)
	}
	if savedNode.Privilege().IsSome() {
		t.Fatalf("Case 3A 必须保持 Node.Privilege == None，实际=%v", savedNode.Privilege())
	}
	if lp, ok := savedNode.Execution().Get(); !ok || lp.Dialect() != execution.DialectPOSIX {
		t.Fatalf("Case 3A 须保存探测到的 POSIX Execution: ok=%v lp=%v", ok, lp)
	}
	return revAfter3A
}

func assertProbeRM7E2ECase3B(
	t *testing.T,
	ctx context.Context,
	eng *engine.Engine,
	cat *i18n.Catalog,
	posixRes engine.ShellProbeResult,
	nid inventory.NodeID,
	revBefore engine.Revision,
) {
	t.Helper()
	cliRT, out, _ := newProbeOverrideCLIRuntime(eng, cat, posixRes, engine.PrivilegeMethodDoas)
	if code := cmdasset.RunHosts(ctx, cliRT, []string{"probe", "web-rm7", "--privilege", "--save", "--json"}); code == clikit.ExitOK {
		t.Fatalf("Case 3B 冲突不得返回 ExitOK: stdout=%q", out.String())
	}
	if !strings.Contains(out.String(), `"ok":false`) || strings.Contains(out.String(), `"saved":true`) ||
		!strings.Contains(out.String(), "p-sudo-ref") || !strings.Contains(out.String(), "offline/prod-sudo") {
		t.Fatalf("Case 3B JSON 报告未体现 OK=false/Saved=false 或冲突详情: %q", out.String())
	}
	_, revAfter3B, err := eng.GetNode(ctx, nid, engine.InventoryQueryRequest{})
	if err != nil {
		t.Fatalf("GetNode(after 3B): %v", err)
	}
	if !revAfter3B.Equal(revBefore) {
		t.Fatalf("Case 3B 冲突严禁落盘修改节点 Revision: before=%s after=%s", revBefore, revAfter3B)
	}
}
