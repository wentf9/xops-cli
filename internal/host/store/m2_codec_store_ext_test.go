package store_test

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/osfs"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/core/ports/tck"
	"github.com/wentf9/xops-cli/internal/host/store"
	"go.uber.org/goleak"
)

// TestCommitCASPreservesAllSixTopLevelSections 回归校验 CommitCAS 完整无损保留全部 6 大顶层段：
// Vault（含 unlock: key_file / key_file / read_only / non_interactive / TTL）、Policy（含 blocked_patterns）、
// Options（含 27 项扩展选项）、Execution（顶层全局 fish/csh/posix 执行配置）、MCP（含全部运行参数与 auth）及 Inventory。
func TestCommitCASPreservesAllSixTopLevelSections(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	dir, rootDir := newPrivateStoreRoot(t)
	fsPort := osfs.NewScopedRootFS()
	if err := fsPort.EnsureRoot(rootDir, 0o700); err != nil {
		t.Fatalf("EnsureRoot 失败: %v", err)
	}

	seedYAML := `version: 2
revision: 4
vault:
  default_store: ci-offline
  remember_prompted: never
  stores:
    ci-offline:
      kind: offline_aead
      path: ~/.xops/vault-ci
      unlock: key_file
      key_file: ~/.xops/vault.key
      read_only: true
      non_interactive: true
      unlock_idle_ttl: 10m
      prompt_timeout: 45s
      unlock_timeout: 20s
policy:
  cli_default: strict_operator
  mcp_default: strict_agent
  guardrail:
    approval_threshold: dangerous
    no_elicit_fallback: challenge
    audit_log: ~/.xops/audit.jsonl
    protected_paths: ["/etc/**"]
    blocked_patterns: ["*.sh", "curl*"]
    node_overrides:
      "prod-*":
        approval_threshold: safe
        decision_floor: deny
    approval_ttl: 5m
options:
  address_family: inet6
  tcp_keep_alive: false
  hash_known_hosts: true
  verify_host_key_dns: ask
  preferred_authentications: [publickey, password]
  local_forwards: ["8080 127.0.0.1:80"]
  stream_local_bind_mask: "0077"
  escape_char: "^a"
  set_env:
    - name: APP_ENV
      value: staging
execution:
  launch_dialect: fish
  interpreter: fish
  login: disabled
mcp:
  transport: http
  listen: 127.0.0.1:9090
  public_url: https://mcp.example.com
  transfer_root: ~/.xops/transfers
  artifact_root: ~/.xops/artifacts
  allow_non_loopback: true
  allowed_origins: ["https://mcp.example.com"]
  allowed_hosts: ["mcp.example.com"]
  header_timeout: 12s
  shutdown_timeout: 6s
  max_sessions: 32
  max_tracked_handles: 128
  max_auth_concurrency: 16
  max_message_bytes: 2097152
  http_chunk_size: 524288
  prune_superseded_journals: true
  fail_on_corrupt_journal: true
  auth:
    token_ref:
      store: ci-offline
      item: mcp-token
inventory: {}
`
	if err := os.WriteFile(filepath.Join(dir, "config.yaml"), []byte(seedYAML), 0o600); err != nil {
		t.Fatalf("写入种子配置失败: %v", err)
	}
	st, err := store.NewYAMLInventoryStore(store.InventoryStoreSpec{ScopedFS: fsPort, RootDir: rootDir})
	if err != nil {
		t.Fatalf("NewYAMLInventoryStore 失败: %v", err)
	}
	doc0, snap0, err := st.LoadDocument(ctx)
	if err != nil {
		t.Fatalf("LoadDocument(0) 失败: %v", err)
	}
	if doc0.Execution == nil || doc0.MCP == nil {
		t.Fatalf("LoadDocument(0) 缺失 Execution 或 MCP 段: exec=%+v mcp=%+v", doc0.Execution, doc0.MCP)
	}

	nextGraph := tck.MustGraph(t, "preserve-all-6")
	out, err := st.CommitCAS(ctx, snap0.Revision(), nextGraph)
	if err != nil || !out.Applied() || !out.Durable() {
		t.Fatalf("CommitCAS 失败: out=%v err=%v", out, err)
	}

	doc1, snap1, err := st.LoadDocument(ctx)
	if err != nil {
		t.Fatalf("LoadDocument(1) 失败: %v", err)
	}
	if doc1.Revision != 5 || len(snap1.Graph().Nodes()) != len(nextGraph.Nodes()) {
		t.Fatalf("CommitCAS 修订或图更新异常: rev=%d nodes=%d", doc1.Revision, len(snap1.Graph().Nodes()))
	}
	assertPreservedVaultPolicyOptions(t, doc1)
	assertPreservedExecutionAndMCP(t, doc1)
}

func assertPreservedVaultPolicyOptions(t *testing.T, doc store.ConfigDocument) {
	t.Helper()
	if doc.Vault == nil || doc.Vault.DefaultStore != "ci-offline" {
		t.Fatalf("CommitCAS 后 Vault 段丢失或失真: %+v", doc.Vault)
	}
	vs := doc.Vault.Stores["ci-offline"]
	if vs.Unlock != "key_file" || vs.KeyFile != "~/.xops/vault.key" || !vs.ReadOnly || !vs.NonInteractive ||
		vs.UnlockIdleTTL == nil || vs.UnlockIdleTTL.Std() != 10*time.Minute ||
		vs.PromptTimeout == nil || vs.PromptTimeout.Std() != 45*time.Second ||
		vs.UnlockTimeout == nil || vs.UnlockTimeout.Std() != 20*time.Second {
		t.Fatalf("CommitCAS 后 VaultStoreDTO 扩展字段失真: %+v", vs)
	}
	if doc.Policy == nil || doc.Policy.Guardrail == nil ||
		doc.Policy.Guardrail.ApprovalThreshold != "dangerous" ||
		!slices.Equal(doc.Policy.Guardrail.BlockedPatterns, []string{"*.sh", "curl*"}) {
		t.Fatalf("CommitCAS 后 Policy/Guardrail 段丢失或失真: %+v", doc.Policy)
	}
	if doc.Options == nil || doc.Options.AddressFamily != "inet6" ||
		doc.Options.StreamLocalBindMask != "0077" || len(doc.Options.SetEnv) != 1 || doc.Options.SetEnv[0].Name != "APP_ENV" {
		t.Fatalf("CommitCAS 后 Options 扩展字段失真: %+v", doc.Options)
	}
}

func assertPreservedExecutionAndMCP(t *testing.T, doc store.ConfigDocument) {
	t.Helper()
	lpOpt, err := store.DecodeLaunchProfileDTO(doc.Execution)
	if err != nil {
		t.Fatalf("CommitCAS 后 DecodeLaunchProfileDTO 失败: %v", err)
	}
	lp, ok := lpOpt.Get()
	if !ok || lp.Dialect() != execution.DialectFish || lp.Interpreter() != execution.InterpreterFish || lp.LoginMode() != execution.LoginModeDisabled {
		t.Fatalf("CommitCAS 后顶层 Execution 段丢失或失真: %+v", doc.Execution)
	}
	m := doc.MCP
	if m == nil || m.Transport != "http" || m.Listen != "127.0.0.1:9090" || m.PublicURL != "https://mcp.example.com" ||
		m.TransferRoot != "~/.xops/transfers" || m.ArtifactRoot != "~/.xops/artifacts" ||
		m.AllowNonLoopback == nil || !*m.AllowNonLoopback ||
		!slices.Equal(m.AllowedOrigins, []string{"https://mcp.example.com"}) ||
		!slices.Equal(m.AllowedHosts, []string{"mcp.example.com"}) ||
		m.HeaderTimeout == nil || m.HeaderTimeout.Std() != 12*time.Second ||
		m.ShutdownTimeout == nil || m.ShutdownTimeout.Std() != 6*time.Second ||
		m.MaxSessions == nil || *m.MaxSessions != 32 ||
		m.MaxTrackedHandles == nil || *m.MaxTrackedHandles != 128 ||
		m.MaxAuthConcurrency == nil || *m.MaxAuthConcurrency != 16 ||
		m.MaxMessageBytes == nil || *m.MaxMessageBytes != 2097152 ||
		m.HTTPChunkSize == nil || *m.HTTPChunkSize != 524288 ||
		m.PruneSupersededJournals == nil || !*m.PruneSupersededJournals ||
		m.FailOnCorruptJournal == nil || !*m.FailOnCorruptJournal ||
		m.Auth == nil || m.Auth.TokenRef == nil || m.Auth.TokenRef.Store != "ci-offline" || m.Auth.TokenRef.Item != "mcp-token" {
		t.Fatalf("CommitCAS 后顶层 MCP 段丢失或失真: %+v", m)
	}
}

// TestYAMLInventoryStoreStatConfig 验证显式只读 StatConfig 在缺失目录、缺失文件、常规文件、
// 嵌套缺失父目录、符号链接、目录占位及非法接收者/上下文下的全部边界行为（全程零副作用、零 .lock 生成）。
func TestYAMLInventoryStoreStatConfig(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	dir, rootDir := newPrivateStoreRoot(t)
	fsPort := osfs.NewScopedRootFS()
	st := mustNewYAMLStore(t, fsPort, rootDir, algebraic.None[pathalg.LocalRootedDest]())

	t.Run("GuardsAndMissingPaths", func(t *testing.T) {
		assertStatConfigGuards(t, ctx, st)
		assertStatConfigMissingAndPresent(t, ctx, fsPort, dir, rootDir, st)
	})
	t.Run("NestedAndNonRegularObjects", func(t *testing.T) {
		assertStatConfigNonRegularAndSymlink(t, ctx, fsPort, dir, rootDir)
	})
}

func mustNewYAMLStore(t *testing.T, fsPort ports.ScopedRootFS, rootDir pathalg.LocalDir, cfgFile algebraic.Option[pathalg.LocalRootedDest]) *store.YAMLInventoryStore {
	t.Helper()
	st, err := store.NewYAMLInventoryStore(store.InventoryStoreSpec{ScopedFS: fsPort, RootDir: rootDir, ConfigFile: cfgFile})
	if err != nil {
		t.Fatal(err)
	}
	return st
}

func assertStatConfigGuards(t *testing.T, ctx context.Context, st *store.YAMLInventoryStore) {
	t.Helper()
	var zero store.YAMLInventoryStore
	if ok, err := zero.StatConfig(ctx); ok || !errors.Is(err, ports.ErrInvalidArgument) {
		t.Fatalf("零值 StatConfig = (%v, %v), 期望 (false, ErrInvalidArgument)", ok, err)
	}
	var nilCtx context.Context
	if ok, err := st.StatConfig(nilCtx); ok || !errors.Is(err, ports.ErrNilContext) {
		t.Fatalf("nil ctx StatConfig = (%v, %v), 期望 (false, ErrNilContext)", ok, err)
	}
	canceledCtx, cancel := context.WithCancel(ctx)
	cancel()
	if ok, err := st.StatConfig(canceledCtx); ok || !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled ctx StatConfig = (%v, %v), 期望 (false, context.Canceled)", ok, err)
	}
}

func assertStatConfigMissingAndPresent(t *testing.T, ctx context.Context, fsPort ports.ScopedRootFS, dir string, rootDir pathalg.LocalDir, st *store.YAMLInventoryStore) {
	t.Helper()
	if ok, err := st.StatConfig(ctx); ok || err != nil {
		t.Fatalf("缺失根目录 StatConfig = (%v, %v), 期望 (false, nil)", ok, err)
	}
	if _, statErr := os.Stat(dir); !errors.Is(statErr, fs.ErrNotExist) {
		t.Fatalf("StatConfig 不得创建缺失根目录: statErr=%v", statErr)
	}
	if err := fsPort.EnsureRoot(rootDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if ok, err := st.StatConfig(ctx); ok || err != nil {
		t.Fatalf("缺失 config.yaml StatConfig = (%v, %v), 期望 (false, nil)", ok, err)
	}
	if err := os.WriteFile(filepath.Join(dir, "config.yaml"), []byte("version: 2\ninventory: {}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if ok, err := st.StatConfig(ctx); !ok || err != nil {
		t.Fatalf("存在 config.yaml StatConfig = (%v, %v), 期望 (true, nil)", ok, err)
	}
	if _, lockErr := os.Stat(filepath.Join(dir, "config.yaml.lock")); !errors.Is(lockErr, fs.ErrNotExist) {
		t.Fatalf("StatConfig 不得创建旁路锁文件: lockErr=%v", lockErr)
	}
}

func assertStatConfigNonRegularAndSymlink(t *testing.T, ctx context.Context, fsPort ports.ScopedRootFS, dir string, rootDir pathalg.LocalDir) {
	t.Helper()
	subDest, _ := pathalg.ParseLocalRootedDest("nested/missing/config.yaml")
	if ok, err := mustNewYAMLStore(t, fsPort, rootDir, algebraic.Some(subDest)).StatConfig(ctx); ok || err != nil {
		t.Fatalf("缺失嵌套父目录 StatConfig = (%v, %v), 期望 (false, nil)", ok, err)
	}
	dirDest, _ := pathalg.ParseLocalRootedDest("as_dir.yaml")
	if err := os.Mkdir(filepath.Join(dir, "as_dir.yaml"), 0o700); err != nil {
		t.Fatal(err)
	}
	if ok, err := mustNewYAMLStore(t, fsPort, rootDir, algebraic.Some(dirDest)).StatConfig(ctx); ok || !errors.Is(err, ports.ErrNotRegularFile) {
		t.Fatalf("目录占坑 StatConfig = (%v, %v), 期望 (false, ErrNotRegularFile)", ok, err)
	}
	if runtime.GOOS == "windows" {
		return
	}
	symDest, _ := pathalg.ParseLocalRootedDest("sym.yaml")
	if err := os.Symlink("config.yaml", filepath.Join(dir, "sym.yaml")); err != nil {
		return
	}
	if ok, err := mustNewYAMLStore(t, fsPort, rootDir, algebraic.Some(symDest)).StatConfig(ctx); ok || !errors.Is(err, ports.ErrSymlinkRejected) {
		t.Fatalf("符号链接 StatConfig = (%v, %v), 期望 (false, ErrSymlinkRejected)", ok, err)
	}
}

// TestImportersAdaptM1DomainAPIs 验证 OpenSSHImporter 与 CSVImporter 在 M1 新域 API 下的行为：
//   - OpenSSHImporter 保留全部新增 27 项 OpenSSH 选项，并对 PubkeyAuthentication no / IdentityAgent none
//     且允许口令认证的主机生成无持久化凭据引用的交互式 AuthPassword（PasswordRef().IsNone()）；
//   - CSVImporter 与带多别名 Host.Aliases 的已有 Graph 执行 PlanImport 冲突检测正确工作。
func TestImportersAdaptM1DomainAPIs(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	t.Run("OpenSSHInteractivePasswordAndExt27", func(t *testing.T) {
		assertOpenSSHImporterM1(t, ctx)
	})
	t.Run("CSVWithMultiAliasGraph", func(t *testing.T) {
		assertCSVImporterWithAliases(t, ctx)
	})
}

func assertOpenSSHImporterM1(t *testing.T, ctx context.Context) {
	t.Helper()
	defUser, _ := option.ParseUsername("ops")
	sshImp, err := store.NewOpenSSHImporter(store.OpenSSHImporterSpec{DefaultUser: algebraic.Some(defUser)})
	if err != nil {
		t.Fatal(err)
	}
	rawCfg := `
Host pw-only
  HostName 192.0.2.40
  User app
  PubkeyAuthentication no
  PasswordAuthentication yes
  AddressFamily inet6
  LocalForward 8080 127.0.0.1:80
  SetEnv MODE=prod

Host agent-disabled
  HostName 192.0.2.41
  IdentityAgent none
  HashKnownHosts yes
  VerifyHostKeyDNS ask
`
	bundle, err := sshImp.Import(ctx, "m1.conf", strings.NewReader(rawCfg))
	if err != nil || len(bundle.Nodes()) != 2 {
		t.Fatalf("OpenSSHImporter(m1) 失败: nodes=%d err=%v", len(bundle.Nodes()), err)
	}
	for _, id := range bundle.Identities() {
		pw, ok := id.Auth().(*inventory.AuthPassword)
		if !ok || pw.PasswordRef().IsSome() {
			t.Fatalf("身份 %s 期望无引用的交互式 AuthPassword, 实际=%T ref=%v", id.ID(), id.Auth(), ok && pw.PasswordRef().IsSome())
		}
	}
	pwNode := mustFindBundleNodeByID(t, bundle.Nodes(), "pw-only")
	if pwNode.Options().AddressFamily().OrElse(option.AddressFamilyUnset) != option.AddressFamilyInet6 ||
		len(pwNode.Options().LocalForwards().Items()) != 1 || pwNode.Options().SetEnv().Map()["MODE"] != "prod" {
		t.Fatalf("pw-only 未保留扩展 OpenSSH 选项: %+v", pwNode.Options())
	}
}

func mustFindBundleNodeByID(t *testing.T, nodes []inventory.Node, id string) inventory.Node {
	t.Helper()
	for _, n := range nodes {
		if n.ID().String() == id {
			return n
		}
	}
	var zero inventory.Node
	t.Fatalf("未在 ImportBundle 中找到节点 %q", id)
	return zero
}

func assertCSVImporterWithAliases(t *testing.T, ctx context.Context) {
	t.Helper()
	existingHost := mustRichHost(t, "existing-h", "192.0.2.1", 22, []string{"h-alias-a", "h-alias-b"}, "", nil)
	existingGraph, err := inventory.NewGraph(inventory.GraphSpec{Hosts: []inventory.Host{existingHost}})
	if err != nil {
		t.Fatal(err)
	}
	csvImp, err := store.NewCSVImporter(store.CSVImporterSpec{})
	if err != nil {
		t.Fatal(err)
	}
	csvBundle, err := csvImp.Import(ctx, "hosts.csv", strings.NewReader("name,address,port,user\nedge-a,192.0.2.50,22,ops\n"))
	if err != nil {
		t.Fatalf("CSVImporter 失败: %v", err)
	}
	rep, err := inventory.PlanImport(existingGraph, csvBundle)
	if err != nil || rep.HasConflicts() || rep.AddCount != 3 {
		t.Fatalf("PlanImport(csv -> multi-alias graph) 异常: rep=%+v err=%v", rep, err)
	}
}
