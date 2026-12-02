package openssh_test

import (
	"context"
	"errors"
	"path/filepath"
	"testing"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/osfs"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/host/openssh"
	"github.com/wentf9/xops-cli/internal/i18n"
	"go.uber.org/goleak"
)

// TestParseConfigFileValidationAndMissingRoot 验证 ParseConfigFile 的参数边界校验与根文件缺失返回 KeyHostPathNotFound。
func TestParseConfigFileValidationAndMissingRoot(t *testing.T) {
	defer goleak.VerifyNone(t)
	cat, err := i18n.LoadCatalog()
	if err != nil {
		t.Fatalf("LoadCatalog 失败: %v", err)
	}
	enLoc, zhLoc := cat.For(domi18n.LocaleEn), cat.For(domi18n.LocaleZh)

	dir := t.TempDir()
	cfgPath := mustSourcePath(t, filepath.Join(dir, "config"))
	readFS := osfs.NewOperatorReadFS()

	var nilCtx context.Context
	if _, err := openssh.ParseConfigFile(nilCtx, openssh.FileParseSpec{Path: cfgPath, ReadFS: readFS}); !errors.Is(err, ports.ErrNilContext) {
		t.Fatalf("nil ctx = %v, 期望 ErrNilContext", err)
	}
	canceledCtx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := openssh.ParseConfigFile(canceledCtx, openssh.FileParseSpec{Path: cfgPath, ReadFS: readFS}); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled ctx = %v, 期望 context.Canceled", err)
	}

	var zeroDir pathalg.LocalDir
	var zeroID ports.LocalIdentityInfo
	for _, spec := range []openssh.FileParseSpec{
		{ReadFS: readFS},
		{Path: cfgPath},
		{Path: cfgPath, ReadFS: readFS, IncludeBaseDir: algebraic.Some(zeroDir)},
		{Path: cfgPath, ReadFS: readFS, LocalIdentity: algebraic.Some(zeroID)},
		{Path: cfgPath, ReadFS: readFS, MaxFileBytes: -1},
		{Path: cfgPath, ReadFS: readFS, MaxFileBytes: 33 << 20},
		{Path: cfgPath, ReadFS: readFS, MaxTotalBytes: -1},
		{Path: cfgPath, ReadFS: readFS, MaxTotalBytes: 65 << 20},
		{Path: cfgPath, ReadFS: readFS, MaxIncludeDepth: -1},
		{Path: cfgPath, ReadFS: readFS, MaxIncludeDepth: 33},
		{Path: cfgPath, ReadFS: readFS, MaxIncludedFiles: -1},
		{Path: cfgPath, ReadFS: readFS, MaxIncludedFiles: 1025},
	} {
		if _, err := openssh.ParseConfigFile(context.Background(), spec); !errors.Is(err, ports.ErrInvalidArgument) {
			t.Fatalf("非法 FileParseSpec(%+v) = %v, 期望 ErrInvalidArgument", spec, err)
		}
	}

	missingPath := mustSourcePath(t, filepath.Join(dir, "nonexistent_ssh_config"))
	_, missErr := openssh.ParseConfigFile(context.Background(), openssh.FileParseSpec{
		Path:   missingPath,
		ReadFS: readFS,
	})
	assertBilingualErrorMatch(t, enLoc, zhLoc, missErr, ports.ErrNotFound,
		"path "+missingPath.String()+" does not exist",
		"路径 "+missingPath.String()+" 不存在")
}

// TestParseConfigFileFollowIncludesDisabled 验证 FollowIncludes=false 时跳过 Include、不要求 ScopedFS/HomeDir，
// 并发射 include_not_followed 双语非致命诊断。
func TestParseConfigFileFollowIncludesDisabled(t *testing.T) {
	defer goleak.VerifyNone(t)
	cat, err := i18n.LoadCatalog()
	if err != nil {
		t.Fatalf("LoadCatalog 失败: %v", err)
	}
	enLoc, zhLoc := cat.For(domi18n.LocaleEn), cat.For(domi18n.LocaleZh)

	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config")
	writeTestFile(t, filepath.Join(dir, "conf.d", "child.conf"), "Host from-child\n  HostName 10.0.0.9\n")
	writeTestFile(t, cfgPath, "Include conf.d/*.conf ~/extra.conf\nHost root-only\n  HostName 10.0.0.1\n  User ops\n")

	res, err := openssh.ParseConfigFile(context.Background(), openssh.FileParseSpec{
		Path:           mustSourcePath(t, cfgPath),
		ReadFS:         osfs.NewOperatorReadFS(),
		FollowIncludes: false,
	})
	if err != nil {
		t.Fatalf("ParseConfigFile(FollowIncludes=false) 失败: %v", err)
	}
	if len(res.Hosts) != 1 || res.Hosts[0].Alias() != "root-only" {
		t.Fatalf("FollowIncludes=false 不应展开子文件主机: hosts=%d", len(res.Hosts))
	}
	if len(res.Diagnostics) != 1 {
		t.Fatalf("诊断数量 = %d, 期望 1: %+v", len(res.Diagnostics), res.Diagnostics)
	}
	d := res.Diagnostics[0]
	if d.Code != "include_not_followed" || d.File != mustSourcePath(t, cfgPath).String() || d.Line != 1 || d.Subject != "conf.d/*.conf" {
		t.Fatalf("include_not_followed 诊断元数据失配: %+v", d)
	}
	assertStreamDiagnosticMatch(t, enLoc, zhLoc, d,
		`line 1: Include "conf.d/*.conf ~/extra.conf" skipped because follow_includes is disabled`,
		`第 1 行：未启用 follow_includes，已跳过 Include "conf.d/*.conf ~/extra.conf"`)
}

// TestParseConfigFileRecursiveIncludeExpansionAndAggregation 验证相对路径、~/（含 LocalIdentity.HomeDir 回退）、
// glob 排序、跨文件 Host * 与同别名 FirstWins 叠加、精确 OriginFile/Line 归属、菱形 Include 放行、
// Match localuser 以及跨全部 Include 文件聚合 []StreamDiagnostic（R-B8）。
func TestParseConfigFileRecursiveIncludeExpansionAndAggregation(t *testing.T) {
	defer goleak.VerifyNone(t)
	rootDir := t.TempDir()
	homeDir := filepath.Join(rootDir, "home")
	sshDir := filepath.Join(homeDir, ".ssh")
	cfgPath := filepath.Join(sshDir, "config")
	prodConf := filepath.Join(sshDir, "conf.d", "01-prod.conf")
	stageConf := filepath.Join(sshDir, "conf.d", "02-stage.conf")
	homeExtra := filepath.Join(homeDir, "extra_ssh", "edge.conf")
	sharedConf := filepath.Join(sshDir, "shared_diamond.conf")

	writeTestFile(t, sharedConf, "Host *\n  ServerAliveCountMax 6\n")
	writeTestFile(t, prodConf, "Include shared_diamond.conf\nCanonicalDomains corp.example\nHost prod-web prod-api\n  HostName %h.prod.internal\n  Port 2201\n")
	writeTestFile(t, stageConf, "Include shared_diamond.conf\nMatch exec \"echo blocked\"\n  User evil\nHost stage-db\n  HostName 10.20.0.5\n")
	writeTestFile(t, homeExtra, "Match canonical all\n  Port 2299\nHost edge-gw\n  HostName 198.51.100.2\n  User edgeops\n")
	writeTestFile(t, cfgPath, `
CanonicalizeHostname yes
Include conf.d/*.conf missing_optional.conf
Include ~/extra_ssh/*.conf

Host prod-web
  Port 2298
  ConnectTimeout 14

Host root-box
  HostName 192.0.2.10

Match localuser tester
  TCPKeepAlive no

Host *
  User defaultops
  ServerAliveInterval 30
  Port 2222
`)

	// HomeDir 故意留空，验证自动回退至 LocalIdentity.HomeDir()，并同时验证 Match localuser tester 生效。
	res, err := openssh.ParseConfigFile(context.Background(), openssh.FileParseSpec{
		Path:           mustSourcePath(t, cfgPath),
		LocalIdentity:  algebraic.Some(mustLocalID(t, homeDir)),
		ReadFS:         osfs.NewOperatorReadFS(),
		ScopedFS:       osfs.NewScopedRootFS(),
		SymlinkPolicy:  pathalg.SymlinkReject,
		FollowIncludes: true,
	})
	if err != nil {
		t.Fatalf("ParseConfigFile(FollowIncludes=true) 失败: %v", err)
	}
	assertRecursiveHosts(t, res.Hosts, map[string]struct {
		file string
		line int
		host string
		port uint16
		user string
	}{
		"prod-web": {mustSourcePath(t, prodConf).String(), 3, "prod-web.prod.internal", 2201, "defaultops"},
		"prod-api": {mustSourcePath(t, prodConf).String(), 3, "prod-api.prod.internal", 2201, "defaultops"},
		"stage-db": {mustSourcePath(t, stageConf).String(), 4, "10.20.0.5", 2222, "defaultops"},
		"edge-gw":  {mustSourcePath(t, homeExtra).String(), 3, "198.51.100.2", 2222, "edgeops"},
		"root-box": {mustSourcePath(t, cfgPath).String(), 10, "192.0.2.10", 2222, "defaultops"},
	})
	// 验证 prod-web 跨文件同名块 FirstWins（先出现的 2201 胜出，后出现的 ConnectTimeout=14 补全，OriginFile 保持首次声明文件）。
	prodWeb := mustFindParsedHost(t, res.Hosts, "prod-web")
	if prodWeb.Layer().ConnectTimeout().OrElse(algebraic.ZeroDuration()).Std().Seconds() != 14 {
		t.Fatalf("prod-web 跨文件同名块合并未补全 ConnectTimeout=14: %v", prodWeb.Layer().ConnectTimeout())
	}
	// 验证跨文件 Host * 与 Match localuser tester 合并。
	for _, h := range res.Hosts {
		if h.Layer().ServerAliveCountMax().OrElse(0) != 6 ||
			h.Layer().ServerAliveInterval().OrElse(algebraic.ZeroDuration()).Std().Seconds() != 30 ||
			h.Layer().TCPKeepAlive().OrElse(true) {
			t.Fatalf("主机 %s 跨文件 Host */Match localuser 合并失配: sacm=%v sai=%v ka=%v",
				h.Alias(), h.Layer().ServerAliveCountMax(), h.Layer().ServerAliveInterval(), h.Layer().TCPKeepAlive())
		}
	}
	// 验证跨文件 []StreamDiagnostic 按遭遇序完整聚合且每条携带精确 File 与 Line。
	wantDiags := []struct {
		code string
		file string
		line int
		subj string
	}{
		{"canonicalize_option_ignored", mustSourcePath(t, cfgPath).String(), 2, "CanonicalizeHostname"},
		{"canonicalize_option_ignored", mustSourcePath(t, prodConf).String(), 2, "CanonicalDomains"},
		{"match_exec_ignored", mustSourcePath(t, stageConf).String(), 2, "exec"},
		{"match_canonical_ignored", mustSourcePath(t, homeExtra).String(), 1, "canonical"},
	}
	if len(res.Diagnostics) != len(wantDiags) {
		t.Fatalf("跨文件聚合诊断条数 = %d, 期望 %d: %+v", len(res.Diagnostics), len(wantDiags), res.Diagnostics)
	}
	for i, want := range wantDiags {
		got := res.Diagnostics[i]
		if got.Code != want.code || got.File != want.file || got.Line != want.line || got.Subject != want.subj {
			t.Fatalf("诊断[%d] 失配: got=(%s,%s:%d,%s) want=(%s,%s:%d,%s)",
				i, got.Code, got.File, got.Line, got.Subject, want.code, want.file, want.line, want.subj)
		}
	}
}

func assertRecursiveHosts(t *testing.T, hosts []openssh.ParsedHost, want map[string]struct {
	file string
	line int
	host string
	port uint16
	user string
}) {
	t.Helper()
	if len(hosts) != len(want) {
		t.Fatalf("主机数 = %d, 期望 %d", len(hosts), len(want))
	}
	for _, h := range hosts {
		w, ok := want[h.Alias()]
		if !ok {
			t.Fatalf("非预期主机别名: %q", h.Alias())
		}
		ep, hasEP := h.Endpoint().Get()
		u, hasU := h.User().Get()
		if h.OriginFile() != w.file || h.Line() != w.line || !hasEP ||
			ep.Host().String() != w.host || ep.Port() != w.port || !hasU || u.String() != w.user {
			t.Fatalf("主机 %s 字段失配: file=%q line=%d ep=(%v,%v) user=(%v,%v), want=%+v",
				h.Alias(), h.OriginFile(), h.Line(), ep, hasEP, u, hasU, w)
		}
	}
}

// TestParseConfigFileIncludeGuards 验证 Include 自环/互环、深度、文件数、单文件字节、精确累计总字节边界、
// 缺少 HomeDir 与 nil ScopedFS 护栏。
func TestParseConfigFileIncludeGuards(t *testing.T) {
	defer goleak.VerifyNone(t)
	readFS, scopedFS := osfs.NewOperatorReadFS(), osfs.NewScopedRootFS()
	t.Run("SelfAndMutualCyclesDetected", func(t *testing.T) { verifyIncludeCycles(t, readFS, scopedFS) })
	t.Run("MaxDepthAndFilesExceeded", func(t *testing.T) { verifyIncludeDepthAndFileCount(t, readFS, scopedFS) })
	t.Run("MaxFileBytesAndExactMaxTotalBytes", func(t *testing.T) { verifyIncludeSizeLimits(t, readFS) })
	t.Run("MissingHomeAndNilScopedFS", func(t *testing.T) { verifyIncludeMissingHomeAndScopedFS(t, readFS) })
}

func verifyIncludeCycles(t *testing.T, readFS ports.OperatorReadFS, scopedFS ports.ScopedRootFS) {
	t.Helper()
	dir := t.TempDir()
	selfPath := filepath.Join(dir, "self.conf")
	writeTestFile(t, selfPath, "Include self.conf\nHost s\n  User us\n")
	if _, err := openssh.ParseConfigFile(context.Background(), openssh.FileParseSpec{
		Path: mustSourcePath(t, selfPath), ReadFS: readFS, ScopedFS: scopedFS, FollowIncludes: true,
	}); !errors.Is(err, openssh.ErrIncludeCycle) {
		t.Fatalf("自环 Include = %v, 期望 ErrIncludeCycle", err)
	}

	aPath, bPath := filepath.Join(dir, "a.conf"), filepath.Join(dir, "b.conf")
	writeTestFile(t, aPath, "Include b.conf\nHost a\n  User ua\n")
	writeTestFile(t, bPath, "Include a.conf\nHost b\n  User ub\n")
	if _, err := openssh.ParseConfigFile(context.Background(), openssh.FileParseSpec{
		Path: mustSourcePath(t, aPath), ReadFS: readFS, ScopedFS: scopedFS, FollowIncludes: true,
	}); !errors.Is(err, openssh.ErrIncludeCycle) {
		t.Fatalf("互环 Include = %v, 期望 ErrIncludeCycle", err)
	}
}

func verifyIncludeDepthAndFileCount(t *testing.T, readFS ports.OperatorReadFS, scopedFS ports.ScopedRootFS) {
	t.Helper()
	dir := t.TempDir()
	writeTestFile(t, filepath.Join(dir, "c0.conf"), "Include c1.conf\n")
	writeTestFile(t, filepath.Join(dir, "c1.conf"), "Include c2.conf\n")
	writeTestFile(t, filepath.Join(dir, "c2.conf"), "Host deep\n  User u\n")
	if _, err := openssh.ParseConfigFile(context.Background(), openssh.FileParseSpec{
		Path: mustSourcePath(t, filepath.Join(dir, "c0.conf")), ReadFS: readFS, ScopedFS: scopedFS, FollowIncludes: true, MaxIncludeDepth: 1,
	}); !errors.Is(err, openssh.ErrIncludeDepthExceeded) {
		t.Fatalf("超深 Include = %v, 期望 ErrIncludeDepthExceeded", err)
	}

	writeTestFile(t, filepath.Join(dir, "root.conf"), "Include f1.conf f2.conf\n")
	writeTestFile(t, filepath.Join(dir, "f1.conf"), "Host h1\n  HostName 10.0.0.1\n")
	writeTestFile(t, filepath.Join(dir, "f2.conf"), "Host h2\n  HostName 10.0.0.2\n")
	if _, err := openssh.ParseConfigFile(context.Background(), openssh.FileParseSpec{
		Path: mustSourcePath(t, filepath.Join(dir, "root.conf")), ReadFS: readFS, FollowIncludes: true, MaxIncludedFiles: 2,
	}); !errors.Is(err, ports.ErrLimitExceeded) {
		t.Fatalf("超文件数 Include = %v, 期望 ErrLimitExceeded", err)
	}
}

func verifyIncludeSizeLimits(t *testing.T, readFS ports.OperatorReadFS) {
	t.Helper()
	dir := t.TempDir()
	rootBody := "Include part1.conf part2.conf\n"
	part1Body := "Host h1\n  HostName 10.0.0.1\n  User ops1\n"
	part2Body := "Host h2\n  HostName 10.0.0.2\n  User ops2\n"
	exactTotal := int64(len(rootBody) + len(part1Body) + len(part2Body))
	writeTestFile(t, filepath.Join(dir, "root.conf"), rootBody)
	writeTestFile(t, filepath.Join(dir, "part1.conf"), part1Body)
	writeTestFile(t, filepath.Join(dir, "part2.conf"), part2Body)
	rootP := mustSourcePath(t, filepath.Join(dir, "root.conf"))

	// 精确等于 MaxTotalBytes 时必须成功。
	if res, err := openssh.ParseConfigFile(context.Background(), openssh.FileParseSpec{
		Path: rootP, ReadFS: readFS, FollowIncludes: true, MaxFileBytes: 64, MaxTotalBytes: exactTotal,
	}); err != nil || len(res.Hosts) != 2 {
		t.Fatalf("精确命中 MaxTotalBytes=%d 应成功: hosts=%d err=%v", exactTotal, len(res.Hosts), err)
	}
	// 少 1 字节即触发总字节上限。
	if _, err := openssh.ParseConfigFile(context.Background(), openssh.FileParseSpec{
		Path: rootP, ReadFS: readFS, FollowIncludes: true, MaxFileBytes: 64, MaxTotalBytes: exactTotal - 1,
	}); !errors.Is(err, ports.ErrLimitExceeded) {
		t.Fatalf("累计总字节超 1B = %v, 期望 ErrLimitExceeded", err)
	}
	// 单文件上限拦截。
	if _, err := openssh.ParseConfigFile(context.Background(), openssh.FileParseSpec{
		Path: rootP, ReadFS: readFS, FollowIncludes: true, MaxFileBytes: 32,
	}); !errors.Is(err, ports.ErrLimitExceeded) {
		t.Fatalf("单文件超限 = %v, 期望 ErrLimitExceeded", err)
	}
}

func verifyIncludeMissingHomeAndScopedFS(t *testing.T, readFS ports.OperatorReadFS) {
	t.Helper()
	dir := t.TempDir()
	tildeCfg := filepath.Join(dir, "tilde.conf")
	writeTestFile(t, tildeCfg, "Include ~/sub.conf\n")
	if _, err := openssh.ParseConfigFile(context.Background(), openssh.FileParseSpec{
		Path: mustSourcePath(t, tildeCfg), ReadFS: readFS, FollowIncludes: true,
	}); !errors.Is(err, openssh.ErrInvalidConfig) {
		t.Fatalf("缺少 HomeDir 展开 ~/ = %v, 期望 ErrInvalidConfig", err)
	}

	globCfg := filepath.Join(dir, "glob.conf")
	writeTestFile(t, globCfg, "Include conf.d/*.conf\nHost a\n  Port 22\n")
	if _, err := openssh.ParseConfigFile(context.Background(), openssh.FileParseSpec{
		Path: mustSourcePath(t, globCfg), ReadFS: readFS, FollowIncludes: true,
	}); !errors.Is(err, ports.ErrInvalidArgument) || !errors.Is(err, openssh.ErrInvalidConfig) {
		t.Fatalf("ScopedFS==nil 通配符 Include = %v, 期望同时匹配 ErrInvalidArgument 与 ErrInvalidConfig", err)
	}
}
