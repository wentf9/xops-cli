package cmdasset_test

import (
	"bytes"
	"context"
	jsonv2 "encoding/json/v2"
	"strings"
	"testing"
	"time"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/entry/cli/cmdasset"
	"github.com/wentf9/xops-cli/internal/entry/cli/cmdasset/internal/assetprof"
	"github.com/wentf9/xops-cli/internal/i18n"
)

type argParserStub struct {
	assetStub
	factoryCalls  int
	lastResolve   engine.ResolveTargetRequest
	lastProbe     engine.ProbeShellRequest
	probePrivCall int
	lastDelNode   engine.DeleteAssetRequest
	lastDelProf   engine.DeleteAssetRequest
	lastGetProf   inventory.ProfileID
	lastListProf  int
	lastDelSecret engine.DeleteSecretRequest
	profiles      []inventory.Profile
}

var (
	_ clikit.HostProbeClient        = (*argParserStub)(nil)
	_ clikit.InventoryProfileClient = (*argParserStub)(nil)
)

func (s *argParserStub) ResolveTarget(_ context.Context, req engine.ResolveTargetRequest) (res engine.ResolvedTarget, err error) {
	s.lastResolve = req
	return res, nil
}

func (s *argParserStub) ProbeShell(_ context.Context, req engine.ProbeShellRequest) (res engine.ShellProbeResult, err error) {
	s.lastProbe = req
	return res, nil
}

func (s *argParserStub) ProbePrivilegeMethod(_ context.Context, _ engine.ProbeShellRequest) (engine.PrivilegeMethod, error) {
	s.probePrivCall++
	return engine.PrivilegeMethodSudo, nil
}

func (s *argParserStub) DeleteNode(_ context.Context, req engine.DeleteAssetRequest) (res engine.MutationResult, err error) {
	s.lastDelNode = req
	return res, nil
}

func (s *argParserStub) DeleteSecret(_ context.Context, req engine.DeleteSecretRequest) error {
	s.lastDelSecret = req
	return nil
}

func (s *argParserStub) GetProfile(_ context.Context, id inventory.ProfileID, _ engine.InventoryQueryRequest) (p inventory.Profile, rev engine.Revision, err error) {
	s.lastGetProf = id
	for _, item := range s.profiles {
		if item.ID().Equal(id) {
			return item, rev, nil
		}
	}
	return p, rev, engine.ErrNotFound
}

func (s *argParserStub) ListProfiles(_ context.Context, _ engine.InventoryQueryRequest) (out []inventory.Profile, rev engine.Revision, err error) {
	s.lastListProf++
	return s.profiles, rev, nil
}

func (s *argParserStub) CreateProfile(_ context.Context, _ engine.ProfileMutationRequest) (res engine.MutationResult, err error) {
	return res, nil
}

func (s *argParserStub) UpdateProfile(_ context.Context, _ engine.ProfileMutationRequest) (res engine.MutationResult, err error) {
	return res, nil
}

func (s *argParserStub) UpsertProfile(_ context.Context, _ engine.ProfileMutationRequest) (res engine.MutationResult, err error) {
	return res, nil
}

func (s *argParserStub) DeleteProfile(_ context.Context, req engine.DeleteAssetRequest) (res engine.MutationResult, err error) {
	s.lastDelProf = req
	return res, nil
}

func (s *argParserStub) SetDefaultIdentity(_ context.Context, _ engine.SetDefaultIdentityRequest) (res engine.MutationResult, err error) {
	return res, nil
}

func newArgParserRuntime(t *testing.T, stub *argParserStub, global clikit.CommonFlags) (*clikit.Runtime, *bytes.Buffer, *bytes.Buffer) {
	t.Helper()
	cat, err := i18n.LoadCatalog()
	if err != nil {
		t.Fatalf("LoadCatalog: %v", err)
	}
	var stdout, stderr bytes.Buffer
	rt := &clikit.Runtime{
		Stdin:           strings.NewReader(""),
		Stdout:          &stdout,
		Stderr:          &stderr,
		Global:          global,
		Catalog:         cat,
		Localizer:       cat.For(domi18n.LocaleEn),
		ShutdownTimeout: time.Second,
		EngineFactory: func(_ context.Context, opts clikit.EngineInitOptions) (clikit.EngineHandle, error) {
			stub.factoryCalls++
			stub.lastInitOpts = opts
			return clikit.EngineHandle{Runner: stub}, nil
		},
	}
	return rt, &stdout, &stderr
}

// TestCmdAsset_HostsResolveAndProbe_OpenSSHLongAliasesAndPrivilegeDistinction 验证 ADR-022 `P3-T2`：
//   - `hosts resolve` 与 `hosts probe` 支持全部 8 项 OpenSSH 长别名、First-Wins/Last-Wins 与 `-lh` 紧贴值；
//   - `--ipv4=false`/`--ipv6=false` 严格拒绝（NoValueEq）；
//   - 精准区分 `hosts probe` 布尔 `--privilege` 与 `hosts add-node` 带值 `--privilege`。
func TestCmdAsset_HostsResolveAndProbe_OpenSSHLongAliasesAndPrivilegeDistinction(t *testing.T) {
	defer goleak.VerifyNone(t)

	// 1) hosts resolve 8 项 OpenSSH 长别名 + -- 透传（`-weird-host`）。
	stub := &argParserStub{}
	rt, _, stderr := newArgParserRuntime(t, stub, clikit.CommonFlags{})
	args := []string{
		"resolve",
		"--port", "2222", "--port", "2299",
		"--user", "ops",
		"--identity", "~/.ssh/id_one", "--identity-file", "~/.ssh/id_two",
		"--jump", "bastion1", "--proxy-jump", "bastion2",
		"--option", "BatchMode=yes",
		"--cipher", "aes256-gcm@openssh.com",
		"--ipv4", "--ipv6",
		"--no-dns",
		"--", "-weird-host",
	}
	if code := cmdasset.RunHosts(context.Background(), rt, args); code != clikit.ExitOK {
		t.Fatalf("hosts resolve 8 长别名失败: code=%d stderr=%q", code, stderr.String())
	}
	assertResolveLongAliases(t, stub.lastResolve)

	// 2) hosts probe 8 项 OpenSSH 长别名 + 布尔 `--privilege` 不吞目标词 + `--` 透传。
	stubProbe := &argParserStub{}
	rtProbe, _, errProbe := newArgParserRuntime(t, stubProbe, clikit.CommonFlags{})
	probeArgs := []string{
		"probe", "--privilege", "--port", "2201", "--user", "deploy",
		"--identity-file", "~/.ssh/id_probe", "--proxy-jump", "jump.internal",
		"--option", "ConnectTimeout=5", "--cipher", "chacha20-poly1305@openssh.com",
		"--ipv4", "--", "-probe-host",
	}
	if code := cmdasset.RunHosts(context.Background(), rtProbe, probeArgs); code != clikit.ExitOK {
		t.Fatalf("hosts probe 8 长别名 + 布尔 --privilege 失败: code=%d stderr=%q", code, errProbe.String())
	}
	if stubProbe.lastProbe.TargetSpec != "-probe-host" || stubProbe.probePrivCall != 1 {
		t.Fatalf("hosts probe 目标或提权探测失配: target=%q privCalls=%d", stubProbe.lastProbe.TargetSpec, stubProbe.probePrivCall)
	}
	if p, ok := stubProbe.lastProbe.CLIOptions.Port().Get(); !ok || p != 2201 {
		t.Fatalf("hosts probe --port 失配: ok=%v port=%d", ok, p)
	}
	if u, ok := stubProbe.lastProbe.CLIOptions.User().Get(); !ok || u.String() != "deploy" {
		t.Fatalf("hosts probe --user 失配: ok=%v user=%s", ok, u)
	}

	// 3) `-lh` 为 `-l` 紧贴值 `"h"`（非 `-h` 混写）；`--ipv4=false`/`--ipv6=false` 拒绝；`add-node --privilege` 缺值报缺值错。
	assertShortAttachedAndPrivilegeDistinction(t)
}

func assertResolveLongAliases(t *testing.T, req engine.ResolveTargetRequest) {
	t.Helper()
	if req.Target != "-weird-host" || req.AllowDNSResolve {
		t.Fatalf("resolve target/dns 失配: target=%q allowDNS=%v", req.Target, req.AllowDNSResolve)
	}
	opts := req.CLIOptions
	if p, ok := opts.Port().Get(); !ok || p != 2222 {
		t.Fatalf("resolve --port First-Wins 失配: ok=%v port=%d", ok, p)
	}
	if u, ok := opts.User().Get(); !ok || u.String() != "ops" {
		t.Fatalf("resolve --user 失配: ok=%v user=%s", ok, u)
	}
	if len(opts.IdentityFiles().RawItems()) != 2 {
		t.Fatalf("resolve --identity/--identity-file 累加失配: %v", opts.IdentityFiles().RawItems())
	}
	if fam, ok := opts.AddressFamily().Get(); !ok || fam != option.AddressFamilyInet6 {
		t.Fatalf("resolve --ipv4 --ipv6 Last-Wins 失配: ok=%v fam=%v", ok, fam)
	}
	if bm, ok := opts.BatchMode().Get(); !ok || !bm {
		t.Fatalf("resolve --option BatchMode=yes 失配: ok=%v bm=%v", ok, bm)
	}
	if opts.Ciphers().IsUnset() || len(opts.Ciphers().Tokens()) == 0 {
		t.Fatal("resolve --cipher 未写入 OptionLayer")
	}
}

func assertShortAttachedAndPrivilegeDistinction(t *testing.T) {
	t.Helper()
	stubLH := &argParserStub{}
	rtLH, _, errLH := newArgParserRuntime(t, stubLH, clikit.CommonFlags{})
	if code := cmdasset.RunHosts(context.Background(), rtLH, []string{"resolve", "-lh", "web-1"}); code != clikit.ExitOK {
		t.Fatalf("hosts resolve -lh web-1 应按 -l 紧贴值 h 解析: code=%d err=%q", code, errLH.String())
	}
	if u, ok := stubLH.lastResolve.CLIOptions.User().Get(); !ok || u.String() != "h" {
		t.Fatalf("-lh 用户名失配: ok=%v user=%q", ok, u.String())
	}

	for _, bad := range [][]string{
		{"resolve", "--ipv4=false", "web-1"},
		{"probe", "--ipv6=false", "web-1"},
		{"add-node", "--id", "n1", "--host", "h1", "--identity", "i1", "--privilege"},
	} {
		stub := &argParserStub{}
		rt, _, _ := newArgParserRuntime(t, stub, clikit.CommonFlags{})
		if code := cmdasset.RunHosts(context.Background(), rt, bad); code != clikit.ExitUsage || stub.factoryCalls != 0 {
			t.Fatalf("hosts %v 期望 ExitUsage 且零触盘: code=%d calls=%d", bad, code, stub.factoryCalls)
		}
	}
}

// TestCmdAsset_ThreeLevelProfilesAndDashAndWhitespaceFailClosed 验证 3 级 `hosts profile ls|show|rm`、
// `creds rm`、`--` 透传、及空串/空白目标 fail-closed。
func TestCmdAsset_ThreeLevelProfilesAndDashAndWhitespaceFailClosed(t *testing.T) {
	defer goleak.VerifyNone(t)

	pid, _ := inventory.ParseProfileID("prof-prod")
	prof, _ := inventory.NewProfile(inventory.ProfileSpec{ID: pid})
	stub := &argParserStub{profiles: []inventory.Profile{prof}}

	// 1) 3 级 `hosts profile ls` / `show` / `rm`（含 `--` 透传）。
	rt1, _, err1 := newArgParserRuntime(t, stub, clikit.CommonFlags{})
	if c := cmdasset.RunHosts(context.Background(), rt1, []string{"profile", "ls"}); c != clikit.ExitOK || stub.lastListProf != 1 {
		t.Fatalf("hosts profile ls 失败: code=%d calls=%d err=%q", c, stub.lastListProf, err1.String())
	}
	rt2, _, err2 := newArgParserRuntime(t, stub, clikit.CommonFlags{})
	if c := cmdasset.RunHosts(context.Background(), rt2, []string{"profile", "show", "--", "prof-prod"}); c != clikit.ExitOK || !stub.lastGetProf.Equal(pid) {
		t.Fatalf("hosts profile show -- prof-prod 失败: code=%d id=%s err=%q", c, stub.lastGetProf, err2.String())
	}
	rt3, _, err3 := newArgParserRuntime(t, stub, clikit.CommonFlags{})
	if c := cmdasset.RunHosts(context.Background(), rt3, []string{"profile", "rm", "--", "prof-prod"}); c != clikit.ExitOK || stub.lastDelProf.ID != "prof-prod" {
		t.Fatalf("hosts profile rm -- prof-prod 失败: code=%d id=%q err=%q", c, stub.lastDelProf.ID, err3.String())
	}

	// 2) `creds rm -- offline/pw` 与 `hosts delete-node -- -weird` 验证 `--` 透传与 `rm` 别名。
	rtVault, _, errVault := newArgParserRuntime(t, stub, clikit.CommonFlags{})
	if c := cmdasset.RunVault(context.Background(), rtVault, []string{"rm", "--", "offline/pw"}); c != clikit.ExitOK || stub.lastDelSecret.Ref.String() != "offline/pw" {
		t.Fatalf("vault rm -- offline/pw 失败: code=%d ref=%s err=%q", c, stub.lastDelSecret.Ref, errVault.String())
	}
	rtDel, _, errDel := newArgParserRuntime(t, stub, clikit.CommonFlags{})
	if c := cmdasset.RunHosts(context.Background(), rtDel, []string{"delete-node", "--", "-weird"}); c != clikit.ExitOK || stub.lastDelNode.ID != "-weird" {
		t.Fatalf("hosts delete-node -- -weird 失败: code=%d id=%q err=%q", c, stub.lastDelNode.ID, errDel.String())
	}

	// 3) 空串/空白目标与 flag-only 命令 `-- extra` 一律 fail-closed（零引擎初始化）。
	assertEmptyTargetAndDashRejections(t)
}

func assertEmptyTargetAndDashRejections(t *testing.T) {
	t.Helper()
	hostBad := [][]string{
		{"probe", ""},
		{"probe", "   "},
		{"probe", "--", ""},
		{"probe", "", "--all"},
		{"resolve", "   "},
		{"resolve", "--", ""},
		{"get", "   "},
		{"delete-node", "   "},
		{"list", "--", "extra"},
		{"profile", "show", "   "},
		{"profile", "rm", "   "},
		{"profile", "ls", "--", "extra"},
	}
	for _, args := range hostBad {
		stub := &argParserStub{}
		rt, _, _ := newArgParserRuntime(t, stub, clikit.CommonFlags{})
		if c := cmdasset.RunHosts(context.Background(), rt, args); c != clikit.ExitUsage || stub.factoryCalls != 0 {
			t.Fatalf("hosts %v 应 fail-closed 返回 ExitUsage 且零触盘: code=%d calls=%d", args, c, stub.factoryCalls)
		}
	}
	for _, args := range [][]string{
		{"import", "--format", "csv", ""},
		{"import", "--format", "csv", "--", "   "},
		{"formats", "--", "extra"},
	} {
		stub := &argParserStub{}
		rt, _, _ := newArgParserRuntime(t, stub, clikit.CommonFlags{})
		if c := cmdasset.RunConfig(context.Background(), rt, args); c != clikit.ExitUsage || stub.factoryCalls != 0 {
			t.Fatalf("config %v 应 fail-closed 返回 ExitUsage 且零触盘: code=%d calls=%d", args, c, stub.factoryCalls)
		}
	}
}

// TestCmdAsset_EffectiveJSONForSpec_ResolveHelpCommon_AndShortHelpCluster 验证 ADR-022 `R-B4` / `R-N6` / `R-N7` / D6：
//   - Global.JSON=true + `--json=false --badflag` 在 hosts/probe/profiles/vault/config 早退均输出纯文本而非 JSON；
//   - 精确叶规格防 `--desc --json` 误判（含 3 级 `hosts profile add`）；
//   - 帮助短路前置 `ResolveHelpCommon`：`--lang fr -h`/`-h --lang fr` 返 ExitUsage、`-h --lang zh` 输出中文帮助、
//     非法业务标志值后跟 `-h` 不阻断帮助；
//   - 独立 `-h` 禁与其他短标志混写（`-hl`/`-vh`/`-hp`/`-hh`）。
func TestCmdAsset_EffectiveJSONForSpec_ResolveHelpCommon_AndShortHelpCluster(t *testing.T) {
	defer goleak.VerifyNone(t)

	assertGlobalJSONOverrideAndDescGuard(t)
	assertResolveHelpCommonMatrix(t)
	assertShortHelpClusterForbidden(t)
}

func assertGlobalJSONOverrideAndDescGuard(t *testing.T) {
	t.Helper()
	globalJSON := clikit.CommonFlags{JSON: true, JSONExplicit: algebraic.Some(true)}
	// 1) Global.JSON=true + --json=false --badflag -> 纯文本 stderr，stdout 必须为空（R-N6）。
	runCases := []struct {
		name string
		fn   func(context.Context, *clikit.Runtime, []string) int
		args []string
	}{
		{"hosts_list", cmdasset.RunHosts, []string{"list", "--json=false", "--badflag"}},
		{"hosts_probe", cmdasset.RunHosts, []string{"probe", "--json=false", "--badflag"}},
		{"hosts_profile_ls", cmdasset.RunHosts, []string{"profile", "ls", "--json=false", "--badflag"}},
		{"vault_status", cmdasset.RunVault, []string{"status", "--json=false", "--badflag"}},
		{"config_import", cmdasset.RunConfig, []string{"import", "--json=false", "--badflag"}},
		{"direct_profiles", func(ctx context.Context, rt *clikit.Runtime, a []string) int {
			return assetprof.RunHostsProfiles(ctx, rt, a, cmdasset.HostsHelpText)
		}, []string{"ls", "--json=false", "--badflag"}},
	}
	for _, tc := range runCases {
		stub := &argParserStub{}
		rt, out, errBuf := newArgParserRuntime(t, stub, globalJSON)
		if c := tc.fn(context.Background(), rt, tc.args); c != clikit.ExitUsage || out.Len() != 0 || errBuf.Len() == 0 {
			t.Fatalf("%s Global.JSON=true + --json=false --badflag 应输出纯文本 stderr: code=%d out=%q err=%q",
				tc.name, c, out.String(), errBuf.String())
		}
	}

	// 2) Global.JSON=true + --json=false 正常路径输出纯文本（EffectiveJSONFromCommon）。
	stubNorm := &argParserStub{}
	rtNorm, outNorm, errNorm := newArgParserRuntime(t, stubNorm, globalJSON)
	if c := cmdasset.RunHosts(context.Background(), rtNorm, []string{"list", "--json=false"}); c != clikit.ExitOK || strings.HasPrefix(strings.TrimSpace(outNorm.String()), "{") {
		t.Fatalf("Global.JSON=true + hosts list --json=false 应输出纯文本: code=%d out=%q err=%q", c, outNorm.String(), errNorm.String())
	}

	// 3) 3 级 `hosts profile add --desc --json --badflag` 不得将 `--desc` 的值 `--json` 误判为 JSON 输出。
	stubDesc := &argParserStub{}
	rtDesc, outDesc, errDesc := newArgParserRuntime(t, stubDesc, clikit.CommonFlags{})
	if c := assetprof.RunHostsProfiles(context.Background(), rtDesc, []string{"add", "--desc", "--json", "--badflag"}, cmdasset.HostsHelpText); c != clikit.ExitUsage || outDesc.Len() != 0 || errDesc.Len() == 0 {
		t.Fatalf("hosts profiles add --desc --json --badflag 应输出纯文本而非 JSON: code=%d out=%q err=%q", c, outDesc.String(), errDesc.String())
	}

	// 4) `hosts probe --privilege --json --badflag` 中 `--privilege` 是布尔标志，不吞 `--json`，必须输出 JSON 信封。
	stubProbeJSON := &argParserStub{}
	rtProbeJSON, outProbeJSON, _ := newArgParserRuntime(t, stubProbeJSON, clikit.CommonFlags{})
	if c := cmdasset.RunHosts(context.Background(), rtProbeJSON, []string{"probe", "--privilege", "--json", "--badflag"}); c != clikit.ExitUsage {
		t.Fatalf("hosts probe --privilege --json --badflag 期望 ExitUsage, got=%d", c)
	}
	var env clikit.ErrorEnvelope
	if err := jsonv2.Unmarshal(outProbeJSON.Bytes(), &env); err != nil || env.OK || env.ErrorCode != "usage_error" {
		t.Fatalf("hosts probe --privilege --json --badflag 应输出 JSON usage_error 信封: err=%v raw=%q", err, outProbeJSON.String())
	}
}

func assertResolveHelpCommonMatrix(t *testing.T) {
	t.Helper()
	// 1) --lang fr -h / -h --lang fr 必须报 ExitUsage 且零触盘（R-N7）。
	invalidHelp := []struct {
		fn   func(context.Context, *clikit.Runtime, []string) int
		args []string
	}{
		{cmdasset.RunHosts, []string{"list", "--lang", "fr", "-h"}},
		{cmdasset.RunHosts, []string{"probe", "-h", "--lang", "fr"}},
		{cmdasset.RunHosts, []string{"profile", "ls", "--lang", "fr", "-h"}},
		{cmdasset.RunHosts, []string{"profile", "-h", "--lang", "fr"}},
		{cmdasset.RunVault, []string{"rewrap", "--lang", "fr", "-h"}},
		{cmdasset.RunConfig, []string{"import", "-h", "--lang", "fr"}},
	}
	for _, tc := range invalidHelp {
		stub := &argParserStub{}
		rt, _, _ := newArgParserRuntime(t, stub, clikit.CommonFlags{})
		if c := tc.fn(context.Background(), rt, tc.args); c != clikit.ExitUsage || stub.factoryCalls != 0 {
			t.Fatalf("非法 --lang 帮助 %v 应返回 ExitUsage 且零触盘: code=%d calls=%d", tc.args, c, stub.factoryCalls)
		}
	}

	// 2) `-h --lang zh` 输出中文帮助，非法业务值后跟 `-h` 不阻断帮助短路（R-N7）。
	validHelp := []struct {
		fn   func(context.Context, *clikit.Runtime, []string) int
		args []string
		want string
	}{
		{cmdasset.RunHosts, []string{"list", "-h", "--lang", "zh"}, "用法："},
		{cmdasset.RunHosts, []string{"probe", "--concurrency", "0", "-h", "--lang", "zh"}, "用法："},
		{cmdasset.RunHosts, []string{"profile", "ls", "-h", "--lang", "zh"}, "用法："},
		{cmdasset.RunVault, []string{"rewrap", "--kdf-time", "0", "-h", "--lang", "zh"}, "用法："},
		{cmdasset.RunConfig, []string{"import", "--symlink-policy", "bogus", "-h", "--lang", "zh"}, "用法："},
	}
	for _, tc := range validHelp {
		stub := &argParserStub{}
		rt, out, errBuf := newArgParserRuntime(t, stub, clikit.CommonFlags{})
		if c := tc.fn(context.Background(), rt, tc.args); c != clikit.ExitOK || stub.factoryCalls != 0 || !strings.Contains(out.String(), tc.want) {
			t.Fatalf("帮助短路 %v 期望 ExitOK 且含 %q: code=%d calls=%d out=%q err=%q",
				tc.args, tc.want, c, stub.factoryCalls, out.String(), errBuf.String())
		}
	}
}

func assertShortHelpClusterForbidden(t *testing.T) {
	t.Helper()
	cases := []struct {
		fn   func(context.Context, *clikit.Runtime, []string) int
		args []string
	}{
		{cmdasset.RunHosts, []string{"resolve", "-hl", "web"}},
		{cmdasset.RunHosts, []string{"resolve", "-4h", "web"}},
		{cmdasset.RunHosts, []string{"probe", "-hp", "web"}},
		{cmdasset.RunHosts, []string{"probe", "-hh", "web"}},
		{cmdasset.RunHosts, []string{"list", "-hh"}},
		{cmdasset.RunVault, []string{"status", "-hh"}},
		{cmdasset.RunConfig, []string{"import", "-hh"}},
	}
	for _, tc := range cases {
		stub := &argParserStub{}
		rt, out, errBuf := newArgParserRuntime(t, stub, clikit.CommonFlags{})
		if c := tc.fn(context.Background(), rt, tc.args); c != clikit.ExitUsage || stub.factoryCalls != 0 || out.Len() != 0 ||
			!strings.Contains(errBuf.String(), "-h cannot be combined with other short flags") {
			t.Fatalf("短簇混写 -h %v 应报 KeyCLIShortHelpNoCluster: code=%d calls=%d out=%q err=%q",
				tc.args, c, stub.factoryCalls, out.String(), errBuf.String())
		}
	}
}
