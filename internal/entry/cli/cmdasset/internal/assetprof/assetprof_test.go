package assetprof_test

import (
	"errors"
	"testing"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/internal/entry/cli/cliflag"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/entry/cli/cmdasset/internal/assetfmt"
	"github.com/wentf9/xops-cli/internal/entry/cli/cmdasset/internal/assetprof"
)

func TestIdentityFlagsAndAuthMethodBuilders(t *testing.T) {
	defer goleak.VerifyNone(t)

	flags, err := assetprof.ParseIdentityUpsertFlags(assetfmt.HostsLeafSpec("add-identity"), []string{
		"--id", "id-ops",
		"--user", "deploy",
		"--auth-kind", "password",
		"--password-ref", "offline/pw-ops",
		"--tags", "prod,web",
		"--gc-old-secrets",
		"--sync-node-ids",
	})
	if err != nil {
		t.Fatalf("ParseIdentityUpsertFlags 失败: %v", err)
	}
	req, err := assetprof.BuildIdentityMutationRequest(flags)
	if err != nil {
		t.Fatalf("BuildIdentityMutationRequest 失败: %v", err)
	}
	if req.Identity.ID().String() != "id-ops" || req.Identity.User().String() != "deploy" ||
		req.Identity.Auth().Kind() != inventory.AuthMethodKindPassword ||
		!req.GCUnreferencedOldSecrets || !req.SyncDerivedNodeIDs {
		t.Fatalf("身份请求字段异常: %+v", req)
	}

	if _, err := assetprof.BuildAuthMethod(assetprof.AuthMethodFlags{AuthKind: "bogus"}); !errors.Is(err, clikit.ErrUsage) {
		t.Fatalf("非法 auth-kind 期望 ErrUsage, 实际=%v", err)
	}

	// R-N9 回归：调用方传入更窄 spec 时，未在 spec 注册的标志必须由 cliflag.Parse 失败关闭拒绝。
	narrowIdentSpec := cliflag.CommandSpec{
		Name:        "narrow-identity",
		StopPolicy:  cliflag.StopAtDash,
		AllowCommon: true,
		Flags:       []cliflag.FlagDef{{ID: "id", Long: "id", Kind: cliflag.FlagValue}},
	}
	if _, err := assetprof.ParseIdentityUpsertFlags(narrowIdentSpec, []string{"--id", "id-ops", "--sync-node-ids"}); !errors.Is(err, clikit.ErrUsage) {
		t.Fatalf("窄 spec 拒绝未注册标志 --sync-node-ids 期望 ErrUsage, 实际=%v", err)
	}
}

func TestNodeUpsertFlagsValidationAndInlineBundleDraft(t *testing.T) {
	defer goleak.VerifyNone(t)

	addNodeSpec := assetfmt.HostsLeafSpec("add-node")
	flags, err := assetprof.ParseNodeUpsertFlags(addNodeSpec, []string{
		"--id", "web-1",
		"--address", "192.0.2.10:2222",
		"--user", "ops",
		"--tags", "prod",
	})
	if err != nil {
		t.Fatalf("ParseNodeUpsertFlags 失败: %v", err)
	}
	if err := assetprof.ValidateNodeUpsertFlagMode(false, flags); err != nil {
		t.Fatalf("合法新建节点标志被拒绝: %v", err)
	}
	draft, err := assetprof.BuildNodeOrBundleDraft(flags, false)
	if err != nil {
		t.Fatalf("BuildNodeOrBundleDraft 失败: %v", err)
	}
	identID, hasIdent := draft.IdentID.Get()
	if !draft.HasBundle || draft.RawHostID.String() != "host-web-1" || !hasIdent || identID.String() != "id-web-1" ||
		draft.InlineEndpoint.Port() != 2222 || draft.InlineUser.String() != "ops" {
		t.Fatalf("内联建档草稿推导异常: %+v", draft)
	}

	// 新建态禁止重命名专属参数，更新态禁止 --verify。
	if err := assetprof.ValidateNodeUpsertFlagMode(false, assetprof.NodeUpsertFlags{NewIDRaw: "web-2"}); !errors.Is(err, clikit.ErrUsage) {
		t.Fatalf("新建态 --new-id 期望 ErrUsage, 实际=%v", err)
	}
	if err := assetprof.ValidateNodeUpsertFlagMode(true, assetprof.NodeUpsertFlags{Verify: true}); !errors.Is(err, clikit.ErrUsage) {
		t.Fatalf("更新态 --verify 期望 ErrUsage, 实际=%v", err)
	}
	if _, err := assetprof.BuildNodeOrBundleDraft(assetprof.NodeUpsertFlags{IDRaw: "web-1", AddrRaw: "192.0.2.10:22"}, false); !errors.Is(err, clikit.ErrUsage) {
		t.Fatalf("仅传 --address 缺 --user 期望 ErrUsage, 实际=%v", err)
	}

	// R-N9 回归：调用方传入更窄 spec（不含 --new-id）时必须由 ParseNodeUpsertFlags 严格拒绝。
	narrowNodeSpec := cliflag.CommandSpec{
		Name:        "narrow-node",
		StopPolicy:  cliflag.StopAtDash,
		AllowCommon: true,
		Flags:       []cliflag.FlagDef{{ID: "id", Long: "id", Kind: cliflag.FlagValue}},
	}
	if _, err := assetprof.ParseNodeUpsertFlags(narrowNodeSpec, []string{"--id", "web-1", "--new-id", "web-2"}); !errors.Is(err, clikit.ErrUsage) {
		t.Fatalf("窄 spec 拒绝未注册标志 --new-id 期望 ErrUsage, 实际=%v", err)
	}

	assertNodeInlineModeAlignmentAndAuthReject(t)
}

func assertNodeInlineModeAlignmentAndAuthReject(t *testing.T) {
	t.Helper()
	addNodeSpec := assetfmt.HostsLeafSpec("add-node")
	updateNodeSpec := assetfmt.HostsLeafSpec("update-node")
	// Minor #2 回归：放行 `add-node --address ... --identity <existing>` 与仅改地址的 `update-node --id x --address ...`。
	addReuseFlags, err := assetprof.ParseNodeUpsertFlags(addNodeSpec, []string{"--id", "web-reuse", "--address", "192.0.2.20:22", "--identity", "id-existing"})
	if err != nil {
		t.Fatalf("ParseNodeUpsertFlags(add reuse): %v", err)
	}
	addReuseDraft, err := assetprof.BuildNodeOrBundleDraft(addReuseFlags, false)
	if err != nil {
		t.Fatalf("add-node --address --identity <existing> 必须放行: %v", err)
	}
	if !addReuseDraft.HasBundle || addReuseDraft.HasInlineIdentity || !addReuseDraft.ExplicitIdent {
		t.Fatalf("add-node --address --identity 草稿状态异常: %+v", addReuseDraft)
	}
	if gotID, ok := addReuseDraft.IdentID.Get(); !ok || gotID.String() != "id-existing" {
		t.Fatalf("复用身份 ID 失配: ok=%v got=%s", ok, gotID)
	}

	updAddrFlags, err := assetprof.ParseNodeUpsertFlags(updateNodeSpec, []string{"--id", "web-1", "--address", "192.0.2.30:2222"})
	if err != nil {
		t.Fatalf("ParseNodeUpsertFlags(update addr only): %v", err)
	}
	updAddrDraft, err := assetprof.BuildNodeOrBundleDraft(updAddrFlags, true)
	if err != nil {
		t.Fatalf("仅改地址的 update-node --id x --address 必须放行: %v", err)
	}
	if !updAddrDraft.HasBundle || updAddrDraft.HasInlineIdentity || updAddrDraft.ExplicitIdent || updAddrDraft.InlineEndpoint.Port() != 2222 {
		t.Fatalf("仅改地址 update-node 草稿状态异常: %+v", updAddrDraft)
	}

	assertNodeAuthRejectWithoutUser(t, addNodeSpec, updateNodeSpec)
}

func assertNodeAuthRejectWithoutUser(t *testing.T, addNodeSpec, updateNodeSpec cliflag.CommandSpec) {
	t.Helper()
	// Minor #2 回归：无 `--user` 时传任意 `--auth-*` 参数均必须返回 ErrUsage（严禁静默丢弃）。
	for _, tc := range []struct {
		name     string
		spec     cliflag.CommandSpec
		isUpdate bool
		args     []string
	}{
		{"add_profile_with_auth_kind", addNodeSpec, false, []string{"--id", "n1", "--address", "10.0.0.1:22", "--profile", "prod", "--auth-kind", "agent"}},
		{"add_identity_with_key_path", addNodeSpec, false, []string{"--id", "n2", "--address", "10.0.0.1:22", "--identity", "id-1", "--key-path", "/tmp/k"}},
		{"update_addr_with_password_ref", updateNodeSpec, true, []string{"--id", "n3", "--address", "10.0.0.1:22", "--password-ref", "offline/pw"}},
		{"direct_host_with_auth_kind", addNodeSpec, false, []string{"--id", "n4", "--host", "h1", "--auth-kind", "password"}},
	} {
		parsed, pErr := assetprof.ParseNodeUpsertFlags(tc.spec, tc.args)
		if pErr != nil {
			t.Fatalf("ParseNodeUpsertFlags(%s): %v", tc.name, pErr)
		}
		if _, dErr := assetprof.BuildNodeOrBundleDraft(parsed, tc.isUpdate); !errors.Is(dErr, clikit.ErrUsage) {
			t.Fatalf("%s 无 --user 传 --auth-* 期望 ErrUsage，实际=%v", tc.name, dErr)
		}
	}
}
