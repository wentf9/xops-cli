package assetprof_test

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/cliflag"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/entry/cli/cmdasset/internal/assetfmt"
	"github.com/wentf9/xops-cli/internal/entry/cli/cmdasset/internal/assetprof"
	"github.com/wentf9/xops-cli/internal/i18n"
)

func TestIdentityFlagsAndAuthMethodBuilders(t *testing.T) {
	defer goleak.VerifyNone(t)

	flags, err := assetprof.ParseIdentityUpsertFlags(assetfmt.HostsIdentityLeafSpec("add"), false, []string{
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

	updFlags, err := assetprof.ParseIdentityUpsertFlags(assetfmt.HostsIdentityLeafSpec("update"), true, []string{"id-ops", "--desc", "updated"})
	if err != nil {
		t.Fatalf("ParseIdentityUpsertFlags(update pos): %v", err)
	}
	updReq, err := assetprof.BuildUpdateIdentityRequest(updFlags, req.Identity)
	if err != nil {
		t.Fatalf("BuildUpdateIdentityRequest 失败: %v", err)
	}
	if updReq.Identity.User().String() != "deploy" || updReq.Identity.Auth().Kind() != inventory.AuthMethodKindPassword ||
		updReq.Identity.Description() != "updated" || len(updReq.Identity.Tags()) != 2 {
		t.Fatalf("局部更新身份未保留原字段: %+v", updReq.Identity)
	}

	if _, err := assetprof.BuildAuthMethod(assetprof.AuthMethodFlags{AuthKind: "bogus"}); !errors.Is(err, clikit.ErrUsage) {
		t.Fatalf("非法 auth-kind 期望 ErrUsage, 实际=%v", err)
	}

	narrowIdentSpec := cliflag.CommandSpec{
		Name:        "narrow-identity",
		StopPolicy:  cliflag.StopAtDash,
		CommonFlags: cliflag.CommonFlagsFull,
		Flags:       []cliflag.FlagDef{{ID: "id", Long: "id", Kind: cliflag.FlagValue}},
	}
	if _, err := assetprof.ParseIdentityUpsertFlags(narrowIdentSpec, false, []string{"--id", "id-ops", "--sync-node-ids"}); !errors.Is(err, clikit.ErrUsage) {
		t.Fatalf("窄 spec 拒绝未注册标志 --sync-node-ids 期望 ErrUsage, 实际=%v", err)
	}
}

func TestNodeUpsertFlagsValidationAndInlineBundleDraft(t *testing.T) {
	defer goleak.VerifyNone(t)

	addNodeSpec := assetfmt.HostsNodeLeafSpec("add")
	flags, err := assetprof.ParseNodeUpsertFlags(addNodeSpec, false, []string{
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

	if err := assetprof.ValidateNodeUpsertFlagMode(false, assetprof.NodeUpsertFlags{NewIDRaw: "web-2"}); !errors.Is(err, clikit.ErrUsage) {
		t.Fatalf("新建态 --new-id 期望 ErrUsage, 实际=%v", err)
	}
	if err := assetprof.ValidateNodeUpsertFlagMode(true, assetprof.NodeUpsertFlags{Verify: true}); !errors.Is(err, clikit.ErrUsage) {
		t.Fatalf("更新态 --verify 期望 ErrUsage, 实际=%v", err)
	}
	if _, err := assetprof.BuildNodeOrBundleDraft(assetprof.NodeUpsertFlags{IDRaw: "web-1", AddrRaw: "192.0.2.10:22"}, false); !errors.Is(err, clikit.ErrUsage) {
		t.Fatalf("仅传 --address 缺 --user 期望 ErrUsage, 实际=%v", err)
	}

	narrowNodeSpec := cliflag.CommandSpec{
		Name:        "narrow-node",
		StopPolicy:  cliflag.StopAtDash,
		CommonFlags: cliflag.CommonFlagsFull,
		Flags:       []cliflag.FlagDef{{ID: "id", Long: "id", Kind: cliflag.FlagValue}},
	}
	if _, err := assetprof.ParseNodeUpsertFlags(narrowNodeSpec, false, []string{"--id", "web-1", "--new-id", "web-2"}); !errors.Is(err, clikit.ErrUsage) {
		t.Fatalf("窄 spec 拒绝未注册标志 --new-id 期望 ErrUsage, 实际=%v", err)
	}

	assertNodeInlineModeAlignmentAndAuthReject(t)
}

func assertNodeInlineModeAlignmentAndAuthReject(t *testing.T) {
	t.Helper()
	addNodeSpec := assetfmt.HostsNodeLeafSpec("add")
	updateNodeSpec := assetfmt.HostsNodeLeafSpec("update")
	addReuseFlags, err := assetprof.ParseNodeUpsertFlags(addNodeSpec, false, []string{"--id", "web-reuse", "--address", "192.0.2.20:22", "--identity", "id-existing"})
	if err != nil {
		t.Fatalf("ParseNodeUpsertFlags(add reuse): %v", err)
	}
	addReuseDraft, err := assetprof.BuildNodeOrBundleDraft(addReuseFlags, false)
	if err != nil {
		t.Fatalf("node add --address --identity <existing> 必须放行: %v", err)
	}
	if !addReuseDraft.HasBundle || addReuseDraft.HasInlineIdentity || !addReuseDraft.ExplicitIdent {
		t.Fatalf("node add --address --identity 草稿状态异常: %+v", addReuseDraft)
	}
	if gotID, ok := addReuseDraft.IdentID.Get(); !ok || gotID.String() != "id-existing" {
		t.Fatalf("复用身份 ID 失配: ok=%v got=%s", ok, gotID)
	}

	updAddrFlags, err := assetprof.ParseNodeUpsertFlags(updateNodeSpec, true, []string{"--id", "web-1", "--address", "192.0.2.30:2222"})
	if err != nil {
		t.Fatalf("ParseNodeUpsertFlags(update addr only): %v", err)
	}
	updAddrDraft, err := assetprof.BuildNodeOrBundleDraft(updAddrFlags, true)
	if err != nil {
		t.Fatalf("仅改地址的 node update --id x --address 必须放行: %v", err)
	}
	if !updAddrDraft.HasBundle || updAddrDraft.HasInlineIdentity || updAddrDraft.ExplicitIdent || updAddrDraft.InlineEndpoint.Port() != 2222 {
		t.Fatalf("仅改地址 node update 草稿状态异常: %+v", updAddrDraft)
	}

	partialFlags, err := assetprof.ParseNodeUpsertFlags(updateNodeSpec, true, []string{"ubuntu", "--privilege", "sudo"})
	if err != nil {
		t.Fatalf("ParseNodeUpsertFlags(partial privilege): %v", err)
	}
	partialDraft, err := assetprof.BuildNodeOrBundleDraft(partialFlags, true)
	if err != nil {
		t.Fatalf("局部更新 node update ubuntu --privilege sudo 必须放行: %v", err)
	}
	if partialDraft.RawTargetID.String() != "ubuntu" || partialDraft.ExplicitHost || !partialDraft.ExplicitPrivMethod {
		t.Fatalf("局部更新草稿异常: %+v", partialDraft)
	}

	assertNodeAuthRejectWithoutUser(t, addNodeSpec, updateNodeSpec)
}

func assertNodeAuthRejectWithoutUser(t *testing.T, addNodeSpec, updateNodeSpec cliflag.CommandSpec) {
	t.Helper()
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
		parsed, pErr := assetprof.ParseNodeUpsertFlags(tc.spec, tc.isUpdate, tc.args)
		if pErr != nil {
			t.Fatalf("ParseNodeUpsertFlags(%s): %v", tc.name, pErr)
		}
		if _, dErr := assetprof.BuildNodeOrBundleDraft(parsed, tc.isUpdate); !errors.Is(dErr, clikit.ErrUsage) {
			t.Fatalf("%s 无 --user 传 --auth-* 期望 ErrUsage，实际=%v", tc.name, dErr)
		}
	}
}

type captureQuickAddStub struct {
	lastReq engine.UpsertManagedNodeBundleRequest
	called  int
}

func (s *captureQuickAddStub) UpsertManagedNodeBundle(_ context.Context, req engine.UpsertManagedNodeBundleRequest) (res engine.MutationResult, err error) {
	s.called++
	s.lastReq = req
	return res, nil
}

func TestBoundedDerivedIDs_LongNodeID125And128Bytes(t *testing.T) {
	defer goleak.VerifyNone(t)

	cat, err := i18n.LoadCatalog()
	if err != nil {
		t.Fatalf("LoadCatalog: %v", err)
	}
	addNodeSpec := assetfmt.HostsNodeLeafSpec("add")
	for _, longID := range []string{
		"n-" + strings.Repeat("a", 123),
		"n-" + strings.Repeat("b", 126),
	} {
		wantHost := inventory.FormatBoundedDerivedID("host-", longID)
		wantIdent := inventory.FormatBoundedDerivedID("id-", longID)

		flags, pErr := assetprof.ParseNodeUpsertFlags(addNodeSpec, false, []string{
			"--id", longID, "--address", "192.0.2.10:22", "--user", "ops",
		})
		if pErr != nil {
			t.Fatalf("ParseNodeUpsertFlags(%dB): %v", len(longID), pErr)
		}
		draft, dErr := assetprof.BuildNodeOrBundleDraft(flags, false)
		if dErr != nil {
			t.Fatalf("BuildNodeOrBundleDraft(%dB) 失败: %v", len(longID), dErr)
		}
		gotIdent, hasIdent := draft.IdentID.Get()
		if draft.RawHostID.String() != wantHost || !hasIdent || gotIdent.String() != wantIdent {
			t.Fatalf("node add(%dB) 派生 ID 失配: host=%s(want %s) ident=%s(want %s)", len(longID), draft.RawHostID, wantHost, gotIdent, wantIdent)
		}

		stub := &captureQuickAddStub{}
		var outBuf, errBuf bytes.Buffer
		rt := &clikit.Runtime{
			Stdout:  &outBuf,
			Stderr:  &errBuf,
			Catalog: cat,
			EngineFactory: func(context.Context, clikit.EngineInitOptions) (clikit.EngineHandle, error) {
				return clikit.EngineHandle{Inventory: stub}, nil
			},
		}
		code := assetprof.RunHostsAdd(context.Background(), rt, []string{longID, "ops@192.0.2.10:22"}, func(*i18n.Localizer) string { return "" })
		if code != clikit.ExitOK {
			t.Fatalf("RunHostsAdd(%dB) exit=%d stderr=%q", len(longID), code, errBuf.String())
		}
		identEnt, ok := stub.lastReq.Identity.Get()
		if stub.called != 1 || stub.lastReq.Node.ID().String() != longID ||
			stub.lastReq.Host.ID().String() != wantHost || !ok || identEnt.ID().String() != wantIdent ||
			stub.lastReq.SharedRefPolicy != engine.SharedRefPolicyReject {
			t.Fatalf("RunHostsAdd(%dB) 请求异常: called=%d host=%s ident=%s policy=%v",
				len(longID), stub.called, stub.lastReq.Host.ID(), identEnt.ID(), stub.lastReq.SharedRefPolicy)
		}
	}
}
