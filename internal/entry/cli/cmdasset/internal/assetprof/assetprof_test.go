package assetprof_test

import (
	"errors"
	"testing"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/entry/cli/cmdasset/internal/assetprof"
)

func TestIdentityFlagsAndAuthMethodBuilders(t *testing.T) {
	defer goleak.VerifyNone(t)

	flags, err := assetprof.ParseIdentityUpsertFlags([]string{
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
}

func TestNodeUpsertFlagsValidationAndInlineBundleDraft(t *testing.T) {
	defer goleak.VerifyNone(t)

	flags, err := assetprof.ParseNodeUpsertFlags([]string{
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
	if !draft.HasBundle || draft.RawHostID.String() != "host-web-1" || draft.IdentID.String() != "id-web-1" ||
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
}
