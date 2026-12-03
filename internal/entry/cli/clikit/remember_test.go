package clikit

import (
	"context"
	"errors"
	"slices"
	"testing"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/engine"
)

type rememberCaptureClient struct {
	SessionRunner
	resolveReqs  []engine.ResolveTargetRequest
	rememberReqs []engine.RememberTargetRequest
	errs         []error
}

func (c *rememberCaptureClient) ResolveTarget(_ context.Context, req engine.ResolveTargetRequest) (res engine.ResolvedTarget, err error) {
	c.resolveReqs = append(c.resolveReqs, req)
	return res, nil
}

func (c *rememberCaptureClient) RememberTarget(_ context.Context, req engine.RememberTargetRequest) (res engine.RememberTargetResult, err error) {
	idx := len(c.rememberReqs)
	c.rememberReqs = append(c.rememberReqs, req)
	if idx < len(c.errs) && c.errs[idx] != nil {
		return res, c.errs[idx]
	}
	return res, nil
}

type rememberMatrixCase struct {
	name           string
	parts          rememberResolvedParts
	wantProfiles   []inventory.ProfileID
	wantOmitIdent  bool
	wantAuthKind   inventory.AuthMethodKind
	wantUserString string
}

// TestRememberTarget_R_B10_DeterministicSingleSubmitMatrix 验证 ADR-021 R-B10（S1–S6 全矩阵）与零试错单次提交：
//   - S1（未命中 Profile）/ S5（命中但被 INV-E2 剥离）：Profiles==nil，显式提交实际连通 User 与安全 Auth；
//   - S2（命中含 IdentityRef 的 Profile 且无认证覆写）：仅提交一次 Profiles=[P]、User=零值、Auth=nil（若并发 TOCTOU 缺身份直接 fail-closed，绝不二次重试）；
//   - S3/S4（命中无 IdentityRef 的 Profile，无论是否存在 Graph.DefaultIdentity）：单次提交 Profiles=[P] + 实际连通 User + 安全 Auth，绝不错绑 DefaultIdentity；
//   - S6（命中含 IdentityRef 的 Profile 但被 CLI -i 等覆写认证）：单次提交 Profiles=[P] + 实际连通 User + CLI 私钥安全 Auth；
//   - RememberConnectedTarget 调用 ResolveTarget 时正向置位 AllowAdHocRules=true & AllowDNSResolve=true。
func TestRememberTarget_R_B10_DeterministicSingleSubmitMatrix(t *testing.T) {
	defer goleak.VerifyNone(t)

	ctx := context.Background()
	ep, _ := netaddr.ParseEndpoint("10.20.1.5:22")
	userAlice, _ := option.ParseUsername("alice")
	agentAuth, _ := inventory.NewAuthAgent(algebraic.None[inventory.AgentSpec]())
	keySpec, _ := inventory.ParseKeyPathSpec("~/.ssh/id_ed25519")
	keyAuth, _ := inventory.NewAuthPrivateKey(algebraic.NewNonEmpty(keySpec), algebraic.None[inventory.KeyPassphraseBinding](), nil)
	profWithID, _ := inventory.ParseProfileID("prof-with-id")
	profNoID, _ := inventory.ParseProfileID("prof-no-id")
	origAdHoc, err := inventory.NewOriginAdHoc(algebraic.None[inventory.NodeID]())
	if err != nil {
		t.Fatalf("NewOriginAdHoc: %v", err)
	}

	cases := []rememberMatrixCase{
		{
			name: "S1_no_profile_matched",
			parts: rememberResolvedParts{
				origin: origAdHoc, endpoint: ep, user: userAlice, auth: agentAuth, hostKeyVerified: true,
			},
			wantProfiles: nil, wantOmitIdent: false, wantAuthKind: inventory.AuthMethodKindAgent, wantUserString: "alice",
		},
		{
			name: "S2_profile_provides_identity",
			parts: rememberResolvedParts{
				origin: origAdHoc, endpoint: ep, user: userAlice, auth: agentAuth, hostKeyVerified: true,
				matchedProfile: algebraic.Some(profWithID), matchedProfileProvidesIdentity: true,
			},
			wantProfiles: []inventory.ProfileID{profWithID}, wantOmitIdent: true,
		},
		{
			name: "S3_S4_profile_without_identity_never_misbinds_default_identity",
			parts: rememberResolvedParts{
				origin: origAdHoc, endpoint: ep, user: userAlice, auth: agentAuth, hostKeyVerified: true,
				matchedProfile: algebraic.Some(profNoID), matchedProfileProvidesIdentity: false,
			},
			wantProfiles: []inventory.ProfileID{profNoID}, wantOmitIdent: false, wantAuthKind: inventory.AuthMethodKindAgent, wantUserString: "alice",
		},
		{
			name: "S5_profile_stripped_by_inv_e2",
			parts: rememberResolvedParts{
				origin: origAdHoc, endpoint: ep, user: userAlice, auth: agentAuth, hostKeyVerified: true,
				matchedProfile: algebraic.None[inventory.ProfileID](), matchedProfileProvidesIdentity: false,
			},
			wantProfiles: nil, wantOmitIdent: false, wantAuthKind: inventory.AuthMethodKindAgent, wantUserString: "alice",
		},
		{
			name: "S6_profile_with_identity_but_cli_key_override",
			parts: rememberResolvedParts{
				origin: origAdHoc, endpoint: ep, user: userAlice, auth: keyAuth, hostKeyVerified: true,
				matchedProfile: algebraic.Some(profWithID), matchedProfileProvidesIdentity: false,
			},
			wantProfiles: []inventory.ProfileID{profWithID}, wantOmitIdent: false, wantAuthKind: inventory.AuthMethodKindPrivateKey, wantUserString: "alice",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) { assertRememberMatrixCase(t, ctx, tc) })
	}
	assertRememberTOCTOUAndResolve(t, ctx, origAdHoc, ep, userAlice, agentAuth, profWithID)
}

func assertRememberMatrixCase(t *testing.T, ctx context.Context, tc rememberMatrixCase) {
	t.Helper()
	c := &rememberCaptureClient{}
	if _, err := submitRememberParts(ctx, c, tc.parts, option.UnsetOptionLayer(), RememberFlags{Enabled: true}); err != nil {
		t.Fatalf("submitRememberParts(%s): %v", tc.name, err)
	}
	if len(c.rememberReqs) != 1 {
		t.Fatalf("%s 必须单次提交，实际调用=%d", tc.name, len(c.rememberReqs))
	}
	got := c.rememberReqs[0]
	if !slices.Equal(got.Profiles, tc.wantProfiles) {
		t.Fatalf("%s Profiles 失配: got=%v want=%v", tc.name, got.Profiles, tc.wantProfiles)
	}
	if tc.wantOmitIdent {
		if got.Auth != nil || got.User.IsValid() {
			t.Fatalf("%s 模板提供身份时必须省略 User/Auth: user=%q auth=%v", tc.name, got.User, got.Auth)
		}
		return
	}
	if got.User.String() != tc.wantUserString || got.Auth == nil || got.Auth.Kind() != tc.wantAuthKind {
		t.Fatalf("%s 实际连通身份失配: user=%q auth=%v wantUser=%q wantKind=%v", tc.name, got.User, got.Auth, tc.wantUserString, tc.wantAuthKind)
	}
}

func assertRememberTOCTOUAndResolve(
	t *testing.T,
	ctx context.Context,
	origAdHoc inventory.NodeOrigin,
	ep netaddr.Endpoint,
	userAlice option.Username,
	agentAuth inventory.AuthMethod,
	profWithID inventory.ProfileID,
) {
	t.Helper()
	// TOCTOU 失败关闭：S2 路径下若 Core 返回 ErrMissingAssetRef，必须单次直接返回错误、严禁静默重试。
	cTOCTOU := &rememberCaptureClient{errs: []error{inventory.ErrMissingAssetRef}}
	s2Parts := rememberResolvedParts{
		origin: origAdHoc, endpoint: ep, user: userAlice, auth: agentAuth, hostKeyVerified: true,
		matchedProfile: algebraic.Some(profWithID), matchedProfileProvidesIdentity: true,
	}
	if _, err := submitRememberParts(ctx, cTOCTOU, s2Parts, option.UnsetOptionLayer(), RememberFlags{Enabled: true}); !errors.Is(err, inventory.ErrMissingAssetRef) || len(cTOCTOU.rememberReqs) != 1 {
		t.Fatalf("TOCTOU 缺身份必须单次失败关闭且不重试: calls=%d err=%v", len(cTOCTOU.rememberReqs), err)
	}

	// RememberConnectedTarget 显式置 AllowAdHocRules=true & AllowDNSResolve=true（零值 ResolvedTarget 下 fail-closed 返回错）。
	cResolve := &rememberCaptureClient{}
	if _, err := RememberConnectedTarget(ctx, nil, cResolve, "10.20.1.5", option.UnsetOptionLayer(), RememberFlags{Enabled: true}, true); err == nil {
		t.Fatalf("零值 ResolvedTarget 下应 fail-closed")
	}
	if len(cResolve.resolveReqs) != 1 || !cResolve.resolveReqs[0].AllowAdHocRules || !cResolve.resolveReqs[0].AllowDNSResolve {
		t.Fatalf("RememberConnectedTarget 必须置 AllowAdHocRules=true & AllowDNSResolve=true: %+v", cResolve.resolveReqs)
	}
}
