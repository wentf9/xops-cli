package assetprof

import (
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/cli/cliflag"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/entry/cli/cmdasset/internal/assetfmt"
	"github.com/wentf9/xops-cli/internal/i18n"
)

// AuthMethodFlags 聚合 CLI 身份创建、节点内联建档与快捷建档共享的认证方式原始参数。
type AuthMethodFlags struct {
	AuthKind   string
	PassRefRaw string
	KeyPaths   []string
	CertPaths  []string
	Passphrase string
	KeyFP      string
	AgentSpec  string
}

// IdentityUpsertFlags 保存 `hosts add-identity` / `hosts update-identity` 解析后的全部标志参数。
type IdentityUpsertFlags struct {
	Common      clikit.CommonFlags
	IDRaw       string
	UserRaw     string
	Auth        AuthMethodFlags
	Desc        string
	Tags        []inventory.Tag
	ExpRevRaw   string
	GCOld       bool
	SyncNodeIDs bool
}

// ParseIdentityUpsertFlags 按调用方透传的精确叶规格 spec 委托 cliflag.Parse 解析 `hosts add-identity` / `hosts update-identity` 的全部标志与认证选项（R-N9）。
func ParseIdentityUpsertFlags(spec cliflag.CommandSpec, args []string) (IdentityUpsertFlags, error) {
	f := IdentityUpsertFlags{Auth: AuthMethodFlags{AuthKind: "agent"}}
	_, err := assetfmt.ParseSpecFlags(spec, args, false, &f.Common, func(occ cliflag.Occurrence) error {
		return applyIdentityOccurrence(occ, &f)
	})
	return f, err
}

func applyIdentityOccurrence(occ cliflag.Occurrence, f *IdentityUpsertFlags) error {
	if applyAuthMethodOccurrence(occ, &f.Auth, true) {
		return nil
	}
	switch occ.ID {
	case "gc-old-secrets":
		f.GCOld = occ.BoolVal
	case "sync-node-ids":
		f.SyncNodeIDs = occ.BoolVal
	case "id":
		f.IDRaw = occ.Value
	case "user":
		f.UserRaw = occ.Value
	case "desc":
		f.Desc = occ.Value
	case "tag":
		return assetfmt.ParseTagsCSV(clikit.OccFlagLabel(occ), occ.Value, &f.Tags)
	case "expected-revision":
		f.ExpRevRaw = occ.Value
	default:
		return i18n.EF(clikit.ErrUsage, i18n.KeyCLIUnknownLongFlag, i18n.BoundStr("flag", clikit.OccFlagLabel(occ)))
	}
	return nil
}

func applyAuthMethodOccurrence(occ cliflag.Occurrence, auth *AuthMethodFlags, normalizeKind bool) bool {
	switch occ.ID {
	case "auth-kind":
		if normalizeKind {
			auth.AuthKind = strings.ToLower(strings.TrimSpace(occ.Value))
		} else {
			auth.AuthKind = occ.Value
		}
	case "password-ref":
		auth.PassRefRaw = occ.Value
	case "key-path":
		auth.KeyPaths = append(auth.KeyPaths, occ.Value)
	case "cert-path":
		auth.CertPaths = append(auth.CertPaths, occ.Value)
	case "passphrase-ref":
		auth.Passphrase = occ.Value
	case "key-fingerprint":
		auth.KeyFP = occ.Value
	case "agent-spec":
		auth.AgentSpec = occ.Value
	default:
		return false
	}
	return true
}

// BuildIdentityMutationRequest 校验身份参数并构造不可变 engine.IdentityMutationRequest。
func BuildIdentityMutationRequest(f IdentityUpsertFlags) (engine.IdentityMutationRequest, error) {
	return BuildIdentityMutationRequestWithSyncSource(f, algebraic.None[inventory.SyncSource]())
}

// BuildIdentityMutationRequestWithSyncSource 校验身份参数并透传既有 SyncSource（供 update-identity 保留同步来源），
// 构造不可变 engine.IdentityMutationRequest。
func BuildIdentityMutationRequestWithSyncSource(
	f IdentityUpsertFlags,
	syncSource algebraic.Option[inventory.SyncSource],
) (engine.IdentityMutationRequest, error) {
	id, err := inventory.ParseIdentityID(f.IDRaw)
	if err != nil {
		return engine.IdentityMutationRequest{}, i18n.WrapS(clikit.ErrUsage, err, i18n.KeyCLIInvalidFlagValue, i18n.Str("flag", "--id"), i18n.BoundStr("value", f.IDRaw))
	}
	user, err := option.ParseUsername(f.UserRaw)
	if err != nil {
		return engine.IdentityMutationRequest{}, i18n.WrapS(clikit.ErrUsage, err, i18n.KeyCLIInvalidFlagValue, i18n.Str("flag", "--user"), i18n.BoundStr("value", f.UserRaw))
	}
	auth, err := BuildAuthMethod(f.Auth)
	if err != nil {
		return engine.IdentityMutationRequest{}, err
	}
	expRev, err := assetfmt.ParseOptionalRevision(f.ExpRevRaw)
	if err != nil {
		return engine.IdentityMutationRequest{}, err
	}
	ident, err := inventory.NewIdentity(inventory.IdentitySpec{
		ID: id, User: user, Auth: auth, Description: f.Desc, Tags: f.Tags, SyncSource: syncSource,
	})
	if err != nil {
		return engine.IdentityMutationRequest{}, domi18n.WrapSentinel(clikit.ErrUsage, err)
	}
	return engine.IdentityMutationRequest{
		Identity: ident, SyncDerivedNodeIDs: f.SyncNodeIDs, ExpectedRevision: expRev, GCUnreferencedOldSecrets: f.GCOld,
	}, nil
}

// BuildAuthMethod 按认证类型（agent|password|private_key）校验参数并构造封闭和类型 inventory.AuthMethod。
func BuildAuthMethod(f AuthMethodFlags) (inventory.AuthMethod, error) {
	switch f.AuthKind {
	case "agent":
		var specOpt algebraic.Option[inventory.AgentSpec]
		if strings.TrimSpace(f.AgentSpec) != "" {
			s, err := inventory.ParseAgentSpec(f.AgentSpec)
			if err != nil {
				return nil, i18n.WrapS(clikit.ErrUsage, err, i18n.KeyCLIInvalidFlagValue, i18n.Str("flag", "--agent-spec"), i18n.BoundStr("value", f.AgentSpec))
			}
			specOpt = algebraic.Some(s)
		}
		return inventory.NewAuthAgent(specOpt)
	case "password":
		if strings.TrimSpace(f.PassRefRaw) == "" {
			return inventory.NewAuthPasswordPrompt(), nil
		}
		ref, err := secret.ParseRef(f.PassRefRaw)
		if err != nil {
			return nil, i18n.WrapS(clikit.ErrUsage, err, i18n.KeyCLIInvalidFlagValue, i18n.Str("flag", "--password-ref"), i18n.BoundStr("value", f.PassRefRaw))
		}
		return inventory.NewAuthPassword(ref)
	case "private_key":
		return buildPrivateKeyAuth(f)
	default:
		return nil, i18n.EF(clikit.ErrUsage, i18n.KeyCLIInvalidFlagValueEnum, i18n.Str("flag", "--auth-kind"), i18n.Str("allowed", "agent|password|private_key"), i18n.BoundStr("value", f.AuthKind))
	}
}

func buildPrivateKeyAuth(f AuthMethodFlags) (inventory.AuthMethod, error) {
	neKeys, err := assetfmt.ParseKeyPaths(f.KeyPaths)
	if err != nil {
		return nil, err
	}
	certs, err := assetfmt.ParseCertPaths(f.CertPaths)
	if err != nil {
		return nil, err
	}
	pbOpt, err := assetfmt.BuildPassphraseBinding(f.Passphrase, f.KeyFP)
	if err != nil {
		return nil, err
	}
	return inventory.NewAuthPrivateKey(neKeys, pbOpt, certs)
}
