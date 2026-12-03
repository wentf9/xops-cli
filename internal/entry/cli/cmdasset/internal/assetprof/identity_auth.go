package assetprof

import (
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/engine"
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

// ParseIdentityUpsertFlags 解析 `hosts add-identity` / `hosts update-identity` 的全部长标志与认证选项。
func ParseIdentityUpsertFlags(args []string) (IdentityUpsertFlags, error) {
	f := IdentityUpsertFlags{Auth: AuthMethodFlags{AuthKind: "agent"}}
	err := assetfmt.ParseLongFlags(args, &f.Common, func(cur *clikit.FlagCursor, tok string) error {
		name, inlineVal, hasEq, isLong := clikit.ParseLongFlagName(tok)
		if !isLong {
			return i18n.EF(clikit.ErrUsage, i18n.KeyCLIUnknownLongFlag, i18n.BoundStr("flag", tok))
		}
		if name == "gc-old-secrets" {
			v, pErr := clikit.ParseOptionalBool(name, inlineVal, hasEq)
			f.GCOld = v
			return pErr
		}
		if name == "sync-node-ids" {
			v, pErr := clikit.ParseOptionalBool(name, inlineVal, hasEq)
			f.SyncNodeIDs = v
			return pErr
		}
		val, cErr := cur.ConsumeLongValue(name, inlineVal, hasEq)
		if cErr != nil {
			return cErr
		}
		return applyIdentityFlagValue(name, val, tok, &f)
	})
	return f, err
}

func applyIdentityFlagValue(name, val, rawTok string, f *IdentityUpsertFlags) error {
	switch name {
	case "id":
		f.IDRaw = val
	case "user":
		f.UserRaw = val
	case "auth-kind":
		f.Auth.AuthKind = strings.ToLower(strings.TrimSpace(val))
	case "password-ref":
		f.Auth.PassRefRaw = val
	case "key-path":
		f.Auth.KeyPaths = append(f.Auth.KeyPaths, val)
	case "cert-path":
		f.Auth.CertPaths = append(f.Auth.CertPaths, val)
	case "passphrase-ref":
		f.Auth.Passphrase = val
	case "key-fingerprint":
		f.Auth.KeyFP = val
	case "agent-spec":
		f.Auth.AgentSpec = val
	case "desc", "description":
		f.Desc = val
	case "tag", "tags":
		return assetfmt.ParseTagsCSV("--"+name, val, &f.Tags)
	case "expected-revision":
		f.ExpRevRaw = val
	default:
		return i18n.EF(clikit.ErrUsage, i18n.KeyCLIUnknownLongFlag, i18n.BoundStr("flag", rawTok))
	}
	return nil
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
