package assetprof

import (
	"strings"

	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/entry/cli/cmdasset/internal/assetfmt"
	"github.com/wentf9/xops-cli/internal/i18n"
)

// NodeUpsertFlags 保存 `hosts add-node` / `hosts update-node`（含可选三实体内联参数与重命名标志）解析结果。
type NodeUpsertFlags struct {
	Common           clikit.CommonFlags
	IDRaw            string
	NewIDRaw         string
	HostRaw          string
	IdentRaw         string
	Profiles         []inventory.ProfileID
	ExplicitProfiles bool
	Aliases          []inventory.Alias
	Tags             []inventory.Tag
	JumpRaw          string
	ProxyCmdRaw      string
	DialectRaw       string
	InterpRaw        string
	LoginRaw         string
	PrivMethodRaw    string
	PrivNonInteract  bool
	PrivPromptPatRaw string
	PrivRefRaw       string
	Desc             string
	ExpRevRaw        string
	GCOld            bool
	Verify           bool
	SyncID           bool
	KeepAlias        bool
	CascadeRefs      bool
	StrictDrift      bool
	AddrRaw          string
	UserRaw          string
	Auth             AuthMethodFlags
}

// ValidateNodeUpsertFlagMode 校验新建态与更新态专属标志的互斥与作用域约束。
func ValidateNodeUpsertFlagMode(isUpdate bool, f NodeUpsertFlags) error {
	if isUpdate && f.Verify {
		return i18n.EF(clikit.ErrUsage, i18n.KeyCLIHostsVerifyUpdateConflict)
	}
	if strings.TrimSpace(f.NewIDRaw) != "" && f.SyncID {
		return i18n.EF(clikit.ErrUsage, i18n.KeyCLIHostsNewIDSyncConflict)
	}
	if !isUpdate {
		for _, pair := range []struct {
			set  bool
			flag string
		}{
			{strings.TrimSpace(f.NewIDRaw) != "", "--new-id"},
			{f.SyncID, "--sync-id"},
			{f.KeepAlias, "--keep-alias"},
			{f.CascadeRefs, "--cascade-refs"},
			{f.StrictDrift, "--strict-policy-drift"},
		} {
			if pair.set {
				return i18n.EF(clikit.ErrUsage, i18n.KeyCLIHostsRenameFlagUpdateOnly, i18n.BoundStr("flag", pair.flag))
			}
		}
	}
	return nil
}

// ParseNodeUpsertFlags 解析 `hosts add-node` / `hosts update-node` 的全部长标志、布尔开关与内联三实体参数。
func ParseNodeUpsertFlags(args []string) (NodeUpsertFlags, error) {
	var f NodeUpsertFlags
	err := assetfmt.ParseLongFlags(args, &f.Common, func(cur *clikit.FlagCursor, tok string) error {
		return applyNodeLongFlag(cur, tok, &f)
	})
	return f, err
}

func applyNodeLongFlag(cur *clikit.FlagCursor, tok string, f *NodeUpsertFlags) error {
	name, inlineVal, hasEq, isLong := clikit.ParseLongFlagName(tok)
	if !isLong {
		return i18n.EF(clikit.ErrUsage, i18n.KeyCLIUnknownLongFlag, i18n.BoundStr("flag", tok))
	}
	switch name {
	case "gc-old-secrets":
		v, err := clikit.ParseOptionalBool(name, inlineVal, hasEq)
		f.GCOld = v
		return err
	case "privilege-non-interactive":
		v, err := clikit.ParseOptionalBool(name, inlineVal, hasEq)
		f.PrivNonInteract = v
		return err
	case "verify":
		v, err := clikit.ParseOptionalBool(name, inlineVal, hasEq)
		f.Verify = v
		return err
	case "sync-id":
		v, err := clikit.ParseOptionalBool(name, inlineVal, hasEq)
		f.SyncID = v
		return err
	case "keep-alias":
		v, err := clikit.ParseOptionalBool(name, inlineVal, hasEq)
		f.KeepAlias = v
		return err
	case "cascade-refs":
		v, err := clikit.ParseOptionalBool(name, inlineVal, hasEq)
		f.CascadeRefs = v
		return err
	case "strict-policy-drift":
		v, err := clikit.ParseOptionalBool(name, inlineVal, hasEq)
		f.StrictDrift = v
		return err
	}
	val, err := cur.ConsumeLongValue(name, inlineVal, hasEq)
	if err != nil {
		return err
	}
	return applyNodeFlagValue(name, val, tok, f)
}

func applyNodeFlagValue(name, val, rawTok string, f *NodeUpsertFlags) error {
	switch name {
	case "id":
		f.IDRaw = val
	case "new-id":
		f.NewIDRaw = val
	case "host":
		f.HostRaw = val
	case "identity":
		f.IdentRaw = val
	case "profile", "profiles":
		if err := ParseProfileIDsCSV("--"+name, val, &f.Profiles); err != nil {
			return err
		}
		f.ExplicitProfiles = true
	case "alias", "aliases":
		return assetfmt.ParseAliasesCSV("--"+name, val, &f.Aliases)
	case "tag", "tags":
		return assetfmt.ParseTagsCSV("--"+name, val, &f.Tags)
	case "jump", "proxy-jump":
		f.JumpRaw = val
	case "proxy-command":
		f.ProxyCmdRaw = val
	case "dialect":
		f.DialectRaw = val
	case "interpreter":
		f.InterpRaw = val
	case "login":
		f.LoginRaw = val
	case "privilege":
		f.PrivMethodRaw = val
	case "privilege-prompt-pattern":
		f.PrivPromptPatRaw = val
	case "priv-password-ref":
		f.PrivRefRaw = val
	case "desc", "description":
		f.Desc = val
	case "expected-revision":
		f.ExpRevRaw = val
	default:
		return applyNodeInlineBundleFlag(name, val, rawTok, f)
	}
	return nil
}

func applyNodeInlineBundleFlag(name, val, rawTok string, f *NodeUpsertFlags) error {
	switch name {
	case "address", "endpoint":
		f.AddrRaw = val
	case "user":
		f.UserRaw = val
	case "auth-kind":
		f.Auth.AuthKind = val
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
	default:
		return i18n.EF(clikit.ErrUsage, i18n.KeyCLIUnknownLongFlag, i18n.BoundStr("flag", rawTok))
	}
	return nil
}
