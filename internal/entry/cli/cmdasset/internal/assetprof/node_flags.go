package assetprof

import (
	"strings"

	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/internal/entry/cli/cliflag"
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

// ParseNodeUpsertFlags 按调用方透传的精确叶规格 spec 委托 cliflag.Parse 解析 `hosts add-node` / `hosts update-node` 的全部长标志、布尔开关与内联三实体参数（R-N9）。
func ParseNodeUpsertFlags(spec cliflag.CommandSpec, args []string) (NodeUpsertFlags, error) {
	var f NodeUpsertFlags
	_, err := assetfmt.ParseSpecFlags(spec, args, false, &f.Common, func(occ cliflag.Occurrence) error {
		return applyNodeOccurrence(occ, &f)
	})
	return f, err
}

func applyNodeOccurrence(occ cliflag.Occurrence, f *NodeUpsertFlags) error {
	if applyNodeBoolOccurrence(occ, f) || applyAuthMethodOccurrence(occ, &f.Auth, false) {
		return nil
	}
	switch occ.ID {
	case "id":
		f.IDRaw = occ.Value
	case "new-id":
		f.NewIDRaw = occ.Value
	case "host":
		f.HostRaw = occ.Value
	case "identity":
		f.IdentRaw = occ.Value
	case "profile":
		if err := ParseProfileIDsCSV(clikit.OccFlagLabel(occ), occ.Value, &f.Profiles); err != nil {
			return err
		}
		f.ExplicitProfiles = true
	case "alias":
		return assetfmt.ParseAliasesCSV(clikit.OccFlagLabel(occ), occ.Value, &f.Aliases)
	case "tag":
		return assetfmt.ParseTagsCSV(clikit.OccFlagLabel(occ), occ.Value, &f.Tags)
	case "jump":
		f.JumpRaw = occ.Value
	case "proxy-command":
		f.ProxyCmdRaw = occ.Value
	case "dialect":
		f.DialectRaw = occ.Value
	case "interpreter":
		f.InterpRaw = occ.Value
	case "login":
		f.LoginRaw = occ.Value
	case "privilege":
		f.PrivMethodRaw = occ.Value
	case "privilege-prompt-pattern":
		f.PrivPromptPatRaw = occ.Value
	case "priv-password-ref":
		f.PrivRefRaw = occ.Value
	case "desc":
		f.Desc = occ.Value
	case "expected-revision":
		f.ExpRevRaw = occ.Value
	case "address":
		f.AddrRaw = occ.Value
	case "user":
		f.UserRaw = occ.Value
	default:
		return i18n.EF(clikit.ErrUsage, i18n.KeyCLIUnknownLongFlag, i18n.BoundStr("flag", clikit.OccFlagLabel(occ)))
	}
	return nil
}

func applyNodeBoolOccurrence(occ cliflag.Occurrence, f *NodeUpsertFlags) bool {
	switch occ.ID {
	case "gc-old-secrets":
		f.GCOld = occ.BoolVal
	case "privilege-non-interactive":
		f.PrivNonInteract = occ.BoolVal
	case "verify":
		f.Verify = occ.BoolVal
	case "sync-id":
		f.SyncID = occ.BoolVal
	case "keep-alias":
		f.KeepAlias = occ.BoolVal
	case "cascade-refs":
		f.CascadeRefs = occ.BoolVal
	case "strict-policy-drift":
		f.StrictDrift = occ.BoolVal
	default:
		return false
	}
	return true
}
