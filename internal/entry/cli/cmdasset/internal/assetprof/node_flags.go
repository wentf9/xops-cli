package assetprof

import (
	"strings"

	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/internal/cliflag"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/entry/cli/cmdasset/internal/assetfmt"
	"github.com/wentf9/xops-cli/internal/i18n"
)

type NodeUpsertFlags struct {
	Common                  clikit.CommonFlags
	IDRaw                   string
	NewIDRaw                string
	HostRaw                 string
	ExplicitHost            bool
	IdentRaw                string
	ExplicitIdent           bool
	Profiles                []inventory.ProfileID
	ExplicitProfiles        bool
	Aliases                 []inventory.Alias
	ExplicitAliases         bool
	Tags                    []inventory.Tag
	ExplicitTags            bool
	JumpRaw                 string
	ProxyCmdRaw             string
	ExplicitProxy           bool
	DialectRaw              string
	ExplicitDialect         bool
	InterpRaw               string
	ExplicitInterp          bool
	LoginRaw                string
	ExplicitLogin           bool
	ExplicitExec            bool
	PrivMethodRaw           string
	ExplicitPrivMethod      bool
	PrivNonInteract         bool
	ExplicitPrivNonInteract bool
	PrivPromptPatRaw        string
	ExplicitPrivPromptPat   bool
	PrivRefRaw              string
	ExplicitPrivRef         bool
	Desc                    string
	ExplicitDesc            bool
	ExpRevRaw               string
	GCOld                   bool
	Verify                  bool
	SyncID                  bool
	KeepAlias               bool
	CascadeRefs             bool
	StrictDrift             bool
	AddrRaw                 string
	UserRaw                 string
	Auth                    AuthMethodFlags
}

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

func ParseNodeUpsertFlags(spec cliflag.CommandSpec, isUpdate bool, args []string) (NodeUpsertFlags, error) {
	var f NodeUpsertFlags
	pos, err := assetfmt.ParseSpecFlags(spec, args, true, &f.Common, func(occ cliflag.Occurrence) error {
		return applyNodeOccurrence(isUpdate, occ, &f)
	})
	if err != nil || f.Common.ShowHelp {
		return f, err
	}
	cmd := "hosts node add"
	if isUpdate {
		cmd = "hosts node update"
	}
	resolvedID, idErr := assetfmt.ResolvePositionalOrFlagID(cmd, pos, f.IDRaw)
	if idErr != nil {
		return f, idErr
	}
	f.IDRaw = resolvedID
	return f, nil
}

func applyNodeOccurrence(isUpdate bool, occ cliflag.Occurrence, f *NodeUpsertFlags) error {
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
		f.ExplicitHost = true
	case "identity":
		f.IdentRaw = occ.Value
		f.ExplicitIdent = true
	case "profile":
		f.ExplicitProfiles = true
		if isUpdate && strings.TrimSpace(occ.Value) == "" {
			f.Profiles = nil
			return nil
		}
		return ParseProfileIDsCSV(clikit.OccFlagLabel(occ), occ.Value, &f.Profiles)
	case "alias":
		f.ExplicitAliases = true
		if isUpdate && strings.TrimSpace(occ.Value) == "" {
			f.Aliases = nil
			return nil
		}
		return assetfmt.ParseAliasesCSV(clikit.OccFlagLabel(occ), occ.Value, &f.Aliases)
	case "tag":
		f.ExplicitTags = true
		if isUpdate && strings.TrimSpace(occ.Value) == "" {
			f.Tags = nil
			return nil
		}
		return assetfmt.ParseTagsCSV(clikit.OccFlagLabel(occ), occ.Value, &f.Tags)
	case "jump":
		f.JumpRaw = occ.Value
		f.ExplicitProxy = true
	case "proxy-command":
		f.ProxyCmdRaw = occ.Value
		f.ExplicitProxy = true
	case "dialect":
		f.DialectRaw = occ.Value
		f.ExplicitDialect = true
		f.ExplicitExec = true
	case "interpreter":
		f.InterpRaw = occ.Value
		f.ExplicitInterp = true
		f.ExplicitExec = true
	case "login":
		f.LoginRaw = occ.Value
		f.ExplicitLogin = true
		f.ExplicitExec = true
	case "privilege":
		f.PrivMethodRaw = occ.Value
		f.ExplicitPrivMethod = true
	case "privilege-prompt-pattern":
		f.PrivPromptPatRaw = occ.Value
		f.ExplicitPrivPromptPat = true
	case "priv-password-ref":
		f.PrivRefRaw = occ.Value
		f.ExplicitPrivRef = true
	case "desc":
		f.Desc = occ.Value
		f.ExplicitDesc = true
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
		f.ExplicitPrivNonInteract = true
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
