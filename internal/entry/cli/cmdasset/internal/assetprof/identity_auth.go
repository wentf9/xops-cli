package assetprof

import (
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/cliflag"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/entry/cli/cmdasset/internal/assetfmt"
	"github.com/wentf9/xops-cli/internal/i18n"
)

type AuthMethodFlags struct {
	AuthKind   string
	PassRefRaw string
	Store      string
	PromptOnly bool
	Enroll     bool
	KeyPaths   []string
	CertPaths  []string
	Passphrase string
	KeyFP      string
	AgentSpec  string
}

type IdentityUpsertFlags struct {
	Common       clikit.CommonFlags
	IDRaw        string
	UserRaw      string
	ExplicitUser bool
	Auth         AuthMethodFlags
	ExplicitAuth bool
	Desc         string
	ExplicitDesc bool
	Tags         []inventory.Tag
	ExplicitTags bool
	ExpRevRaw    string
	GCOld        bool
	SyncNodeIDs  bool
}

func ParseIdentityUpsertFlags(spec cliflag.CommandSpec, isUpdate bool, args []string) (IdentityUpsertFlags, error) {
	var f IdentityUpsertFlags
	if !isUpdate {
		f.Auth.AuthKind = "agent"
	}
	pos, err := assetfmt.ParseSpecFlags(spec, args, true, &f.Common, func(occ cliflag.Occurrence) error {
		return applyIdentityOccurrence(isUpdate, occ, &f)
	})
	if err != nil || f.Common.ShowHelp {
		return f, err
	}
	cmd := "hosts identity add"
	if isUpdate {
		cmd = "hosts identity update"
	}
	resolvedID, idErr := assetfmt.ResolvePositionalOrFlagID(cmd, pos, f.IDRaw)
	if idErr != nil {
		return f, idErr
	}
	f.IDRaw = resolvedID
	return f, nil
}

func applyIdentityOccurrence(isUpdate bool, occ cliflag.Occurrence, f *IdentityUpsertFlags) error {
	if applyAuthMethodOccurrence(occ, &f.Auth, true) {
		f.ExplicitAuth = true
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
		f.ExplicitUser = true
	case "desc":
		f.Desc = occ.Value
		f.ExplicitDesc = true
	case "tag":
		f.ExplicitTags = true
		if isUpdate && strings.TrimSpace(occ.Value) == "" {
			f.Tags = nil
			return nil
		}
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
	case "store":
		auth.Store = occ.Value
	case "prompt-only":
		auth.PromptOnly = occ.BoolVal
	case "enroll":
		auth.Enroll = occ.BoolVal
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

func BuildIdentityMutationRequest(f IdentityUpsertFlags) (engine.IdentityMutationRequest, error) {
	return BuildIdentityMutationRequestWithSyncSource(f, algebraic.None[inventory.SyncSource]())
}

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

func BuildUpdateIdentityRequest(f IdentityUpsertFlags, orig inventory.Identity) (engine.IdentityMutationRequest, error) {
	if !orig.IsValid() {
		if strings.TrimSpace(f.Auth.AuthKind) == "" {
			f.Auth.AuthKind = "agent"
		}
		return BuildIdentityMutationRequestWithSyncSource(f, algebraic.None[inventory.SyncSource]())
	}
	id, err := inventory.ParseIdentityID(f.IDRaw)
	if err != nil {
		return engine.IdentityMutationRequest{}, i18n.WrapS(clikit.ErrUsage, err, i18n.KeyCLIInvalidFlagValue, i18n.Str("flag", "--id"), i18n.BoundStr("value", f.IDRaw))
	}
	user, auth, err := resolveUpdatedIdentityUserAndAuth(f, orig)
	if err != nil {
		return engine.IdentityMutationRequest{}, err
	}
	expRev, err := assetfmt.ParseOptionalRevision(f.ExpRevRaw)
	if err != nil {
		return engine.IdentityMutationRequest{}, err
	}
	desc, tags := orig.Description(), orig.Tags()
	if f.ExplicitDesc {
		desc = f.Desc
	}
	if f.ExplicitTags {
		tags = f.Tags
	}
	ident, err := inventory.NewIdentity(inventory.IdentitySpec{
		ID: id, User: user, Auth: auth, Description: desc, Tags: tags, SyncSource: orig.SyncSource(),
	})
	if err != nil {
		return engine.IdentityMutationRequest{}, domi18n.WrapSentinel(clikit.ErrUsage, err)
	}
	return engine.IdentityMutationRequest{
		Identity: ident, SyncDerivedNodeIDs: f.SyncNodeIDs, ExpectedRevision: expRev, GCUnreferencedOldSecrets: f.GCOld,
	}, nil
}

func resolveUpdatedIdentityUserAndAuth(f IdentityUpsertFlags, orig inventory.Identity) (option.Username, inventory.AuthMethod, error) {
	user := orig.User()
	if f.ExplicitUser {
		parsedUser, err := option.ParseUsername(f.UserRaw)
		if err != nil {
			return user, nil, i18n.WrapS(clikit.ErrUsage, err, i18n.KeyCLIInvalidFlagValue, i18n.Str("flag", "--user"), i18n.BoundStr("value", f.UserRaw))
		}
		user = parsedUser
	}
	auth := orig.Auth()
	if f.ExplicitAuth {
		authFlags := f.Auth
		if strings.TrimSpace(authFlags.AuthKind) == "" {
			authFlags.AuthKind = inferUpdateAuthKind(authFlags, orig.Auth())
		}
		parsedAuth, err := BuildAuthMethod(authFlags)
		if err != nil {
			return user, nil, err
		}
		auth = parsedAuth
	}
	return user, auth, nil
}

func ResolveUpdatedAuthKind(a AuthMethodFlags, origAuth inventory.AuthMethod) string {
	if trimmed := strings.ToLower(strings.TrimSpace(a.AuthKind)); trimmed != "" {
		return trimmed
	}
	return inferUpdateAuthKind(a, origAuth)
}

func inferUpdateAuthKind(a AuthMethodFlags, origAuth inventory.AuthMethod) string {
	switch {
	case strings.TrimSpace(a.PassRefRaw) != "" || strings.TrimSpace(a.Store) != "" || a.PromptOnly || a.Enroll:
		return "password"
	case len(a.KeyPaths) > 0 || len(a.CertPaths) > 0 || strings.TrimSpace(a.Passphrase) != "" || strings.TrimSpace(a.KeyFP) != "":
		return "private_key"
	case strings.TrimSpace(a.AgentSpec) != "":
		return "agent"
	case origAuth != nil:
		switch origAuth.Kind() {
		case inventory.AuthMethodKindPassword:
			return "password"
		case inventory.AuthMethodKindPrivateKey:
			return "private_key"
		default:
			return "agent"
		}
	default:
		return "agent"
	}
}

func ValidateAuthMethodConflicts(f AuthMethodFlags) error {
	hasRef := strings.TrimSpace(f.PassRefRaw) != ""
	hasStore := strings.TrimSpace(f.Store) != ""
	hasEnroll := f.Enroll
	hasPromptOnly := f.PromptOnly
	switch {
	case hasRef && hasPromptOnly:
		return i18n.EF(clikit.ErrUsage, i18n.KeyCLIMutuallyExclusiveFlags, i18n.Str("flag_a", "--password-ref"), i18n.Str("flag_b", "--prompt-only"))
	case hasRef && hasStore:
		return i18n.EF(clikit.ErrUsage, i18n.KeyCLIMutuallyExclusiveFlags, i18n.Str("flag_a", "--password-ref"), i18n.Str("flag_b", "--store"))
	case hasRef && hasEnroll:
		return i18n.EF(clikit.ErrUsage, i18n.KeyCLIMutuallyExclusiveFlags, i18n.Str("flag_a", "--password-ref"), i18n.Str("flag_b", "--enroll"))
	case hasPromptOnly && hasStore:
		return i18n.EF(clikit.ErrUsage, i18n.KeyCLIMutuallyExclusiveFlags, i18n.Str("flag_a", "--prompt-only"), i18n.Str("flag_b", "--store"))
	case hasPromptOnly && hasEnroll:
		return i18n.EF(clikit.ErrUsage, i18n.KeyCLIMutuallyExclusiveFlags, i18n.Str("flag_a", "--prompt-only"), i18n.Str("flag_b", "--enroll"))
	default:
		return validateCrossAuthFamilyConflicts(f)
	}
}

func validateCrossAuthFamilyConflicts(f AuthMethodFlags) error {
	pwFlag := firstPasswordGroupFlag(f)
	pkFlag := firstPrivateKeyGroupFlag(f)
	agentFlag := ""
	if strings.TrimSpace(f.AgentSpec) != "" {
		agentFlag = "--agent-spec"
	}
	switch {
	case pwFlag != "" && pkFlag != "":
		return i18n.EF(clikit.ErrUsage, i18n.KeyCLIMutuallyExclusiveFlags, i18n.Str("flag_a", pwFlag), i18n.Str("flag_b", pkFlag))
	case pwFlag != "" && agentFlag != "":
		return i18n.EF(clikit.ErrUsage, i18n.KeyCLIMutuallyExclusiveFlags, i18n.Str("flag_a", pwFlag), i18n.Str("flag_b", agentFlag))
	case pkFlag != "" && agentFlag != "":
		return i18n.EF(clikit.ErrUsage, i18n.KeyCLIMutuallyExclusiveFlags, i18n.Str("flag_a", pkFlag), i18n.Str("flag_b", agentFlag))
	default:
		return nil
	}
}

func firstPasswordGroupFlag(f AuthMethodFlags) string {
	if strings.TrimSpace(f.PassRefRaw) != "" {
		return "--password-ref"
	}
	return firstPasswordOnlyFlag(f)
}

func firstPrivateKeyGroupFlag(f AuthMethodFlags) string {
	switch {
	case len(f.KeyPaths) > 0:
		return "--key-path"
	case len(f.CertPaths) > 0:
		return "--cert-path"
	case strings.TrimSpace(f.Passphrase) != "":
		return "--passphrase-ref"
	case strings.TrimSpace(f.KeyFP) != "":
		return "--key-fingerprint"
	default:
		return ""
	}
}

func ValidateAuthMethodFlags(f AuthMethodFlags) error {
	if err := ValidateAuthMethodConflicts(f); err != nil {
		return err
	}
	kind := strings.ToLower(strings.TrimSpace(f.AuthKind))
	if flag := firstPasswordOnlyFlag(f); flag != "" && kind != "password" {
		return i18n.EF(clikit.ErrUsage, i18n.KeyCLIHostsPasswordFlagRequiresPasswordAuth, i18n.Str("flag", flag))
	}
	return nil
}

func firstPasswordOnlyFlag(f AuthMethodFlags) string {
	switch {
	case f.PromptOnly:
		return "--prompt-only"
	case f.Enroll:
		return "--enroll"
	case strings.TrimSpace(f.Store) != "":
		return "--store"
	default:
		return ""
	}
}

func ShouldEnrollPasswordInteractive(f AuthMethodFlags, rt *clikit.Runtime, jsonOut bool) bool {
	if strings.ToLower(strings.TrimSpace(f.AuthKind)) != "password" || strings.TrimSpace(f.PassRefRaw) != "" || f.PromptOnly {
		return false
	}
	if f.Enroll || strings.TrimSpace(f.Store) != "" {
		return true
	}
	return !jsonOut && rt.IsStdinTTY()
}

func ShouldHintPasswordPrompt(f AuthMethodFlags, rt *clikit.Runtime, jsonOut bool) bool {
	if strings.ToLower(strings.TrimSpace(f.AuthKind)) != "password" || strings.TrimSpace(f.PassRefRaw) != "" || f.PromptOnly {
		return false
	}
	if f.Enroll || strings.TrimSpace(f.Store) != "" {
		return false
	}
	return !jsonOut && !rt.IsStdinTTY()
}

func BuildAuthMethod(f AuthMethodFlags) (inventory.AuthMethod, error) {
	if err := ValidateAuthMethodFlags(f); err != nil {
		return nil, err
	}
	switch strings.ToLower(strings.TrimSpace(f.AuthKind)) {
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
