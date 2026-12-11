package autoplan

import (
	"strconv"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/playbook"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/ports"
)

type PlaybookOptionals struct {
	DefaultProfile           algebraic.Option[execution.LaunchProfile]
	Timeout                  algebraic.Option[algebraic.Duration]
	Risk                     algebraic.Option[security.RiskLevel]
	ScopedSourceRoot         algebraic.Option[pathalg.LocalDir]
	Privilege                algebraic.Option[inventory.PrivilegePolicy]
	UseNodePrivilegeFallback bool
	PasswordRef              algebraic.Option[secret.Ref]
	TargetUser               algebraic.Option[option.Username]
	PromptMode               ports.PrivilegePromptMode
}

func ValidatePlaybookOptionals(in PlaybookOptionals) error {
	if p, ok := in.DefaultProfile.Get(); ok && !p.IsValid() {
		return domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "DefaultProfile"))
	}
	if d, ok := in.Timeout.Get(); ok && !d.IsPositive() {
		return domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldPositive, domi18n.Str("field", "Timeout"))
	}
	if r, ok := in.Risk.Get(); ok && !r.IsValid() {
		return domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "RiskLevel"))
	}
	if root, ok := in.ScopedSourceRoot.Get(); ok && !root.IsValid() {
		return domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "ScopedSourceRoot"))
	}
	return validatePlaybookPrivilegeOptionals(in)
}

func validatePlaybookPrivilegeOptionals(in PlaybookOptionals) error {
	priv, hasPriv := in.Privilege.Get()
	if hasPriv && !priv.IsValid() {
		return domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "Privilege"))
	}
	if in.UseNodePrivilegeFallback && hasPriv && (priv.Method() != inventory.PrivilegePolicyAuto || priv.PromptPattern().IsSome()) {
		return domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "Privilege"))
	}
	if ref, ok := in.PasswordRef.Get(); ok && !ref.IsValid() {
		return domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "PrivilegePasswordRef"))
	}
	if user, ok := in.TargetUser.Get(); ok && !user.IsValid() {
		return domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "PrivilegeTargetUser"))
	}
	if !in.PromptMode.IsZero() && !in.PromptMode.IsValid() {
		return domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "PrivilegePromptMode"))
	}
	if in.PromptMode == ports.PrivilegePromptForce && (in.PasswordRef.IsSome() || (hasPriv && priv.NonInteractive())) {
		return domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "privilege_password_source"))
	}
	return nil
}

type PlaybookBindingInput struct {
	Playbook                     playbook.Playbook
	Targets                      []TargetMeta
	VarsDigest                   security.Digest
	HasFileWrite                 bool
	HasPrivilege                 bool
	HasOperatorReadFS            bool
	Concurrency                  int
	CLIProfile                   algebraic.Option[execution.LaunchProfile]
	SettingsProfile              algebraic.Option[execution.LaunchProfile]
	GlobalProfile                algebraic.Option[execution.LaunchProfile]
	CLIPrivilege                 algebraic.Option[inventory.PrivilegePolicy]
	SettingsPrivilege            algebraic.Option[inventory.PrivilegePolicy]
	ForcePrivilegeNonInteractive bool
	TargetUser                   algebraic.Option[option.Username]
	PasswordRef                  algebraic.Option[secret.Ref]
	PromptMode                   ports.PrivilegePromptMode
	ScopedSourceRoot             algebraic.Option[pathalg.LocalDir]
	Timeout                      algebraic.Option[algebraic.Duration]
}

func BuildPlaybookBinding(in PlaybookBindingInput, paths []string) (security.OperationBinding, error) {
	pb := in.Playbook
	nodeIDs := ExtractNodeIDStrings(in.Targets)
	singleNode, singleEP := SingleTargetMeta(in.Targets, nodeIDs)
	noneProf := algebraic.None[execution.LaunchProfile]()
	effDefProf := ResolvePlaybookProfile(in.CLIProfile, noneProf, in.SettingsProfile, noneProf, in.GlobalProfile)
	scopedSourceMode := "none"
	if in.HasOperatorReadFS {
		scopedSourceMode = "operator"
	}
	params := map[string]string{
		"playbook_id":        pb.ID().String(),
		"playbook_digest":    pb.Digest().String(),
		"on_error":           pb.OnError().String(),
		"vars_digest":        in.VarsDigest.String(),
		"step_count":         strconv.Itoa(pb.Steps().Len()),
		"has_file_write":     strconv.FormatBool(in.HasFileWrite),
		"has_privilege":      strconv.FormatBool(in.HasPrivilege),
		"concurrency":        strconv.Itoa(in.Concurrency),
		"default_profile":    FormatLaunchProfile(effDefProf),
		"scoped_source_mode": scopedSourceMode,
	}
	if cp, ok := in.CLIProfile.Get(); ok {
		params["cli_profile"] = FormatLaunchProfile(cp)
	}
	if cp, ok := in.CLIPrivilege.Get(); ok {
		params["cli_privilege"] = FormatPrivilegePolicy(cp)
	}
	if err := AppendPlaybookPrivilegeBindingParams(params, PlaybookPrivilegeBindingSpec{
		Playbook: pb, Targets: in.Targets, CLIPrivilege: in.CLIPrivilege, SettingsPrivilege: in.SettingsPrivilege,
		ForcePrivilegeNonInteractive: in.ForcePrivilegeNonInteractive,
		TargetUser:                   in.TargetUser, PasswordRef: in.PasswordRef, PromptMode: in.PromptMode,
	}); err != nil {
		return algebraic.Zero[security.OperationBinding](), err
	}
	if root, ok := in.ScopedSourceRoot.Get(); ok {
		params["scoped_source_mode"] = "scoped"
		params["scoped_source_root"] = root.String()
	}
	if d, ok := in.Timeout.Get(); ok {
		params["timeout"] = d.String()
	}
	planDigest, err := DigestTargetPlans(in.Targets)
	if err != nil {
		return algebraic.Zero[security.OperationBinding](), err
	}
	return security.NewOperationBinding(security.OperationBindingSpec{
		Capability: security.CapabilityExecute, Tool: ToolAutomation, Action: "playbook",
		NodeID: singleNode, NodeIDs: nodeIDs, Endpoint: singleEP, CanonicalPaths: paths,
		CommandDigest: algebraic.Some(pb.Digest()), PlanDigest: algebraic.Some(planDigest),
		Parameters: params,
	})
}

type BatchBindingInput struct {
	Targets           []TargetMeta
	Concurrency       int
	FailFast          bool
	OutputDir         algebraic.Option[pathalg.LocalDir]
	ExecutionOverride algebraic.Option[execution.LaunchProfile]
	CommandDigest     security.Digest
	CLIPrivilege      algebraic.Option[inventory.PrivilegePolicy]
	TargetUser        algebraic.Option[option.Username]
	PasswordRef       algebraic.Option[secret.Ref]
	PromptMode        ports.PrivilegePromptMode
}

func BuildBatchBinding(in BatchBindingInput, paths []string) (security.OperationBinding, error) {
	nodeIDs := ExtractNodeIDStrings(in.Targets)
	singleNode, singleEP := SingleTargetMeta(in.Targets, nodeIDs)
	params := map[string]string{
		"concurrency": strconv.Itoa(in.Concurrency),
		"fail_fast":   strconv.FormatBool(in.FailFast),
		"node_count":  strconv.Itoa(len(in.Targets)),
	}
	if outDir, ok := in.OutputDir.Get(); ok {
		params["out_dir"] = outDir.String()
	}
	if prof, ok := in.ExecutionOverride.Get(); ok {
		params["execution_override"] = FormatLaunchProfile(prof)
	}
	AppendBatchPrivilegeBindingParams(params, BatchPrivilegeBindingSpec{
		Targets: in.Targets, CLIPrivilege: in.CLIPrivilege, TargetUser: in.TargetUser,
		PasswordRef: in.PasswordRef, PromptMode: in.PromptMode,
	})
	planDigest, err := DigestTargetPlans(in.Targets)
	if err != nil {
		return algebraic.Zero[security.OperationBinding](), err
	}
	return security.NewOperationBinding(security.OperationBindingSpec{
		Capability: security.CapabilityExecute, Tool: ToolAutomation, Action: "batch_exec",
		NodeID: singleNode, NodeIDs: nodeIDs, Endpoint: singleEP, CanonicalPaths: paths,
		CommandDigest: algebraic.Some(in.CommandDigest), PlanDigest: algebraic.Some(planDigest), Parameters: params,
	})
}
