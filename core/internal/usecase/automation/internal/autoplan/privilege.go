package autoplan

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"slices"
	"strconv"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/playbook"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/usecase/internal/privpass"
	"github.com/wentf9/xops-cli/core/internal/usecase/internal/privprobe"
	"github.com/wentf9/xops-cli/core/ports"
)

const PrivilegeAutoProbeCommand = privprobe.ShellProbeCommand

const MaxPrivilegeProbeOutputBytes uint64 = privprobe.MaxProbeOutputBytes

const nodePrivilegeDigestDomainTag = "xops.automation.node_privilege.v1"

func ResolveEffectivePrivilege(
	cliPriv, stepPriv, settingsPriv, nodePriv algebraic.Option[inventory.PrivilegePolicy],
) algebraic.Option[inventory.PrivilegePolicy] {
	for _, cand := range [...]algebraic.Option[inventory.PrivilegePolicy]{cliPriv, stepPriv, settingsPriv, nodePriv} {
		if p, ok := cand.Get(); ok && p.IsValid() {
			return algebraic.Some(p)
		}
	}
	return algebraic.None[inventory.PrivilegePolicy]()
}

func OverlayPrivilegeNonInteractive(opt algebraic.Option[inventory.PrivilegePolicy]) algebraic.Option[inventory.PrivilegePolicy] {
	p, ok := opt.Get()
	if !ok || !p.IsValid() || p.Method() == inventory.PrivilegePolicyNone || p.NonInteractive() {
		return opt
	}
	merged, err := inventory.NewPrivilegePolicy(inventory.PrivilegePolicySpec{
		Method: p.Method(), NonInteractive: true, PromptPattern: p.PromptPattern(),
	})
	if err != nil {
		return opt
	}
	return algebraic.Some(merged)
}

func ResolveEffectivePlaybookStepPrivilege(
	stepPriv, settingsPriv, nodePriv, cliPriv algebraic.Option[inventory.PrivilegePolicy],
	forceNI bool,
) algebraic.Option[inventory.PrivilegePolicy] {
	eff := ResolveEffectivePrivilege(cliPriv, stepPriv, settingsPriv, nodePriv)
	if forceNI {
		return OverlayPrivilegeNonInteractive(eff)
	}
	return eff
}

func HasActivePrivilege(opt algebraic.Option[inventory.PrivilegePolicy]) bool {
	p, ok := opt.Get()
	return ok && p.IsValid() && p.Method() != inventory.PrivilegePolicyNone
}

func MapConcretePrivilegeMethod(kind inventory.PrivilegePolicyKind) (ports.PrivilegeMethod, bool) {
	switch kind {
	case inventory.PrivilegePolicySudo:
		return ports.PrivilegeMethodSudo, true
	case inventory.PrivilegePolicySu:
		return ports.PrivilegeMethodSu, true
	case inventory.PrivilegePolicyDoas:
		return ports.PrivilegeMethodDoas, true
	default:
		return ports.PrivilegeMethodInvalid, false
	}
}

func ParseAutoProbePrivilegeMethod(stdout string) (ports.PrivilegeMethod, bool) {
	return privprobe.ParseShellProbeOutput(stdout)
}

func FormatPrivilegePolicy(p inventory.PrivilegePolicy) string {
	if !p.IsValid() {
		return "invalid"
	}
	s := p.Method().String() + "/non_interactive=" + strconv.FormatBool(p.NonInteractive())
	if pat, ok := p.PromptPattern().Get(); ok {
		sum := sha256.Sum256([]byte(pat))
		s += "/prompt=" + hex.EncodeToString(sum[:])
	}
	return s
}

type PlaybookPrivilegeBindingSpec struct {
	Playbook                     playbook.Playbook
	Targets                      []TargetMeta
	CLIPrivilege                 algebraic.Option[inventory.PrivilegePolicy]
	SettingsPrivilege            algebraic.Option[inventory.PrivilegePolicy]
	ForcePrivilegeNonInteractive bool
	TargetUser                   algebraic.Option[option.Username]
	PasswordRef                  algebraic.Option[secret.Ref]
	PromptMode                   ports.PrivilegePromptMode
}

func AppendPlaybookPrivilegeBindingParams(params map[string]string, spec PlaybookPrivilegeBindingSpec) error {
	digest, err := DigestNodePrivilegePolicies(
		spec.Playbook, spec.Targets, spec.CLIPrivilege, spec.SettingsPrivilege, spec.ForcePrivilegeNonInteractive,
	)
	if err != nil {
		return err
	}
	targetUser := "default:root"
	if u, ok := spec.TargetUser.Get(); ok && u.IsValid() {
		targetUser = u.String()
	}
	passRef := "none"
	if ref, ok := spec.PasswordRef.Get(); ok && ref.IsValid() {
		passRef = "ref:" + ref.String()
	}
	params["privilege_target_user"] = targetUser
	params["privilege_password_ref"] = passRef
	params["privilege_prompt_mode"] = spec.PromptMode.BindingString()
	params["node_privilege_digest"] = digest.String()
	return nil
}

func DigestNodePrivilegePolicies(
	pb playbook.Playbook,
	targets []TargetMeta,
	cliPriv, settingsPriv algebraic.Option[inventory.PrivilegePolicy],
	forceNI bool,
) (security.Digest, error) {
	sorted := slices.Clone(targets)
	slices.SortFunc(sorted, func(a, b TargetMeta) int { return a.NodeID.Compare(b.NodeID) })
	h := sha256.New()
	writeLenPrefixed(h, nodePrivilegeDigestDomainTag)
	writeUint64BE(h, uint64(len(sorted)))
	steps := pb.StepSlice()
	for _, t := range sorted {
		if err := writeNodePrivilegeHash(h, t, steps, cliPriv, settingsPriv, forceNI); err != nil {
			var zero security.Digest
			return zero, err
		}
	}
	var sum [sha256.Size]byte
	h.Sum(sum[:0])
	return security.DigestFromSHA256(sum), nil
}

func writeNodePrivilegeHash(
	w io.Writer,
	target TargetMeta,
	steps []playbook.Step,
	cliPriv, settingsPriv algebraic.Option[inventory.PrivilegePolicy],
	forceNI bool,
) error {
	writeLenPrefixed(w, target.NodeID.String())
	if p, ok := target.Privilege.Get(); ok && p.IsValid() {
		writeLenPrefixed(w, FormatPrivilegePolicy(p))
	} else {
		writeLenPrefixed(w, "none")
	}
	if ref, ok := target.PrivilegePasswordRef.Get(); ok && ref.IsValid() {
		writeLenPrefixed(w, "ref:"+ref.String())
	} else {
		writeLenPrefixed(w, "none")
	}
	matched := make([]playbook.Step, 0, len(steps))
	for _, st := range steps {
		if st.MatchesTags(target.Tags) {
			matched = append(matched, st)
		}
	}
	writeUint64BE(w, uint64(len(matched)))
	for _, st := range matched {
		writeLenPrefixed(w, st.ID().String())
		if err := writeActionPrivilegeHash(w, st.Action(), cliPriv, settingsPriv, target.Privilege, forceNI); err != nil {
			return err
		}
	}
	return nil
}

func writeActionPrivilegeHash(
	w io.Writer,
	act playbook.StepAction,
	cliPriv, settingsPriv, nodePriv algebraic.Option[inventory.PrivilegePolicy],
	forceNI bool,
) error {
	switch v := act.(type) {
	case *playbook.StepShell:
		writeLenPrefixed(w, "shell")
		writeEffectivePrivilegeTag(w, ResolveEffectivePlaybookStepPrivilege(v.Privilege(), settingsPriv, nodePriv, cliPriv, forceNI))
		return nil
	case *playbook.StepScript:
		writeLenPrefixed(w, "script")
		writeEffectivePrivilegeTag(w, ResolveEffectivePlaybookStepPrivilege(v.Privilege(), settingsPriv, nodePriv, cliPriv, forceNI))
		return nil
	case *playbook.StepCopy:
		writeLenPrefixed(w, "copy:none")
		return nil
	case *playbook.StepTemplate:
		writeLenPrefixed(w, "template:none")
		return nil
	case *playbook.StepEnsure:
		writeLenPrefixed(w, "ensure")
		if err := writeActionPrivilegeHash(w, v.Check(), cliPriv, settingsPriv, nodePriv, forceNI); err != nil {
			return err
		}
		return writeActionPrivilegeHash(w, v.Action(), cliPriv, settingsPriv, nodePriv, forceNI)
	default:
		return ErrUnsupportedAction
	}
}

func writeEffectivePrivilegeTag(w io.Writer, eff algebraic.Option[inventory.PrivilegePolicy]) {
	if p, ok := eff.Get(); ok && p.IsValid() {
		writeLenPrefixed(w, FormatPrivilegePolicy(p))
		return
	}
	writeLenPrefixed(w, "unset")
}

func PlaybookUsesPrivilege(
	pb playbook.Playbook,
	targets []TargetMeta,
	cliPriv, settingsPriv algebraic.Option[inventory.PrivilegePolicy],
) bool {
	for _, st := range pb.StepSlice() {
		if stepActionUsesPrivilege(st, targets, cliPriv, settingsPriv) {
			return true
		}
	}
	return false
}

func stepActionUsesPrivilege(
	st playbook.Step,
	targets []TargetMeta,
	cliPriv, settingsPriv algebraic.Option[inventory.PrivilegePolicy],
) bool {
	for _, target := range targets {
		if !st.MatchesTags(target.Tags) {
			continue
		}
		if actionUsesPrivilegeOnNode(st.Action(), cliPriv, settingsPriv, target.Privilege) {
			return true
		}
	}
	return false
}

func actionUsesPrivilegeOnNode(
	act playbook.StepAction,
	cliPriv, settingsPriv, nodePriv algebraic.Option[inventory.PrivilegePolicy],
) bool {
	switch v := act.(type) {
	case *playbook.StepShell:
		return HasActivePrivilege(ResolveEffectivePlaybookStepPrivilege(v.Privilege(), settingsPriv, nodePriv, cliPriv, false))
	case *playbook.StepScript:
		return HasActivePrivilege(ResolveEffectivePlaybookStepPrivilege(v.Privilege(), settingsPriv, nodePriv, cliPriv, false))
	case *playbook.StepCopy, *playbook.StepTemplate:
		return false
	case *playbook.StepEnsure:
		return actionUsesPrivilegeOnNode(v.Check(), cliPriv, settingsPriv, nodePriv) ||
			actionUsesPrivilegeOnNode(v.Action(), cliPriv, settingsPriv, nodePriv)
	default:
		return false
	}
}

func PlaybookNeedsVault(
	pb playbook.Playbook,
	targets []TargetMeta,
	cliPriv, settingsPriv algebraic.Option[inventory.PrivilegePolicy],
	forceNI bool,
	cliPassRef algebraic.Option[secret.Ref],
	promptMode ports.PrivilegePromptMode,
) bool {
	steps := pb.StepSlice()
	for _, target := range targets {
		if ports.ResolveEffectivePrivilegePasswordRef(cliPassRef, promptMode, target.PrivilegePasswordRef).IsNone() {
			continue
		}
		if nodeStepsNeedInteractivePrivilege(steps, target, cliPriv, settingsPriv, forceNI) {
			return true
		}
	}
	return false
}

func PlaybookNeedsForcedPrompt(
	pb playbook.Playbook,
	targets []TargetMeta,
	cliPriv, settingsPriv algebraic.Option[inventory.PrivilegePolicy],
	forceNI bool,
	cliPassRef algebraic.Option[secret.Ref],
	promptMode ports.PrivilegePromptMode,
) bool {
	if promptMode != ports.PrivilegePromptForce || cliPassRef.IsSome() {
		return false
	}
	steps := pb.StepSlice()
	for _, target := range targets {
		if nodeStepsNeedInteractivePrivilege(steps, target, cliPriv, settingsPriv, forceNI) {
			return true
		}
	}
	return false
}

func nodeStepsNeedInteractivePrivilege(
	steps []playbook.Step,
	target TargetMeta,
	cliPriv, settingsPriv algebraic.Option[inventory.PrivilegePolicy],
	forceNI bool,
) bool {
	for _, st := range steps {
		if !st.MatchesTags(target.Tags) {
			continue
		}
		if actionNeedsInteractivePrivilege(st.Action(), cliPriv, settingsPriv, target.Privilege, forceNI) {
			return true
		}
	}
	return false
}

func actionNeedsInteractivePrivilege(
	act playbook.StepAction,
	cliPriv, settingsPriv, nodePriv algebraic.Option[inventory.PrivilegePolicy],
	forceNI bool,
) bool {
	switch v := act.(type) {
	case *playbook.StepShell:
		return isInteractiveActivePrivilege(ResolveEffectivePlaybookStepPrivilege(v.Privilege(), settingsPriv, nodePriv, cliPriv, forceNI))
	case *playbook.StepScript:
		return isInteractiveActivePrivilege(ResolveEffectivePlaybookStepPrivilege(v.Privilege(), settingsPriv, nodePriv, cliPriv, forceNI))
	case *playbook.StepCopy, *playbook.StepTemplate:
		return false
	case *playbook.StepEnsure:
		return actionNeedsInteractivePrivilege(v.Check(), cliPriv, settingsPriv, nodePriv, forceNI) ||
			actionNeedsInteractivePrivilege(v.Action(), cliPriv, settingsPriv, nodePriv, forceNI)
	default:
		return false
	}
}

func isInteractiveActivePrivilege(opt algebraic.Option[inventory.PrivilegePolicy]) bool {
	pol, ok := opt.Get()
	return ok && HasActivePrivilege(opt) && !pol.NonInteractive()
}

func ClassifyPrivilegeOutcome(ctx context.Context, out execution.ExecutionOutcome, runErr error) execution.ExecutionOutcome {
	return privpass.ClassifyPrivilegeOutcome(ctx, out, runErr)
}
