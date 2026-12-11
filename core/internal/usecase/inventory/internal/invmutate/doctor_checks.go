package invmutate

import (
	"context"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/events"
	"github.com/wentf9/xops-cli/core/internal/usecase/credential"
	"github.com/wentf9/xops-cli/core/ports"
)

type DoctorRequest struct {
	CheckVaultSecrets, CheckPrivateKeys bool
	LegacyConfigDetectedPath            string
	ExtraPending                        []inventory.PendingSecretRef
	Risk                                algebraic.Option[security.RiskLevel]
	Approver                            ports.ApprovalPort
	OperationStream                     *events.OperationStream
}

type DoctorReport struct {
	Healthy            bool                                `json:"healthy"`
	Revision           algebraic.Option[ports.Revision]    `json:"revision,omitzero"`
	VaultStatus        algebraic.Option[ports.VaultStatus] `json:"vault_status,omitzero"`
	StoreStatuses      map[string]ports.VaultStatus        `json:"store_statuses,omitzero"`
	HostCount          int                                 `json:"host_count"`
	IdentityCount      int                                 `json:"identity_count"`
	ProfileCount       int                                 `json:"profile_count"`
	NodeCount          int                                 `json:"node_count"`
	SecretRefCount     int                                 `json:"secret_ref_count"`
	ActivePendingCount int                                 `json:"active_pending_count"`
	DAGMaxDepth        int                                 `json:"dag_max_depth"`
	ErrorCount         int                                 `json:"error_count"`
	WarnCount          int                                 `json:"warn_count"`
	InfoCount          int                                 `json:"info_count"`
	Findings           []credential.DoctorFinding          `json:"findings,omitzero"`
}

func AddDoctorFinding(rep *DoctorReport, sev credential.DoctorSeverity, code, subject string, msg domi18n.Message, cause error) {
	AppendDoctorFinding(rep, credential.NewLocalizedDoctorFinding(sev, code, subject, msg, cause))
}

func AppendDoctorFinding(rep *DoctorReport, f credential.DoctorFinding) {
	rep.Findings = append(rep.Findings, f)
	switch f.Severity {
	case credential.DoctorSeverityError:
		rep.ErrorCount, rep.Healthy = rep.ErrorCount+1, false
	case credential.DoctorSeverityWarn:
		rep.WarnCount++
	case credential.DoctorSeverityInfo:
		rep.InfoCount++
	}
}

type DoctorRawFinding struct {
	Severity credential.DoctorSeverity
	Code     string
	Subject  string
	Msg      domi18n.Message
	Cause    error
}

func InspectGraphPrivateKeysAndUnused(
	ctx context.Context,
	g inventory.Graph,
	checkKeys bool,
	keySigner ports.KeySignerPort,
	adHocRules inventory.AdHocRuleSet,
) []DoctorRawFinding {
	var out []DoctorRawFinding
	if checkKeys {
		out = append(out, inspectGraphPrivateKeys(ctx, g, keySigner)...)
	}
	out = append(out, inspectAdHocRuleMissingProfiles(g, adHocRules)...)
	for _, h := range g.Hosts() {
		if len(g.FindHostReferences(h.ID())) == 0 {
			out = append(out, DoctorRawFinding{Severity: credential.DoctorSeverityInfo, Code: "unused_host", Subject: h.ID().String(), Msg: domi18n.NewMessage(domi18n.KeyUCDoctorUnusedHost)})
		}
	}
	for _, id := range g.Identities() {
		if len(g.FindIdentityReferences(id.ID())) == 0 {
			out = append(out, DoctorRawFinding{
				Severity: credential.DoctorSeverityInfo,
				Code:     "unused_identity",
				Subject:  id.ID().String(),
				Msg:      domi18n.NewMessage(domi18n.KeyUCDoctorUnusedIdentity),
			})
		}
	}
	rulesForRef := adHocRules
	if !rulesForRef.IsValid() {
		rulesForRef = inventory.EmptyAdHocRuleSet()
	}
	for _, p := range g.Profiles() {
		if len(g.FindProfileReferences(p.ID(), rulesForRef)) == 0 {
			out = append(out, DoctorRawFinding{Severity: credential.DoctorSeverityInfo, Code: "unused_profile", Subject: p.ID().String(), Msg: domi18n.NewMessage(domi18n.KeyUCDoctorUnusedProfile)})
		}
	}
	return out
}

func inspectAdHocRuleMissingProfiles(g inventory.Graph, adHocRules inventory.AdHocRuleSet) []DoctorRawFinding {
	if !adHocRules.IsValid() || adHocRules.Len() == 0 {
		return nil
	}
	var out []DoctorRawFinding
	for _, r := range adHocRules.Rules() {
		if _, ok := g.LookupProfile(r.Profile()); !ok {
			out = append(out, DoctorRawFinding{
				Severity: credential.DoctorSeverityError,
				Code:     "adhoc_rule_missing_profile",
				Subject:  r.Name(),
				Msg: domi18n.NewMessage(
					domi18n.KeyUCDoctorAdHocRuleMissingProfile,
					domi18n.BoundStr("rule", r.Name()),
					domi18n.BoundStr("profile", r.Profile().String()),
				),
			})
		}
	}
	return out
}

func inspectGraphPrivateKeys(ctx context.Context, g inventory.Graph, keySigner ports.KeySignerPort) []DoctorRawFinding {
	if keySigner == nil {
		return []DoctorRawFinding{{Severity: credential.DoctorSeverityWarn, Code: "key_signer_unavailable", Msg: domi18n.NewMessage(domi18n.KeyUCDoctorKeySignerUnavail)}}
	}
	var out []DoctorRawFinding
	for _, id := range g.Identities() {
		if err := inspectAuthPrivateKeys(ctx, id.ID().String(), id.Auth(), keySigner, &out); err != nil {
			out = append(out, DoctorRawFinding{
				Severity: credential.DoctorSeverityError,
				Code:     "unknown_auth_method",
				Subject:  id.ID().String(),
				Msg:      domi18n.NewMessage(domi18n.KeyUCDoctorUnknownAuthMethod),
				Cause:    err,
			})
		}
	}
	return out
}

func inspectAuthPrivateKeys(ctx context.Context, ownerID string, auth inventory.AuthMethod, keySigner ports.KeySignerPort, out *[]DoctorRawFinding) error {
	switch v := auth.(type) {
	case *inventory.AuthPrivateKey:
		checkPrivateKeySet(ctx, ownerID, v, keySigner, out)
	case *inventory.AuthComposite:
		for _, sub := range v.Methods() {
			if err := inspectAuthPrivateKeys(ctx, ownerID, sub, keySigner, out); err != nil {
				return err
			}
		}
	case *inventory.AuthPassword, *inventory.AuthAgent, *inventory.AuthKeyboardInteractive:
	default:
		return inventory.ErrInvalidAuthMethod
	}
	return nil
}

func checkPrivateKeySet(ctx context.Context, ownerID string, pk *inventory.AuthPrivateKey, keySigner ports.KeySignerPort, out *[]DoctorRawFinding) {
	pb, hasPB := pk.Passphrase().Get()
	passOpt := algebraic.None[secret.Ref]()
	if hasPB {
		passOpt = algebraic.Some(pb.PassphraseRef())
	}
	matched, inspected := !hasPB, false
	for _, kp := range pk.KeyPaths().Slice() {
		if fp, err := keySigner.InspectPrivateKeyFingerprint(ctx, kp, passOpt); err != nil {
			*out = append(*out, DoctorRawFinding{
				Severity: credential.DoctorSeverityError, Code: "private_key_inspect_failed", Subject: ownerID,
				Msg: domi18n.NewMessage(domi18n.KeyUCDoctorPrivKeyInspectFail, domi18n.BoundStr("path", kp.String())), Cause: err,
			})
		} else {
			inspected, matched = true, matched || (hasPB && fp.Equal(pb.KeyFingerprint()))
		}
	}
	if hasPB && inspected && !matched {
		*out = append(*out, DoctorRawFinding{
			Severity: credential.DoctorSeverityError, Code: "private_key_fingerprint_mismatch", Subject: ownerID,
			Msg: domi18n.NewMessage(domi18n.KeyUCDoctorPrivKeyFPMismatch),
		})
	}
}
