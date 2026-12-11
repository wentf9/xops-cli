package wizard

import (
	"maps"
	"slices"
	"strings"

	"github.com/wentf9/xops-cli/internal/migrate/legacyschema"
	"github.com/wentf9/xops-cli/internal/migrate/transform"
)

type legacyStoreChoice struct {
	label         string
	rehomeTo      string
	setKeepHelper bool
	keepHelperVal bool
	abort         bool
}

type legacyStoreSummary struct {
	names             []string
	kinds             []string
	hasPass           bool
	hasHelper         bool
	allHelpersHaveCmd bool
}

func summarizeBlockedLegacyStores(legacy legacyschema.LegacyConfig, rep transform.MigrationReport) legacyStoreSummary {
	var names []string
	for _, f := range rep.Findings {
		if f.Severity != transform.SeverityBlocking || f.Category != transform.IncompatLegacyStore {
			continue
		}
		if name := extractStoreName(f); name != "" {
			names = append(names, name)
		}
	}
	slices.Sort(names)
	names = slices.Compact(names)

	res := legacyStoreSummary{names: names, allHelpersHaveCmd: true}
	var kinds []string
	for _, name := range names {
		sc, ok := legacy.Credential.Stores[name]
		if !ok {
			continue
		}
		kinds = append(kinds, string(sc.Type))
		switch sc.Type {
		case legacyschema.StoreTypePass:
			res.hasPass = true
		case legacyschema.StoreTypeHelper:
			res.hasHelper = true
			if strings.TrimSpace(sc.Command) == "" {
				res.allHelpersHaveCmd = false
			}
		}
	}
	slices.Sort(kinds)
	res.kinds = slices.Compact(kinds)
	return res
}

func extractStoreName(f transform.Finding) string {
	const prefix = "credential.stores."
	if strings.HasPrefix(f.Path, prefix) {
		if s := strings.TrimPrefix(f.Path, prefix); s != "" {
			return s
		}
	}
	if p, ok := f.Message.ParamByKey("store"); ok {
		return p.FormatCanonical()
	}
	return ""
}

func collectRehomeTargets(legacy legacyschema.LegacyConfig, plan transform.ConfigMigrationPlan) []string {
	var targets []string
	if plan.Document.Vault != nil {
		for _, name := range slices.Sorted(maps.Keys(plan.Document.Vault.Stores)) {
			dto := plan.Document.Vault.Stores[name]
			if dto.Kind != "" && dto.Kind != "none" && dto.Kind != "external_helper" && !dto.ReadOnly {
				targets = append(targets, name)
			}
		}
	}
	if len(targets) > 0 {
		return targets
	}
	for _, cand := range []string{"local", "offline", "vault", "migrated_vault"} {
		if !storeNameOccupied(cand, legacy, plan) {
			return []string{cand}
		}
	}
	return nil
}

func storeNameOccupied(name string, legacy legacyschema.LegacyConfig, plan transform.ConfigMigrationPlan) bool {
	if _, exists := legacy.Credential.Stores[name]; exists {
		return true
	}
	if plan.Document.Vault != nil {
		if _, exists := plan.Document.Vault.Stores[name]; exists {
			return true
		}
	}
	return false
}

func buildLegacyStoreChoices(candidates []string, summary legacyStoreSummary, alreadyKeeping bool) []legacyStoreChoice {
	canKeepHelper := summary.hasHelper && summary.allHelpersHaveCmd && !alreadyKeeping
	if summary.hasPass && canKeepHelper {
		return buildMixedLegacyStoreChoices(candidates)
	}
	choices := make([]legacyStoreChoice, 0, len(candidates)+2)
	for _, target := range candidates {
		choices = append(choices, legacyStoreChoice{
			label:         "rehome -> " + target,
			rehomeTo:      target,
			setKeepHelper: summary.hasHelper,
			keepHelperVal: false,
		})
	}
	if !summary.hasPass && canKeepHelper {
		choices = append(choices, legacyStoreChoice{
			label:         "keep -> external_helper",
			setKeepHelper: true,
			keepHelperVal: true,
		})
	}
	choices = append(choices, legacyStoreChoice{
		label: "abort",
		abort: true,
	})
	return choices
}

func buildMixedLegacyStoreChoices(candidates []string) []legacyStoreChoice {
	choices := make([]legacyStoreChoice, 0, len(candidates)*2+1)
	for _, target := range candidates {
		choices = append(choices, legacyStoreChoice{
			label:         "keep helper as external_helper + rehome pass -> " + target,
			rehomeTo:      target,
			setKeepHelper: true,
			keepHelperVal: true,
		})
	}
	for _, target := range candidates {
		choices = append(choices, legacyStoreChoice{
			label:         "rehome all -> " + target,
			rehomeTo:      target,
			setKeepHelper: true,
			keepHelperVal: false,
		})
	}
	choices = append(choices, legacyStoreChoice{
		label: "abort",
		abort: true,
	})
	return choices
}

func legacyStoreOptionLabels(choices []legacyStoreChoice) []string {
	labels := make([]string, len(choices))
	for i, c := range choices {
		labels[i] = c.label
	}
	return labels
}

func applyLegacyStoreChoice(choices []legacyStoreChoice, idx int, opts *transform.ConfigTransformOptions) (bool, error) {
	if idx < 0 || idx >= len(choices) {
		return false, ErrCanceled
	}
	picked := choices[idx]
	if picked.abort {
		return false, ErrCanceled
	}
	changed := applyRehomeSelection(picked, opts)
	if picked.setKeepHelper && opts.KeepHelpersAsV2 != picked.keepHelperVal {
		opts.KeepHelpersAsV2 = picked.keepHelperVal
		changed = true
	}
	return changed, nil
}

func applyRehomeSelection(picked legacyStoreChoice, opts *transform.ConfigTransformOptions) bool {
	if picked.rehomeTo != "" {
		if opts.RehomeLegacyStoresTarget == picked.rehomeTo {
			return false
		}
		opts.RehomeLegacyStoresTarget = picked.rehomeTo
		return true
	}
	if picked.setKeepHelper && picked.keepHelperVal && opts.RehomeLegacyStoresTarget != "" {
		opts.RehomeLegacyStoresTarget = ""
		return true
	}
	return false
}

func collectMissingFingerprintIdentities(rep transform.MigrationReport) []string {
	var out []string
	for _, f := range rep.Findings {
		if f.Severity != transform.SeverityBlocking || f.Category != transform.IncompatMissingFingerprint {
			continue
		}
		if id := extractIdentityID(f); id != "" {
			out = append(out, id)
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

func extractIdentityID(f transform.Finding) string {
	const prefix = "identities."
	const suffix = ".key_fingerprint"
	if strings.HasPrefix(f.Path, prefix) && strings.HasSuffix(f.Path, suffix) {
		if mid := strings.TrimSuffix(strings.TrimPrefix(f.Path, prefix), suffix); mid != "" {
			return mid
		}
	}
	if p, ok := f.Message.ParamByKey("identity"); ok {
		return p.FormatCanonical()
	}
	return ""
}

func cloneConfigTransformOptions(in transform.ConfigTransformOptions) transform.ConfigTransformOptions {
	cp := in
	if in.IDOverrides != nil {
		cp.IDOverrides = maps.Clone(in.IDOverrides)
	}
	if in.ManualFingerprints != nil {
		cp.ManualFingerprints = maps.Clone(in.ManualFingerprints)
	}
	return cp
}
