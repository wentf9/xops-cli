package simstate

import (
	"crypto/sha256"
	"slices"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/ports"
)

func CloneGraph(g inventory.Graph) (out inventory.Graph, err error) {
	if !g.IsValid() {
		return out, inventory.ErrInvalidGraph
	}
	nodes := g.Nodes()
	profiles := g.Profiles()
	return inventory.NewGraph(inventory.GraphSpec{
		Hosts:           g.Hosts(),
		Identities:      g.Identities(),
		Profiles:        profiles,
		DefaultIdentity: g.DefaultIdentity(),
		Nodes:           nodes,
		KnownStores:     g.KnownStores(),
		MaxJumpDepth:    max(inventory.DefaultMaxJumpDepth, len(nodes)+len(profiles)),
	})
}

func ParseCSVImportBundle(format string, raw []byte) (inventory.ImportBundle, error) {
	return ParseCSVImportBundleWithSource(format, "", "", raw)
}

func ParseCSVImportBundleWithSource(format, sourceKey, originFile string, raw []byte) (out inventory.ImportBundle, err error) {
	spec := inventory.ImportBundleSpec{SourceFormat: format}
	for line := range strings.SplitSeq(strings.TrimSpace(string(raw)), "\n") {
		if line = strings.TrimSpace(line); line != "" && !strings.HasPrefix(line, "#") {
			if err = AppendCSVAssetWithSource(&spec, line, format, sourceKey, originFile); err != nil {
				return out, err
			}
		}
	}
	if len(spec.Nodes) == 0 {
		return out, ports.ErrCorruptData
	}
	return inventory.NewImportBundle(spec)
}

func SignSimKey(prefix string, key inventory.KeyFingerprint, algorithm string, data []byte) (ports.Signature, error) {
	h := sha256.New()
	_, _ = h.Write([]byte(prefix + key.String() + ":" + algorithm))
	_, _ = h.Write(data)
	return ports.NewSignature(algorithm, h.Sum(nil))
}

func BuildHostTrustCheck(req ports.HostTrustRequest, known []ports.PublicKeyInfo, revoked bool) (ports.HostTrustCheck, error) {
	spec := ports.HostTrustCheckSpec{Endpoint: req.Endpoint(), Presented: req.Presented(), Status: ports.HostTrustMismatch, Reason: "fingerprint mismatch"}
	switch {
	case revoked:
		spec.Status, spec.Reason = ports.HostTrustRevoked, "key revoked"
	case len(known) == 0:
		spec.Status, spec.Reason = ports.HostTrustUnknown, "unknown host key"
	default:
		for _, k := range known {
			spec.ExpectedFingerprints = append(spec.ExpectedFingerprints, k.Fingerprint())
			if k.Fingerprint().Equal(spec.Presented.Fingerprint()) {
				spec.Status, spec.Reason = ports.HostTrustTrusted, ""
			}
		}
	}
	return ports.NewHostTrustCheck(spec)
}

func PreferredAlgosFromKeys(known []ports.PublicKeyInfo) (out []string) {
	for _, k := range known {
		if !slices.Contains(out, k.Algorithm()) {
			out = append(out, k.Algorithm())
		}
	}
	return out
}
