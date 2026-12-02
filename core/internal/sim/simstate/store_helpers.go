package simstate

import (
	"crypto/sha256"
	"slices"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/ports"
)

// CloneGraph 按值深拷贝合法资产图，完整保留 Hosts/Identities/Profiles/DefaultIdentity/Nodes/KnownStores
// 及各实体的 SyncSource 与自定义跳板深度（避免 > DefaultMaxJumpDepth 的合法图在持久化往返中被误拒）。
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

// ParseCSVImportBundle 解析整段 CSV 资产文本（跳过空行与 # 注释）并构造不可变 ImportBundle。
func ParseCSVImportBundle(format string, raw []byte) (inventory.ImportBundle, error) {
	return ParseCSVImportBundleWithSource(format, "", "", raw)
}

// ParseCSVImportBundleWithSource 解析整段 CSV 资产文本并可选附带统一根同步作用域元数据，构造不可变 ImportBundle。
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

// SignSimKey 对仿真密钥指纹、算法与载荷计算确定性 SHA-256 签名（零真实私钥材料）。
func SignSimKey(prefix string, key inventory.KeyFingerprint, algorithm string, data []byte) (ports.Signature, error) {
	h := sha256.New()
	_, _ = h.Write([]byte(prefix + key.String() + ":" + algorithm))
	_, _ = h.Write(data)
	return ports.NewSignature(algorithm, h.Sum(nil))
}

// BuildHostTrustCheck 按 Endpoint 信任列表与吊销表构造确定性 HostTrustCheck 结论。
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

// PreferredAlgosFromKeys 从端点已信任公钥切片提取去重且保序的偏好密钥算法列表。
func PreferredAlgosFromKeys(known []ports.PublicKeyInfo) (out []string) {
	for _, k := range known {
		if !slices.Contains(out, k.Algorithm()) {
			out = append(out, k.Algorithm())
		}
	}
	return out
}
