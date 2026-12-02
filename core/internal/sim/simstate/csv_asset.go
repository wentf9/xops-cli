package simstate

import (
	"strconv"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/ports"
)

// AppendCSVAsset 解析单行 CSV 资产（alias,addr,port,user）并追加至 ImportBundleSpec（不附带 SyncSource）。
func AppendCSVAsset(spec *inventory.ImportBundleSpec, line string) error {
	return AppendCSVAssetWithSource(spec, line, "", "", "")
}

// AppendCSVAssetWithSource 解析单行 CSV 资产（alias,addr,port,user）并追加至 ImportBundleSpec；
// 当 sourceKey 非空时，为 Host、Identity 与 Node 统一附带同源 SyncSource(format, sourceKey, alias, originFile)。
func AppendCSVAssetWithSource(spec *inventory.ImportBundleSpec, line, format, sourceKey, originFile string) error {
	p := strings.Split(line, ",")
	if len(p) != 4 {
		return ports.ErrCorruptData
	}
	alias, addr, userStr := strings.TrimSpace(p[0]), strings.TrimSpace(p[1]), strings.TrimSpace(p[3])
	portNum, pErr := strconv.ParseUint(strings.TrimSpace(p[2]), 10, 16)
	if pErr != nil || portNum == 0 {
		return ports.ErrCorruptData
	}
	syncOpt, eSync := buildLineSyncSource(format, sourceKey, alias, originFile)
	ch, e0 := netaddr.ParseCanonicalHost(addr)
	ep, e1 := netaddr.NewEndpoint(ch, uint16(portNum))
	hid, e2 := inventory.ParseHostID("host-" + alias)
	iid, e3 := inventory.ParseIdentityID("ident-" + alias)
	nid, e4 := inventory.ParseNodeID(alias)
	user, e5 := option.ParseUsername(userStr)
	auth, e6 := inventory.NewAuthAgent(algebraic.None[inventory.AgentSpec]())
	h, e7 := inventory.NewHost(inventory.HostSpec{ID: hid, Endpoint: ep, SyncSource: syncOpt})
	id, e8 := inventory.NewIdentity(inventory.IdentitySpec{ID: iid, User: user, Auth: auth, SyncSource: syncOpt})
	n, e9 := inventory.NewNode(inventory.NodeSpec{
		ID: nid, HostRef: hid, IdentityRef: algebraic.Some(iid),
		Proxy: option.NewProxyUnset(), Options: option.UnsetOptionLayer(),
		Origin: inventory.NewOriginManaged(), SyncSource: syncOpt,
	})
	if err := firstErr(eSync, e0, e1, e2, e3, e4, e5, e6, e7, e8, e9); err != nil {
		return err
	}
	spec.Hosts, spec.Identities, spec.Nodes = append(spec.Hosts, h), append(spec.Identities, id), append(spec.Nodes, n)
	return nil
}

func buildLineSyncSource(format, sourceKey, externalID, originFile string) (algebraic.Option[inventory.SyncSource], error) {
	if strings.TrimSpace(sourceKey) == "" {
		return algebraic.None[inventory.SyncSource](), nil
	}
	ss, err := inventory.NewSyncSource(inventory.SyncSourceSpec{
		Format: format, SourceKey: sourceKey, ExternalID: externalID, OriginFile: originFile,
	})
	if err != nil {
		return algebraic.None[inventory.SyncSource](), err
	}
	return algebraic.Some(ss), nil
}

// firstErr 返回参数列表中首个非 nil 错误（与 memtree.FirstErr 语义一致的本包私有副本）。
func firstErr(errs ...error) error {
	for _, err := range errs {
		if err != nil {
			return err
		}
	}
	return nil
}
