package tckutil

import (
	"crypto/sha256"
	"io"
	"testing"
	"time"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/domain/fsm"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/ports"
)

// MustEndpoint 构造合法测试端点，失败时立即终止当前测试。
func MustEndpoint(t *testing.T, host string, port uint16) netaddr.Endpoint {
	t.Helper()
	ch, err := netaddr.ParseCanonicalHost(host)
	RequireNoErr(t, err, "ParseCanonicalHost")
	ep, err := netaddr.NewEndpoint(ch, port)
	RequireNoErr(t, err, "NewEndpoint")
	return ep
}

// MustRef 构造合法测试机密引用。
func MustRef(t *testing.T, store, id string) secret.Ref {
	t.Helper()
	ref, err := secret.NewRef(store, id)
	RequireNoErr(t, err, "secret.NewRef")
	return ref
}

// MustFingerprint 构造合法测试公钥指纹。
func MustFingerprint(t *testing.T, raw string) inventory.KeyFingerprint {
	t.Helper()
	fp, err := inventory.ParseKeyFingerprint(raw)
	RequireNoErr(t, err, "ParseKeyFingerprint")
	return fp
}

// MustPublicKey 构造合法测试 PublicKeyInfo（使用不同种子区分公钥内容）。
func MustPublicKey(t *testing.T, fpRaw string, seed byte) ports.PublicKeyInfo {
	t.Helper()
	pk, err := ports.NewPublicKeyInfo(ports.PublicKeyInfoSpec{
		Algorithm:   "ssh-ed25519",
		Fingerprint: MustFingerprint(t, fpRaw),
		WireBlob:    []byte{0x00, 0x00, 0x00, 0x0b, 's', 's', 'h', '-', 'e', 'd', '2', '5', '5', '1', '9', seed},
		Comment:     "tck@example",
	})
	RequireNoErr(t, err, "NewPublicKeyInfo")
	return pk
}

// MustGraph 构造携带指定节点标签的最小合法资产图（供 InventoryStore 契约套件使用）。
func MustGraph(t *testing.T, suffix string) inventory.Graph {
	t.Helper()
	hid, err := inventory.ParseHostID("host-" + suffix)
	RequireNoErr(t, err, "ParseHostID")
	iid, err := inventory.ParseIdentityID("ident-" + suffix)
	RequireNoErr(t, err, "ParseIdentityID")
	nid, err := inventory.ParseNodeID("node-" + suffix)
	RequireNoErr(t, err, "ParseNodeID")
	user, err := option.ParseUsername("ops")
	RequireNoErr(t, err, "ParseUsername")
	auth, err := inventory.NewAuthAgent(algebraic.None[inventory.AgentSpec]())
	RequireNoErr(t, err, "NewAuthAgent")
	host, err := inventory.NewHost(inventory.HostSpec{ID: hid, Endpoint: MustEndpoint(t, "198.51.100.10", 22)})
	RequireNoErr(t, err, "NewHost")
	ident, err := inventory.NewIdentity(inventory.IdentitySpec{ID: iid, User: user, Auth: auth})
	RequireNoErr(t, err, "NewIdentity")
	node, err := inventory.NewNode(inventory.NodeSpec{
		ID: nid, HostRef: hid, IdentityRef: algebraic.Some(iid),
		Proxy: option.NewProxyUnset(), Options: option.UnsetOptionLayer(), Origin: inventory.NewOriginManaged(),
	})
	RequireNoErr(t, err, "NewNode")
	graph, err := inventory.NewGraph(inventory.GraphSpec{
		Hosts: []inventory.Host{host}, Identities: []inventory.Identity{ident}, Nodes: []inventory.Node{node},
	})
	RequireNoErr(t, err, "NewGraph")
	return graph
}

func mustSyncSource(t *testing.T, extID string) inventory.SyncSource {
	t.Helper()
	ss, err := inventory.NewSyncSource(inventory.SyncSourceSpec{
		Format:     "openssh",
		SourceKey:  "/etc/ssh/config",
		ExternalID: extID,
		OriginFile: "/etc/ssh/config.d/tck.conf",
	})
	RequireNoErr(t, err, "NewSyncSource")
	return ss
}

func mustRichProfiles(t *testing.T, suffix string, iid inventory.IdentityID, jumpNode inventory.NodeID) (inventory.Profile, inventory.Profile) {
	t.Helper()
	pidA, err := inventory.ParseProfileID("prof-a-" + suffix)
	RequireNoErr(t, err, "ParseProfileID(a)")
	pidB, err := inventory.ParseProfileID("prof-b-" + suffix)
	RequireNoErr(t, err, "ParseProfileID(b)")
	tagA, err := inventory.ParseTag("tck-prof-a")
	RequireNoErr(t, err, "ParseTag(a)")
	tagB, err := inventory.ParseTag("tck-prof-b")
	RequireNoErr(t, err, "ParseTag(b)")
	proxyA, err := option.ParseProxyJump(jumpNode.String())
	RequireNoErr(t, err, "ParseProxyJump(prof-a)")
	optsA, err := option.ParseOptionLayer("ConnectTimeout 15")
	RequireNoErr(t, err, "ParseOptionLayer(prof-a)")
	execA, err := execution.NewLaunchProfile(execution.LaunchProfileSpec{
		Dialect:     algebraic.Some(execution.DialectPOSIX),
		Interpreter: execution.InterpreterBash,
		Login:       execution.LoginModeDisabled,
	})
	RequireNoErr(t, err, "NewLaunchProfile(prof-a)")
	privA, err := inventory.NewPrivilegePolicy(inventory.PrivilegePolicySpec{Method: inventory.PrivilegePolicySudo})
	RequireNoErr(t, err, "NewPrivilegePolicy(prof-a)")
	profA, err := inventory.NewProfile(inventory.ProfileSpec{
		ID: pidA, IdentityRef: algebraic.Some(iid), Proxy: proxyA, Options: optsA,
		Execution: algebraic.Some(execA), Privilege: algebraic.Some(privA),
		PrivilegePasswordRef: algebraic.Some(MustRef(t, "offline", "tck-prof-priv-"+suffix)),
		Tags:                 []inventory.Tag{tagA}, Description: "tck profile a",
	})
	RequireNoErr(t, err, "NewProfile(a)")
	profB, err := inventory.NewProfile(inventory.ProfileSpec{
		ID: pidB, Proxy: option.NewProxyUnset(), Options: option.UnsetOptionLayer(),
		Tags: []inventory.Tag{tagB}, Description: "tck profile b",
	})
	RequireNoErr(t, err, "NewProfile(b)")
	return profA, profB
}

// MustRichGraph 构造携带全量 Profile 字段（IdentityRef/Proxy/Options/Execution/Privilege/PrivilegePasswordRef/Tags/Description）、
// DefaultIdentity、可选 Node.IdentityRef、有序多 Profile 绑定与 Host/Identity/Node SyncSource 元数据的合法资产图，
// 用于 InventoryStore 往返防擦除校验（ADR-021）。
func MustRichGraph(t *testing.T, suffix string) inventory.Graph {
	t.Helper()
	hid, err := inventory.ParseHostID("host-" + suffix)
	RequireNoErr(t, err, "ParseHostID")
	iid, err := inventory.ParseIdentityID("ident-" + suffix)
	RequireNoErr(t, err, "ParseIdentityID")
	nidDirect, err := inventory.ParseNodeID("node-" + suffix)
	RequireNoErr(t, err, "ParseNodeID(direct)")
	nidProf, err := inventory.ParseNodeID("node-prof-" + suffix)
	RequireNoErr(t, err, "ParseNodeID(prof)")
	nidDef, err := inventory.ParseNodeID("node-def-" + suffix)
	RequireNoErr(t, err, "ParseNodeID(def)")
	user, err := option.ParseUsername("ops")
	RequireNoErr(t, err, "ParseUsername")
	auth, err := inventory.NewAuthAgent(algebraic.None[inventory.AgentSpec]())
	RequireNoErr(t, err, "NewAuthAgent")
	host, err := inventory.NewHost(inventory.HostSpec{
		ID: hid, Endpoint: MustEndpoint(t, "198.51.100.20", 2222),
		SyncSource: algebraic.Some(mustSyncSource(t, "host-"+suffix)),
	})
	RequireNoErr(t, err, "NewHost")
	ident, err := inventory.NewIdentity(inventory.IdentitySpec{
		ID: iid, User: user, Auth: auth,
		SyncSource: algebraic.Some(mustSyncSource(t, "ident-"+suffix)),
	})
	RequireNoErr(t, err, "NewIdentity")
	profA, profB := mustRichProfiles(t, suffix, iid, nidDef)
	orderedProfiles := []inventory.ProfileID{profB.ID(), profA.ID()}
	nodeDirect, err := inventory.NewNode(inventory.NodeSpec{
		ID: nidDirect, HostRef: hid, IdentityRef: algebraic.Some(iid), Profiles: orderedProfiles,
		Proxy: option.NewProxyUnset(), Options: option.UnsetOptionLayer(), Origin: inventory.NewOriginManaged(),
		SyncSource: algebraic.Some(mustSyncSource(t, "node-"+suffix)),
	})
	RequireNoErr(t, err, "NewNode(direct)")
	nodeProf, err := inventory.NewNode(inventory.NodeSpec{
		ID: nidProf, HostRef: hid, IdentityRef: algebraic.None[inventory.IdentityID](), Profiles: orderedProfiles,
		Proxy: option.NewProxyUnset(), Options: option.UnsetOptionLayer(), Origin: inventory.NewOriginManaged(),
		SyncSource: algebraic.Some(mustSyncSource(t, "node-prof-"+suffix)),
	})
	RequireNoErr(t, err, "NewNode(prof)")
	nodeDef, err := inventory.NewNode(inventory.NodeSpec{
		ID: nidDef, HostRef: hid, IdentityRef: algebraic.None[inventory.IdentityID](),
		Proxy: option.NewProxyUnset(), Options: option.UnsetOptionLayer(), Origin: inventory.NewOriginManaged(),
	})
	RequireNoErr(t, err, "NewNode(def)")
	graph, err := inventory.NewGraph(inventory.GraphSpec{
		Hosts:           []inventory.Host{host},
		Identities:      []inventory.Identity{ident},
		Profiles:        []inventory.Profile{profA, profB},
		DefaultIdentity: algebraic.Some(iid),
		Nodes:           []inventory.Node{nodeDirect, nodeProf, nodeDef},
		KnownStores:     []string{"offline"},
	})
	RequireNoErr(t, err, "NewGraph(rich)")
	return graph
}

// MustHopAndPlan 构造合法的单跳与两跳 SealedConnectionPlan（供 DialerPort 契约套件使用）。
func MustHopAndPlan(t *testing.T) (plan.SealedConnectionPlan, plan.SealedConnectionPlan) {
	t.Helper()
	hop0 := mustHopSpec(t, 0, "bastion", "198.51.100.1", 22)
	hop1 := mustHopSpec(t, 1, "app-01", "198.51.100.2", 2222)
	single, err := plan.SealConnectionPlan(hop0)
	RequireNoErr(t, err, "SealConnectionPlan(single)")
	multi, err := plan.SealConnectionPlan(hop0, hop1)
	RequireNoErr(t, err, "SealConnectionPlan(multi)")
	return single, multi
}

func mustHopSpec(t *testing.T, idx uint32, nodeID, host string, port uint16) plan.HopSpec {
	t.Helper()
	ep := MustEndpoint(t, host, port)
	user, err := option.ParseUsername("deploy")
	RequireNoErr(t, err, "ParseUsername")
	auth, err := inventory.NewAuthAgent(algebraic.None[inventory.AgentSpec]())
	RequireNoErr(t, err, "NewAuthAgent")
	unset := option.UnsetOptionLayer()
	eff, err := option.ResolveEffectivePolicy(option.OriginManaged, ep, unset, unset, unset, unset)
	RequireNoErr(t, err, "ResolveEffectivePolicy")
	hop, err := plan.NewHopSpecFromAuth(idx, nodeID, user, auth, eff)
	RequireNoErr(t, err, "NewHopSpecFromAuth")
	return hop
}

// MustCommandPlan 构造简单的只读测试命令计划。
func MustCommandPlan(t *testing.T, cmd string) execution.CommandPlan {
	t.Helper()
	cp, err := execution.NewCommandPlan(execution.CommandPlanSpec{
		Kind:    execution.PlanKindCommand,
		Profile: execution.DefaultServerLaunchProfile(),
		Command: cmd,
	})
	RequireNoErr(t, err, "NewCommandPlan")
	return cp
}

// MustBinding 构造合法的操作绑定快照（供 Audit 与 Interaction 套件复用）。
func MustBinding(t *testing.T, tool, action string) security.OperationBinding {
	t.Helper()
	b, err := security.NewOperationBinding(security.OperationBindingSpec{
		Capability: security.CapabilityExecute,
		Tool:       tool,
		Action:     action,
		NodeID:     "node-tck",
		Endpoint:   algebraic.Some(MustEndpoint(t, "198.51.100.10", 22)),
	})
	RequireNoErr(t, err, "NewOperationBinding")
	return b
}

// MustApprovalEnvelope 构造合法的待审批挑战信封（供 InteractionPort 套件使用）。
func MustApprovalEnvelope(t *testing.T, entropy io.Reader) security.ApprovalEnvelope {
	t.Helper()
	opID, err := security.NewOperationIDFrom(entropy)
	RequireNoErr(t, err, "NewOperationIDFrom")
	nonce, err := security.NewApprovalNonceFrom(entropy)
	RequireNoErr(t, err, "NewApprovalNonceFrom")
	dec, err := security.NewDecisionNeedApproval(security.RiskDangerous, "tck approval required")
	RequireNoErr(t, err, "NewDecisionNeedApproval")
	env, err := security.NewApprovalEnvelope(security.ApprovalEnvelopeSpec{
		OperationID:  opID,
		Binding:      MustBinding(t, "sftp", "upload"),
		Risk:         security.RiskDangerous,
		Decision:     dec,
		ScopeSummary: "upload /tmp/tck.bin to node-tck",
		IssuedAt:     BaseTime(),
		TTL:          algebraic.FromStdDuration(5 * time.Minute),
		Nonce:        nonce,
	})
	RequireNoErr(t, err, "NewApprovalEnvelope")
	return env
}

// MustAuditEntry 构造合法的测试审计记录（供 AuditSink 套件使用）。
func MustAuditEntry(t *testing.T, procID ports.ProcessInstanceID, traceID security.TraceID, opID security.OperationID, phase ports.AuditPhase, outcome ports.AuditOutcome) ports.AuditEntry {
	t.Helper()
	entry, err := ports.NewAuditEntry(ports.AuditEntrySpec{
		ProcessID:   procID,
		TraceID:     traceID,
		OperationID: opID,
		Phase:       phase,
		Outcome:     outcome,
		Risk:        security.RiskSafe,
		Decision:    security.DecisionKindAllow,
		Binding:     MustBinding(t, "exec", "run"),
		Timestamp:   BaseTime(),
		Duration:    algebraic.Some(algebraic.FromStdDuration(25 * time.Millisecond)),
	})
	RequireNoErr(t, err, "NewAuditEntry")
	return entry
}

// MustV2JournalChain 构造第 1 世代合法 V2 哈希链式传输 Journal 记录序列（Init -> Chunk -> Verified -> CommitStarted -> Committed）。
func MustV2JournalChain(t *testing.T, transferID security.OperationID) []fsm.TransferJournalRecord {
	t.Helper()
	return MustV2JournalChainGen(t, transferID, 1)
}

// MustV2JournalChainGen 构造指定世代号（>=1）的合法 V2 哈希链式传输 Journal 记录序列，供双代恢复测试复用。
func MustV2JournalChainGen(t *testing.T, transferID security.OperationID, gen uint64) []fsm.TransferJournalRecord {
	t.Helper()
	remote, err := pathalg.ParseRemotePath("/var/tmp/tck-upload.bin")
	RequireNoErr(t, err, "ParseRemotePath")
	dest, err := fsm.NewUploadDest(remote)
	RequireNoErr(t, err, "NewUploadDest")
	chunkDig := security.DigestFromSHA256(sha256.Sum256([]byte("tck-chunk-payload")))
	r1, err := fsm.NewTransferJournalRecord(fsm.TransferJournalRecordSpec{
		Version: fsm.JournalVersionV2, Generation: gen, Seq: 1, Kind: fsm.JournalRecordInit,
		TransferID: transferID, Dest: algebraic.Some(dest), TotalBytes: 17, Digest: algebraic.Some(chunkDig),
	})
	RequireNoErr(t, err, "JournalInit")
	r2, err := fsm.NewTransferJournalRecord(fsm.TransferJournalRecordSpec{
		Version: fsm.JournalVersionV2, Generation: gen, Seq: 2, Kind: fsm.JournalRecordChunk,
		TransferID: transferID, Offset: 0, Length: 17, TotalBytes: 17,
		Digest: algebraic.Some(chunkDig), PrevDigest: algebraic.Some(r1.RecordDigest()),
	})
	RequireNoErr(t, err, "JournalChunk")
	r3, err := fsm.NewTransferJournalRecord(fsm.TransferJournalRecordSpec{
		Version: fsm.JournalVersionV2, Generation: gen, Seq: 3, Kind: fsm.JournalRecordVerified,
		TransferID: transferID, TotalBytes: 17, Digest: algebraic.Some(chunkDig), PrevDigest: algebraic.Some(r2.RecordDigest()),
	})
	RequireNoErr(t, err, "JournalVerified")
	r4, err := fsm.NewTransferJournalRecord(fsm.TransferJournalRecordSpec{
		Version: fsm.JournalVersionV2, Generation: gen, Seq: 4, Kind: fsm.JournalRecordCommitStarted,
		TransferID: transferID, TotalBytes: 17, PrevDigest: algebraic.Some(r3.RecordDigest()),
	})
	RequireNoErr(t, err, "JournalCommitStarted")
	r5, err := fsm.NewTransferJournalRecord(fsm.TransferJournalRecordSpec{
		Version: fsm.JournalVersionV2, Generation: gen, Seq: 5, Kind: fsm.JournalRecordCommitted,
		TransferID: transferID, TotalBytes: 17, PrevDigest: algebraic.Some(r4.RecordDigest()),
	})
	RequireNoErr(t, err, "JournalCommitted")
	return []fsm.TransferJournalRecord{r1, r2, r3, r4, r5}
}
