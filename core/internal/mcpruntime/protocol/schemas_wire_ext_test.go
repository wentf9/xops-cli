package protocol_test

import (
	jsonv2 "encoding/json/v2"
	"slices"
	"testing"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/domain/playbook"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime/protocol"
	"github.com/wentf9/xops-cli/core/ports"
)

func TestSchemasContract_NestedWireStructsBidirectional(t *testing.T) {
	defer goleak.VerifyNone(t)

	byName, _ := loadToolSchemaMap(t)
	assertInventoryNestedSchemasExact(t, digObj(t, byName[protocol.ToolNameNodes].obj, "properties"))
	assertExecSelectorSchemaExact(t, digObj(t, byName[protocol.ToolNameTerminalExec].obj, "properties"))
	assertAnchorAndHandleSchemasExact(t, byName)
}

func assertInventoryNestedSchemasExact(t *testing.T, nodesProps map[string]any) {
	t.Helper()
	h, ident, prof, node, bundle, ss, lp, priv, warn := buildSampleInventoryAssets(t)
	assertCompactObjectWireKeys(t, "nodes.host", digObj(t, nodesProps, "host"),
		[]string{"aliases", "description", "endpoint", "id", "sync_source", "tags"}, h)
	assertCompactObjectWireKeys(t, "nodes.identity", digObj(t, nodesProps, "identity"),
		[]string{"auth", "description", "id", "sync_source", "tags", "user"}, ident)
	assertCompactObjectWireKeys(t, "nodes.profile", digObj(t, nodesProps, "profile"),
		[]string{"description", "execution", "id", "identity", "options", "privilege", "privilege_password_ref", "proxy", "tags"}, prof)
	assertCompactObjectWireKeys(t, "nodes.node", digObj(t, nodesProps, "node"),
		[]string{"aliases", "description", "execution", "host", "id", "identity", "options", "origin", "privilege", "privilege_password_ref", "profiles", "proxy", "sync_source", "tags"}, node)
	assertCompactObjectWireKeys(t, "nodes.bundle", digObj(t, nodesProps, "bundle"),
		[]string{"hosts", "identities", "nodes", "source_format", "warnings"}, bundle)

	assertWireKeysExact(t, "bundle.warnings[]", []string{"code", "message", "subject"}, warn)
	assertWireKeysExact(t, "sync_source", []string{"external_id", "format", "origin_file", "source_key"}, ss)
	assertWireKeysExact(t, "execution", []string{"interpreter", "launch_dialect", "login"}, lp)
	suPriv := must(inventory.NewPrivilegePolicy(inventory.PrivilegePolicySpec{Method: inventory.PrivilegePolicySu, PromptPattern: algebraic.Some("Password:")}))(t)
	assertWireKeysExact(t, "privilege", []string{"method", "non_interactive", "prompt_pattern"}, priv, suPriv)
	adHoc := must(inventory.NewOriginAdHoc(algebraic.Some(must(inventory.ParseNodeID("bastion"))(t))))(t)
	assertWireKeysExact(t, "node.origin", []string{"kind", "parent_node"}, *inventory.NewOriginManaged(), *adHoc)

	jump, cmdProxy := must(option.ParseProxyJump("bastion"))(t), must(option.ParseProxyCommand("nc %h %p"))(t)
	jumpCmd := option.ComposeProxyRoute(jump, cmdProxy).(*option.ProxyJumpChain)
	jumpOff := option.ComposeProxyRoute(jump, option.NewProxyDisabled()).(*option.ProxyJumpChain)
	assertWireKeysExact(t, "proxy",
		[]string{"command", "hops", "kind", "scope", "shadowed_cmd", "shadowed_disabled"},
		*jumpCmd, *jumpOff, *cmdProxy.(*option.ProxyCommandSpec), *option.NewProxyJumpDisabled())
	assertPolymorphicAuthWireExact(t)
}

func assertPolymorphicAuthWireExact(t *testing.T) {
	t.Helper()
	kp, cp := must(inventory.ParseKeyPathSpec("~/.ssh/id_ed25519"))(t), must(inventory.ParseCertPathSpec("~/.ssh/id_ed25519-cert.pub"))(t)
	fp, ref := inventory.KeyFingerprintFromSHA256([32]byte{9, 8, 7}), must(secret.ParseRef("vault/k1"))(t)
	pb := must(inventory.NewKeyPassphraseBinding(ref, fp))(t)
	pw := must(inventory.NewAuthPassword(ref))(t)
	pk := must(inventory.NewAuthPrivateKey(must(algebraic.NonEmptyFromSlice([]inventory.KeyPathSpec{kp}))(t), algebraic.Some(pb), []inventory.CertPathSpec{cp}))(t)
	ag := must(inventory.NewAuthAgentWithFilter(algebraic.Some(must(inventory.ParseAgentSpec("SSH_AUTH_SOCK"))(t)), []inventory.KeyFingerprint{fp}, true))(t)
	rCmd := must(inventory.NewRuleCommand(inventory.ChallengeRuleMeta{
		Name:               "r1",
		PromptPattern:      "OTP",
		InstructionPattern: "Auth",
	}, "/usr/bin/otp", []string{"-n"}, algebraic.Some(algebraic.FromStdDuration(5_000_000_000))))(t)
	rTOTP := must(inventory.NewRuleTOTP(inventory.ChallengeRuleMeta{Name: "r2", PromptPattern: "Code"}, ref))(t)
	rSec := must(inventory.NewRuleSecretRef(inventory.ChallengeRuleMeta{Name: "r3", PromptPattern: "Pin"}, ref))(t)
	rLogin := must(inventory.NewRuleLoginPassword(inventory.ChallengeRuleMeta{Name: "r4", PromptPattern: "Pass"}))(t)
	ki := must(inventory.NewAuthKeyboardInteractive(must(algebraic.NonEmptyFromSlice([]inventory.ChallengeRule{rCmd, rTOTP, rSec, rLogin}))(t)))(t)
	comp := must(inventory.NewAuthComposite(must(algebraic.NonEmptyFromSlice([]inventory.AuthMethod{pk, ag}))(t)))(t)

	assertWireKeysExact(t, "identity.auth",
		[]string{"agent_spec", "allowed_fingerprints", "cert_paths", "identities_only", "key_paths", "kind", "methods", "passphrase", "password_ref", "rules"},
		*pw, *pk, *ag, *ki, *comp)
	assertWireKeysExact(t, "identity.auth.passphrase", []string{"key_fingerprint", "passphrase_ref"}, pb)
	assertWireKeysExact(t, "identity.auth.rules[]",
		[]string{"args", "command", "instruction_pattern", "kind", "name", "prompt_pattern", "secret_ref", "timeout", "totp_secret_ref"},
		*rCmd, *rTOTP, *rSec, *rLogin)
}

func buildSampleInventoryAssets(t *testing.T) (
	inventory.Host,
	inventory.Identity,
	inventory.Profile,
	inventory.Node,
	inventory.ImportBundle,
	inventory.SyncSource,
	execution.LaunchProfile,
	inventory.PrivilegePolicy,
	inventory.ImportWarning,
) {
	t.Helper()
	hostID, ep := must(inventory.ParseHostID("host-1"))(t), must(netaddr.ParseEndpoint("10.0.0.10:2222"))(t)
	alias, tag := must(inventory.ParseAlias("web-alias"))(t), must(inventory.ParseTag("prod"))(t)
	ss := must(inventory.NewSyncSource(inventory.SyncSourceSpec{Format: "csv", SourceKey: "fleet.csv", ExternalID: "row-1", OriginFile: "fleet.csv"}))(t)
	h := must(inventory.NewHost(inventory.HostSpec{
		ID:          hostID,
		Endpoint:    ep,
		Aliases:     []inventory.Alias{alias},
		Description: "web host",
		Tags:        []inventory.Tag{tag},
		SyncSource:  algebraic.Some(ss),
	}))(t)
	identID, user, pwRef := must(inventory.ParseIdentityID("id-1"))(t), must(option.ParseUsername("ops"))(t), must(secret.ParseRef("vault/ops-pw"))(t)
	ident := must(inventory.NewIdentity(inventory.IdentitySpec{
		ID:          identID,
		User:        user,
		Auth:        must(inventory.NewAuthPassword(pwRef))(t),
		Description: "ops user",
		Tags:        []inventory.Tag{tag},
		SyncSource:  algebraic.Some(ss),
	}))(t)
	profID := must(inventory.ParseProfileID("prof-1"))(t)
	lp := must(execution.POSIXLaunchProfile(execution.InterpreterBash, execution.LoginModeDisabled))(t)
	priv := must(inventory.NewPrivilegePolicy(inventory.PrivilegePolicySpec{Method: inventory.PrivilegePolicySudo, NonInteractive: true}))(t)
	proxy, opts := must(option.ParseProxyJump("bastion"))(t), must(option.ParseOptionLayer("ConnectTimeout=5"))(t)
	prof := must(inventory.NewProfile(inventory.ProfileSpec{
		ID:                   profID,
		IdentityRef:          algebraic.Some(identID),
		Proxy:                proxy,
		Options:              opts,
		Execution:            algebraic.Some(lp),
		Privilege:            algebraic.Some(priv),
		PrivilegePasswordRef: algebraic.Some(pwRef),
		Tags:                 []inventory.Tag{tag},
		Description:          "base profile",
	}))(t)
	node := must(inventory.NewNode(inventory.NodeSpec{
		ID:                   must(inventory.ParseNodeID("node-1"))(t),
		HostRef:              hostID,
		IdentityRef:          algebraic.Some(identID),
		Profiles:             []inventory.ProfileID{profID},
		Aliases:              []inventory.Alias{alias},
		Tags:                 []inventory.Tag{tag},
		Proxy:                proxy,
		Execution:            algebraic.Some(lp),
		Options:              opts,
		Privilege:            algebraic.Some(priv),
		PrivilegePasswordRef: algebraic.Some(pwRef),
		Origin:               inventory.NewOriginManaged(),
		SyncSource:           algebraic.Some(ss),
		Description:          "web node",
	}))(t)
	warn := must(inventory.NewImportWarning("W_DEMO", "row-1", "sample warning"))(t)
	bundle := must(inventory.NewImportBundle(inventory.ImportBundleSpec{
		SourceFormat: "csv",
		Hosts:        []inventory.Host{h},
		Identities:   []inventory.Identity{ident},
		Nodes:        []inventory.Node{node},
		Warnings:     []inventory.ImportWarning{warn},
	}))(t)
	return h, ident, prof, node, bundle, ss, lp, priv, warn
}

func assertExecSelectorSchemaExact(t *testing.T, execProps map[string]any) {
	t.Helper()
	n1, n2 := must(inventory.ParseNodeID("web-1"))(t), must(inventory.ParseNodeID("web-2"))(t)
	t1, t2 := must(inventory.ParseTag("prod"))(t), must(inventory.ParseTag("canary"))(t)
	selAll := must(playbook.NewTargetSelector(playbook.TargetSelectorSpec{All: true}))(t)
	selList := must(playbook.NewTargetSelector(playbook.TargetSelectorSpec{
		Nodes:        []inventory.NodeID{n1},
		Tags:         []inventory.Tag{t1},
		ExcludeNodes: []inventory.NodeID{n2},
		ExcludeTags:  []inventory.Tag{t2},
	}))(t)
	assertWireUnionExact(t, "terminal_exec.selector", digObj(t, execProps, "selector"), selAll, selList)
}

func assertAnchorAndHandleSchemasExact(t *testing.T, byName map[string]parsedToolSchema) {
	t.Helper()
	anchor := must(ports.NewRemoteFileAnchor(ports.RemoteFileRegular, true, 7, 42))(t)
	anchorKeys := []string{"dev", "file_type", "has_dev_ino", "ino"}
	assertCompactObjectWireKeys(t, "file.expected_anchor", digObj(t, byName[protocol.ToolNameFile].obj, "properties", "expected_anchor"), anchorKeys, anchor)
	assertCompactObjectWireKeys(t, "transfer.expected_anchor", digObj(t, byName[protocol.ToolNameTransfer].obj, "properties", "expected_anchor"), anchorKeys, anchor)
	pd := plan.PlanDigestFromSHA256([32]byte{1, 2, 3})
	binding := must(security.NewOperationBinding(security.OperationBindingSpec{
		Capability: security.CapabilityExecute, Tool: "terminal_session", Action: "open", NodeID: "web-1", NodeIDs: []string{"web-1"},
		Endpoint: algebraic.Some(must(netaddr.ParseEndpoint("10.0.0.1:22"))(t)), CanonicalPaths: []string{"/tmp"}, RecursivePaths: []string{"/var"},
		CommandDigest: algebraic.Some(security.DigestBytes([]byte("cmd"))), PlanDigest: algebraic.Some(pd.SecurityDigest()), Parameters: map[string]string{"term": "xterm"},
	}))(t)
	h := must(plan.NewManagedHandle[plan.KindPTY](must(plan.ParseHandleID("hdl-1"))(t), 1, pd, binding))(t)
	handleKeys := []string{"binding", "gen", "id", "kind", "plan_digest"}
	bindingKeys := []string{"action", "canonical_paths", "capability", "command_digest", "endpoint", "node_id", "node_ids", "parameters", "plan_digest", "recursive_paths", "tool"}
	for _, tool := range []string{protocol.ToolNameTerminalSession, protocol.ToolNameTransfer, protocol.ToolNameTunnel, protocol.ToolNameGUI} {
		assertCompactObjectWireKeys(t, tool+".handle", digObj(t, byName[tool].obj, "properties", "handle"), handleKeys, h)
	}
	assertWireKeysExact(t, "handle.binding", bindingKeys, binding)
}

func assertCompactObjectWireKeys(t *testing.T, label string, schemaObj map[string]any, wantWireKeys []string, samples ...any) {
	t.Helper()
	assertCompactedOpaqueObject(t, label, schemaObj)
	assertWireKeysExact(t, label, wantWireKeys, samples...)
}

func assertWireKeysExact(t *testing.T, label string, wantKeys []string, samples ...any) {
	t.Helper()
	gotWire := collectWireKeys(t, label, samples...)
	wantSorted := slices.Clone(wantKeys)
	slices.Sort(wantSorted)
	if !slices.Equal(gotWire, wantSorted) {
		t.Fatalf("%s 线协议字段集合失配:\nwire=%v\nwant=%v", label, gotWire, wantSorted)
	}
}

func assertWireUnionExact(t *testing.T, label string, schemaObj map[string]any, samples ...any) {
	t.Helper()
	gotWire, wantSchema := collectWireKeys(t, label, samples...), sortedKeys(digObj(t, schemaObj, "properties"))
	if !slices.Equal(gotWire, wantSchema) {
		t.Fatalf("%s 线协议与 Schema properties 双向失配:\nwire  =%v\nschema=%v", label, gotWire, wantSchema)
	}
}

func collectWireKeys(t *testing.T, label string, samples ...any) []string {
	t.Helper()
	emitted := make(map[string]any)
	for _, v := range samples {
		raw := must(protocol.MarshalCanonical(v))(t)
		var obj map[string]any
		if err := jsonv2.Unmarshal(raw, &obj); err != nil {
			t.Fatalf("%s Unmarshal wire JSON: %v", label, err)
		}
		for k := range obj {
			emitted[k] = struct{}{}
		}
	}
	return sortedKeys(emitted)
}
