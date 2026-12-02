package invval

import (
	"github.com/wentf9/xops-cli/core/domain/inventory/internal/invgraph"
	"github.com/wentf9/xops-cli/core/domain/secret"
)

// AssetRefLocation 与 SecretRefLocation 分别标识资产图引用与 6 位置凭据引用类别（零值失败关闭）。
//
//xops:opaque
//xops:failclosed
type AssetRefLocation uint8

//xops:opaque
//xops:failclosed
type SecretRefLocation uint8

const (
	AssetRefLocationInvalid      AssetRefLocation = iota // 无效资产引用位置（零值失败关闭）
	AssetRefNodeHost                                     // Node.HostRef -> Host
	AssetRefNodeIdentity                                 // Node.IdentityRef -> Identity
	AssetRefNodeProxyJump                                // Node.ProxyJump -> Node/Alias
	AssetRefNodeParent                                   // OriginAdHoc.ParentNode -> Node
	AssetRefGlobalProxyJump                              // 顶层全局 options.proxy -> Node/Alias
	AssetRefNodeProfile                                  // Node.Profiles -> Profile
	AssetRefProfileIdentity                              // Profile.IdentityRef -> Identity
	AssetRefProfileProxyJump                             // Profile.ProxyJump -> Node/Alias
	AssetRefGraphDefaultIdentity                         // Graph.DefaultIdentity -> Identity
	AssetRefAdHocRuleProfile                             // 顶层只读 adhoc_rules[].profile -> Profile
)

const (
	SecretLocInvalid              SecretRefLocation = iota // 无效凭据引用位置（零值失败关闭）
	SecretLocAuthPassword                                  // 位置 1：Identity.Auth -> AuthPassword
	SecretLocPrivateKeyPassphrase                          // 位置 2：Identity.Auth -> AuthPrivateKey.PassphraseBinding
	SecretLocChallengeTOTP                                 // 位置 3：Identity.Auth -> KeyboardInteractive -> RuleTOTP
	SecretLocChallengeSecret                               // 位置 4：Identity.Auth -> KeyboardInteractive -> RuleSecretRef
	SecretLocNodePrivilege                                 // 位置 5：Node.PrivilegePasswordRef
	SecretLocProfilePrivilege                              // 位置 6：Profile.PrivilegePasswordRef（排在 NodePrivilege 之后，严守 AuthPassword..ChallengeSecret 连续区间）
	SecretLocPending                                       // 扩展位置：待确认会话 / 运行期覆盖引用
)

// ParseAssetRefLocation 与 ParseSecretRefLocation 严格解析规范小写引用位置文本。
func ParseAssetRefLocation(raw string) (AssetRefLocation, error) {
	return invgraph.ParseEnumByName(raw, AssetRefNodeHost, AssetRefAdHocRuleProfile, AssetRefLocationInvalid, AssetRefLocation.String, ErrInvalidGraph)
}
func ParseSecretRefLocation(raw string) (SecretRefLocation, error) {
	return invgraph.ParseEnumByName(raw, SecretLocAuthPassword, SecretLocPending, SecretLocInvalid, SecretRefLocation.String, ErrInvalidGraph)
}
func (l AssetRefLocation) IsValid() bool {
	return l >= AssetRefNodeHost && l <= AssetRefAdHocRuleProfile
}
func (l AssetRefLocation) IsZero() bool { return l == AssetRefLocationInvalid }
func (l AssetRefLocation) String() string {
	return invgraph.EnumName(uint8(l), "invalid", "invalid",
		"node_host", "node_identity", "node_proxy_jump", "node_parent", "global_proxy_jump",
		"node_profile", "profile_identity", "profile_proxy_jump", "graph_default_identity", "adhoc_rule_profile")
}
func (l AssetRefLocation) AppendText(b []byte) ([]byte, error) {
	return invgraph.AppendValidText(b, l.IsValid(), l.String(), ErrInvalidGraph)
}
func (l AssetRefLocation) MarshalText() ([]byte, error) { return l.AppendText(nil) }
func (l *AssetRefLocation) UnmarshalText(b []byte) error {
	return unmarshalText(l, b, ParseAssetRefLocation)
}
func (l SecretRefLocation) IsValid() bool { return l >= SecretLocAuthPassword && l <= SecretLocPending }
func (l SecretRefLocation) IsZero() bool  { return l == SecretLocInvalid }
func (l SecretRefLocation) String() string {
	return invgraph.EnumName(uint8(l), "invalid", "invalid",
		"auth_password", "private_key_passphrase", "challenge_totp", "challenge_secret",
		"node_privilege", "profile_privilege", "pending")
}
func (l SecretRefLocation) AppendText(b []byte) ([]byte, error) {
	return invgraph.AppendValidText(b, l.IsValid(), l.String(), ErrInvalidGraph)
}
func (l SecretRefLocation) MarshalText() ([]byte, error) { return l.AppendText(nil) }
func (l *SecretRefLocation) UnmarshalText(b []byte) error {
	return unmarshalText(l, b, ParseSecretRefLocation)
}

// AssetReference、SecretReference 与 PendingSecretRef 描述资产反向引用与 6 位置凭据引用模型。
type (
	AssetReference struct {
		Location     AssetRefLocation `json:"location"`
		FromNode     NodeID           `json:"from_node,omitzero"`
		FromProfile  ProfileID        `json:"from_profile,omitzero"`
		FromExternal string           `json:"from_external,omitzero"`
		Target       string           `json:"target"`
		ViaAlias     string           `json:"via_alias,omitzero"`
	}
	SecretReference struct {
		Location SecretRefLocation `json:"location"`
		OwnerID  string            `json:"owner_id"`
		RuleName string            `json:"rule_name,omitzero"`
		Ref      secret.Ref        `json:"ref"`
	}
	PendingSecretRef struct {
		OwnerID string     `json:"owner_id"`
		Ref     secret.Ref `json:"ref"`
	}
)

// ProfilePrivSecretRefs 返回 Profile 可选提权口令凭据引用切片；无效或未设置返回 nil。
func ProfilePrivSecretRefs(p Profile) []secret.Ref {
	if !p.IsValid() {
		return nil
	}
	if ref, ok := p.PrivilegePasswordRef().Get(); ok && ref.IsValid() {
		return []secret.Ref{ref}
	}
	return nil
}
