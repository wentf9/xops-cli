package inventory

import "github.com/wentf9/xops-cli/core/domain/secret"

//xops:opaque
//xops:failclosed
type AssetRefLocation uint8

//xops:opaque
//xops:failclosed
type SecretRefLocation uint8

const (
	AssetRefLocationInvalid AssetRefLocation = iota
	AssetRefNodeHost
	AssetRefNodeIdentity
	AssetRefNodeProxyJump
	AssetRefNodeParent
	AssetRefGlobalProxyJump
	AssetRefNodeProfile
	AssetRefProfileIdentity
	AssetRefProfileProxyJump
	AssetRefGraphDefaultIdentity
	AssetRefAdHocRuleProfile
)

const (
	SecretLocInvalid SecretRefLocation = iota
	SecretLocAuthPassword
	SecretLocPrivateKeyPassphrase
	SecretLocChallengeTOTP
	SecretLocChallengeSecret
	SecretLocNodePrivilege
	SecretLocProfilePrivilege
	SecretLocPending
)

func ParseAssetRefLocation(raw string) (AssetRefLocation, error) {
	return parseEnumByName(raw, AssetRefNodeHost, AssetRefAdHocRuleProfile, AssetRefLocationInvalid, AssetRefLocation.String, ErrInvalidGraph)
}
func ParseSecretRefLocation(raw string) (SecretRefLocation, error) {
	return parseEnumByName(raw, SecretLocAuthPassword, SecretLocPending, SecretLocInvalid, SecretRefLocation.String, ErrInvalidGraph)
}
func (l AssetRefLocation) IsValid() bool {
	return l >= AssetRefNodeHost && l <= AssetRefAdHocRuleProfile
}
func (l AssetRefLocation) IsZero() bool { return l == AssetRefLocationInvalid }
func (l AssetRefLocation) String() string {
	return enumName(uint8(l), "invalid", "invalid",
		"node_host", "node_identity", "node_proxy_jump", "node_parent", "global_proxy_jump",
		"node_profile", "profile_identity", "profile_proxy_jump", "graph_default_identity", "adhoc_rule_profile")
}
func (l AssetRefLocation) AppendText(b []byte) ([]byte, error) {
	return appendValidText(b, l.IsValid(), l.String(), ErrInvalidGraph)
}
func (l AssetRefLocation) MarshalText() ([]byte, error) { return l.AppendText(nil) }
func (l *AssetRefLocation) UnmarshalText(b []byte) error {
	return unmarshalText(l, b, ParseAssetRefLocation)
}
func (l SecretRefLocation) IsValid() bool { return l >= SecretLocAuthPassword && l <= SecretLocPending }
func (l SecretRefLocation) IsZero() bool  { return l == SecretLocInvalid }

func (l SecretRefLocation) IsIdentityAuthLocation() bool {
	switch l {
	case SecretLocAuthPassword, SecretLocPrivateKeyPassphrase, SecretLocChallengeTOTP, SecretLocChallengeSecret:
		return true
	default:
		return false
	}
}
func (l SecretRefLocation) String() string {
	return enumName(uint8(l), "invalid", "invalid",
		"auth_password", "private_key_passphrase", "challenge_totp", "challenge_secret",
		"node_privilege", "profile_privilege", "pending")
}
func (l SecretRefLocation) AppendText(b []byte) ([]byte, error) {
	return appendValidText(b, l.IsValid(), l.String(), ErrInvalidGraph)
}
func (l SecretRefLocation) MarshalText() ([]byte, error) { return l.AppendText(nil) }
func (l *SecretRefLocation) UnmarshalText(b []byte) error {
	return unmarshalText(l, b, ParseSecretRefLocation)
}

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

func ProfilePrivSecretRefs(p Profile) []secret.Ref {
	if !p.IsValid() {
		return nil
	}
	if ref, ok := p.PrivilegePasswordRef().Get(); ok && ref.IsValid() {
		return []secret.Ref{ref}
	}
	return nil
}
