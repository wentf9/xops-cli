package transform

import (
	"context"
	"encoding"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/playbook"
	"github.com/wentf9/xops-cli/internal/host/store/yamlcodec"
	"github.com/wentf9/xops-cli/internal/i18n"
	"github.com/wentf9/xops-cli/internal/migrate/legacyschema"
	"github.com/wentf9/xops-cli/internal/migrate/transform/internal/xformutil"
)

var (
	_ encoding.TextAppender    = IncompatCategoryInvalid
	_ encoding.TextMarshaler   = IncompatCategoryInvalid
	_ encoding.TextUnmarshaler = (*IncompatCategory)(nil)
	_ encoding.TextAppender    = SeverityInvalid
	_ encoding.TextMarshaler   = SeverityInvalid
	_ encoding.TextUnmarshaler = (*Severity)(nil)
	_ encoding.TextAppender    = RemapKindInvalid
	_ encoding.TextMarshaler   = RemapKindInvalid
	_ encoding.TextUnmarshaler = (*RemapKind)(nil)
	_ encoding.TextAppender    = SecretPurposeInvalid
	_ encoding.TextMarshaler   = SecretPurposeInvalid
	_ encoding.TextUnmarshaler = (*SecretPurpose)(nil)
)

//xops:failclosed
type IncompatCategory string

const (
	IncompatCategoryInvalid     IncompatCategory = ""
	IncompatGuardrailDisabled   IncompatCategory = "guardrail_disabled"
	IncompatGuardrailFallback   IncompatCategory = "guardrail_fallback"
	IncompatLegacyStore         IncompatCategory = "legacy_store"
	IncompatMissingFingerprint  IncompatCategory = "missing_fingerprint"
	IncompatIdentifierRemap     IncompatCategory = "identifier_remap"
	IncompatPlaybookTemplate    IncompatCategory = "playbook_template"
	IncompatPlaybookSudoCopy    IncompatCategory = "playbook_sudo_copy"
	IncompatPlaybookHostsTarget IncompatCategory = "playbook_hosts_target"
	IncompatIgnoredField        IncompatCategory = "ignored_field"
	IncompatInvalidReference    IncompatCategory = "invalid_reference"
	IncompatFingerprintDerived  IncompatCategory = "fingerprint_derived"
)

func (c IncompatCategory) IsValid() bool {
	switch c {
	case IncompatGuardrailDisabled, IncompatGuardrailFallback,
		IncompatLegacyStore, IncompatMissingFingerprint, IncompatIdentifierRemap,
		IncompatPlaybookTemplate, IncompatPlaybookSudoCopy, IncompatPlaybookHostsTarget,
		IncompatIgnoredField, IncompatInvalidReference, IncompatFingerprintDerived:
		return true
	default:
		return false
	}
}

func (c IncompatCategory) IsZero() bool { return !c.IsValid() }

func (c IncompatCategory) String() string { return xformutil.EnumString(c) }

func (c IncompatCategory) AppendText(b []byte) ([]byte, error) {
	return xformutil.AppendEnumText(b, c, "incompat_category")
}

func (c IncompatCategory) MarshalText() ([]byte, error) { return c.AppendText(nil) }

func (c *IncompatCategory) UnmarshalText(t []byte) error {
	return xformutil.UnmarshalEnumText(c, t, "incompat_category")
}

//xops:failclosed
type Severity string

const (
	SeverityInvalid  Severity = ""
	SeverityBlocking Severity = "blocking"
	SeverityWarning  Severity = "warning"
	SeverityInfo     Severity = "info"
)

func (s Severity) IsValid() bool {
	return s == SeverityBlocking || s == SeverityWarning || s == SeverityInfo
}

func (s Severity) IsZero() bool { return !s.IsValid() }

func (s Severity) String() string { return xformutil.EnumString(s) }

func (s Severity) AppendText(b []byte) ([]byte, error) {
	return xformutil.AppendEnumText(b, s, "severity")
}

func (s Severity) MarshalText() ([]byte, error) { return s.AppendText(nil) }

func (s *Severity) UnmarshalText(t []byte) error {
	return xformutil.UnmarshalEnumText(s, t, "severity")
}

//xops:failclosed
type RemapKind string

const (
	RemapKindInvalid    RemapKind = ""
	RemapKindHost       RemapKind = "host"
	RemapKindHostAlias  RemapKind = "host_alias"
	RemapKindIdentity   RemapKind = "identity"
	RemapKindNode       RemapKind = "node"
	RemapKindNodeAlias  RemapKind = "node_alias"
	RemapKindTag        RemapKind = "tag"
	RemapKindStore      RemapKind = "store"
	RemapKindSecretItem RemapKind = "secret_item"
	RemapKindRuleName   RemapKind = "rule_name"
)

func (k RemapKind) IsValid() bool {
	switch k {
	case RemapKindHost, RemapKindHostAlias, RemapKindIdentity, RemapKindNode, RemapKindNodeAlias,
		RemapKindTag, RemapKindStore, RemapKindSecretItem, RemapKindRuleName:
		return true
	default:
		return false
	}
}

func (k RemapKind) IsZero() bool { return !k.IsValid() }

func (k RemapKind) String() string { return xformutil.EnumString(k) }

func (k RemapKind) AppendText(b []byte) ([]byte, error) {
	return xformutil.AppendEnumText(b, k, "remap_kind")
}

func (k RemapKind) MarshalText() ([]byte, error) { return k.AppendText(nil) }

func (k *RemapKind) UnmarshalText(t []byte) error {
	return xformutil.UnmarshalEnumText(k, t, "remap_kind")
}

//xops:failclosed
type SecretPurpose string

const (
	SecretPurposeInvalid         SecretPurpose = ""
	SecretPurposeLoginPassword   SecretPurpose = "login_password"
	SecretPurposeKeyPassphrase   SecretPurpose = "key_passphrase"
	SecretPurposeTOTP            SecretPurpose = "totp_secret"
	SecretPurposeChallengeSecret SecretPurpose = "challenge_secret"
	SecretPurposeNodePrivilege   SecretPurpose = "privilege_password"
	SecretPurposeMCPToken        SecretPurpose = "mcp_token"
)

func (p SecretPurpose) IsValid() bool {
	switch p {
	case SecretPurposeLoginPassword, SecretPurposeKeyPassphrase, SecretPurposeTOTP,
		SecretPurposeChallengeSecret, SecretPurposeNodePrivilege, SecretPurposeMCPToken:
		return true
	default:
		return false
	}
}

func (p SecretPurpose) IsZero() bool { return !p.IsValid() }

func (p SecretPurpose) String() string { return xformutil.EnumString(p) }

func (p SecretPurpose) AppendText(b []byte) ([]byte, error) {
	return xformutil.AppendEnumText(b, p, "secret_purpose")
}

func (p SecretPurpose) MarshalText() ([]byte, error) { return p.AppendText(nil) }

func (p *SecretPurpose) UnmarshalText(t []byte) error {
	return xformutil.UnmarshalEnumText(p, t, "secret_purpose")
}

type ConfigTransformOptions struct {
	TargetDir                       string
	TargetVaultKeyPath              string
	TargetOfflineVaultDir           string
	AllowLossy                      bool
	AcceptGuardrailTighten          bool
	AcceptIDRemap                   bool
	StripUnresolvedPassphraseRef    bool
	RehomeLegacyStoresTarget        string
	KeepHelpersAsV2                 bool
	IDOverrides                     map[string]string
	ManualFingerprints              map[string]inventory.KeyFingerprint
	SourcePathResolver              func(rawPath string) (string, error)
	PubKeyReader                    func(ctx context.Context, keyPath string) ([]byte, error)
	EncryptedKeyFingerprintResolver func(ctx context.Context, identityID, keyPath string, passphraseRef legacyschema.LegacySecretRef) (inventory.KeyFingerprint, bool, error)
}

type PlaybookTransformOptions struct {
	SourceName         string
	HostToNodeIDs      map[string][]string
	NodeIDRemaps       map[string]string
	TagRemaps          map[string]string
	ExpandPlaybookVars bool
}

type IDRemapRecord struct {
	Kind     RemapKind `json:"kind"`
	OldValue string    `json:"old_value"`
	NewValue string    `json:"new_value"`
}

type SecretMigrationTask struct {
	LegacyStore     string                       `json:"legacy_store"`
	LegacyItem      string                       `json:"legacy_item"`
	LegacyStoreType legacyschema.LegacyStoreType `json:"legacy_store_type"`
	TargetStore     string                       `json:"target_store"`
	TargetItem      string                       `json:"target_item"`
	TargetStoreKind string                       `json:"target_store_kind"`
	Purpose         SecretPurpose                `json:"purpose"`
	OwnerPath       string                       `json:"owner_path"`
}

type ConfigMigrationPlan struct {
	Document         yamlcodec.ConfigDocument `json:"-"`
	SecretMigrations []SecretMigrationTask    `json:"secret_migrations,omitzero"`
	Remaps           []IDRemapRecord          `json:"remaps,omitzero"`
	HostToNodeIDs    map[string][]string      `json:"host_to_node_ids,omitzero"`
	NodeIDRemaps     map[string]string        `json:"node_id_remaps,omitzero"`
	TagRemaps        map[string]string        `json:"tag_remaps,omitzero"`
	Report           MigrationReport          `json:"report"`
}

func (p ConfigMigrationPlan) EncodeConfigYAML() ([]byte, error) {
	return yamlcodec.EncodeConfigDocumentYAML(p.Document)
}

type PlaybookMigrationPlan struct {
	Playbook algebraic.Option[playbook.Playbook] `json:"-"`
	Remaps   []IDRemapRecord                     `json:"remaps,omitzero"`
	Report   MigrationReport                     `json:"report"`
	yamlDoc  xformutil.PlaybookV2YAML
	hasDoc   bool
}

func (p PlaybookMigrationPlan) EncodePlaybookYAML() ([]byte, error) {
	if pb, ok := p.Playbook.Get(); ok {
		return xformutil.EncodePlaybookV2YAML(xformutil.BuildPlaybookV2YAMLFromAST(pb))
	}
	if p.Report.HasBlocking() {
		return nil, p.Report.BlockingError()
	}
	if !p.hasDoc {
		return nil, i18n.E(i18n.KeyMigrateTransformFailed)
	}
	return xformutil.EncodePlaybookV2YAML(p.yamlDoc)
}
