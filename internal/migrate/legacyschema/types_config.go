package legacyschema

import (
	"slices"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
)

//xops:failclosed
type LegacyStoreType string

const (
	StoreTypeInvalid       LegacyStoreType = ""
	StoreTypeEncryptedFile LegacyStoreType = "encrypted-file"
	StoreTypeSystem        LegacyStoreType = "system"
	StoreTypePass          LegacyStoreType = "pass"
	StoreTypeHelper        LegacyStoreType = "helper"
	StoreTypeNone          LegacyStoreType = "none"
)

func (t LegacyStoreType) IsValid() bool {
	switch t {
	case StoreTypeEncryptedFile, StoreTypeSystem, StoreTypePass, StoreTypeHelper, StoreTypeNone:
		return true
	default:
		return false
	}
}

//xops:failclosed
type LegacyUnlockMode string

const (
	UnlockModeInvalid LegacyUnlockMode = ""
	UnlockModePrompt  LegacyUnlockMode = "prompt"
	UnlockModeKeyFile LegacyUnlockMode = "key-file"
)

func (m LegacyUnlockMode) IsValid() bool {
	return m == UnlockModePrompt || m == UnlockModeKeyFile
}

//xops:failclosed
type LegacyAuthType string

const (
	AuthTypeInvalid             LegacyAuthType = ""
	AuthTypeKey                 LegacyAuthType = "key"
	AuthTypePassword            LegacyAuthType = "password"
	AuthTypeAgent               LegacyAuthType = "agent"
	AuthTypeAuto                LegacyAuthType = "auto"
	AuthTypeOTP                 LegacyAuthType = "otp"
	AuthTypeKeyboardInteractive LegacyAuthType = "keyboard-interactive"
)

func (a LegacyAuthType) IsValid() bool {
	switch a {
	case AuthTypeKey, AuthTypePassword, AuthTypeAgent, AuthTypeAuto, AuthTypeOTP, AuthTypeKeyboardInteractive:
		return true
	default:
		return false
	}
}

//xops:failclosed
type LegacyChallengeSource string

const (
	ChallengeSourceInvalid       LegacyChallengeSource = ""
	ChallengeSourceOTP           LegacyChallengeSource = "otp"
	ChallengeSourceLoginPassword LegacyChallengeSource = "login_password"
	ChallengeSourceSecret        LegacyChallengeSource = "secret"
	ChallengeSourceCommand       LegacyChallengeSource = "command"
)

func (s LegacyChallengeSource) IsValid() bool {
	switch s {
	case ChallengeSourceOTP, ChallengeSourceLoginPassword, ChallengeSourceSecret, ChallengeSourceCommand:
		return true
	default:
		return false
	}
}

//xops:failclosed
type LegacySudoMode string

const (
	SudoModeInvalid LegacySudoMode = ""
	SudoModeNone    LegacySudoMode = "none"
	SudoModeSudo    LegacySudoMode = "sudo"
	SudoModeSudoer  LegacySudoMode = "sudoer"
	SudoModeSu      LegacySudoMode = "su"
	SudoModeRoot    LegacySudoMode = "root"
	SudoModeAuto    LegacySudoMode = "auto"
)

func (m LegacySudoMode) IsValid() bool {
	switch m {
	case SudoModeNone, SudoModeSudo, SudoModeSudoer, SudoModeSu, SudoModeRoot, SudoModeAuto:
		return true
	default:
		return false
	}
}

type UnknownField struct {
	Section string
	Field   string
	Line    int
}

type LegacySecretRef struct {
	StoreID string
	ItemID  string
}

func (r LegacySecretRef) IsEmpty() bool {
	return r.StoreID == "" && r.ItemID == ""
}

func (r LegacySecretRef) IsComplete() bool {
	return r.StoreID != "" && r.ItemID != ""
}

func (r LegacySecretRef) String() string {
	if r.IsEmpty() {
		return ""
	}
	return r.StoreID + "/" + r.ItemID
}

type LegacyStoreConfig struct {
	Type           LegacyStoreType
	Path           string
	Unlock         LegacyUnlockMode
	KeyFile        string
	UnlockIdleTTL  algebraic.Option[algebraic.Duration]
	PromptTimeout  algebraic.Option[algebraic.Duration]
	UnlockTimeout  algebraic.Option[algebraic.Duration]
	Timeout        algebraic.Option[algebraic.Duration]
	CacheTTL       algebraic.Option[algebraic.Duration]
	Prefix         string
	Command        string
	Args           []string
	NonInteractive bool
	ReadOnly       bool
}

type LegacyCredentialConfig struct {
	DefaultStore     string
	RememberPrompted string
	Stores           map[string]LegacyStoreConfig
}

type LegacyOTPConfig struct {
	TOTPSecretRef *LegacySecretRef
	Command       string
	Args          []string
	Timeout       algebraic.Option[algebraic.Duration]
	PromptPattern string
}

type LegacyChallengeRule struct {
	Name               string
	PromptPattern      string
	InstructionPattern string
	Source             LegacyChallengeSource
	SecretRef          *LegacySecretRef
	Command            string
	Args               []string
	Timeout            algebraic.Option[algebraic.Duration]
}

type LegacyKeyboardInteractiveConfig struct {
	Rules []LegacyChallengeRule
}

type LegacyIdentity struct {
	User                string
	AuthType            LegacyAuthType
	KeyPath             string
	KeyFingerprint      string
	LoginPasswordRef    *LegacySecretRef
	PassphraseRef       *LegacySecretRef
	OTP                 *LegacyOTPConfig
	KeyboardInteractive *LegacyKeyboardInteractiveConfig
}

type LegacyHost struct {
	Alias   []string
	Address string
	Port    uint16
	HasPort bool
}

type LegacyExecutionConfig struct {
	Interpreter   string
	LaunchDialect string
	Login         *bool
}

type LegacyNode struct {
	Alias                 []string
	Tags                  []string
	HostRef               string
	IdentityRef           string
	ProxyJump             string
	SudoMode              LegacySudoMode
	PrivilegePasswordRef  *LegacySecretRef
	PasswordPromptPattern string
	Execution             *LegacyExecutionConfig
	SSHOptions            *LegacySSHOptions
}

type LegacyGuardrailNodeConfig struct {
	ApprovalThreshold string
}

type LegacyGuardrailConfig struct {
	Disabled          bool
	AuditLog          string
	ApprovalThreshold string
	BlockedPatterns   []string
	ProtectedPaths    []string
	NodeOverrides     map[string]LegacyGuardrailNodeConfig
	NoElicitFallback  string
}

type LegacyMCPConfig struct {
	Transport             string
	Listen                string
	PublicURL             string
	TokenFile             string
	TokenEnv              string
	StateDir              string
	AllowedHosts          []string
	AllowedOrigins        []string
	HeaderTimeout         string
	BodyTimeout           string
	StreamIdleTimeout     string
	ToolTimeout           string
	SessionTimeout        string
	ShutdownTimeout       string
	TransferStartWindow   string
	TransferRetention     string
	TransferTimeout       string
	CommitTimeout         string
	MaxSessions           *int
	MaxRequests           *int
	MaxFileBytes          *int64
	MaxActiveTransfers    *int
	MaxTransfersPerTarget *int
	MaxReadyTransfers     *int
	MaxTransferRecords    *int
}

type LegacySSHOptionValue struct {
	RawKey          string
	CanonicalKey    string
	Values          []string
	WasList         bool
	SupportedInV2   bool
	Canonicalize    bool
	TargetDirective bool
}

type LegacySSHOptions struct {
	Entries map[string]LegacySSHOptionValue
}

func (o *LegacySSHOptions) IsEmpty() bool {
	return o == nil || len(o.Entries) == 0
}

func (o *LegacySSHOptions) Get(key string) (LegacySSHOptionValue, bool) {
	if o == nil || len(o.Entries) == 0 {
		return LegacySSHOptionValue{}, false
	}
	spec, ok := LookupLegacySSHOption(key)
	if !ok {
		return LegacySSHOptionValue{}, false
	}
	val, found := o.Entries[spec.CanonicalKey]
	return val, found
}

func (o *LegacySSHOptions) Keys() []string {
	if o == nil || len(o.Entries) == 0 {
		return nil
	}
	out := make([]string, 0, len(o.Entries))
	for k := range o.Entries {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

func (o *LegacySSHOptions) SupportedKeys() []string {
	if o == nil || len(o.Entries) == 0 {
		return nil
	}
	var out []string
	for k, v := range o.Entries {
		if v.SupportedInV2 {
			out = append(out, k)
		}
	}
	slices.Sort(out)
	return out
}

func (o *LegacySSHOptions) CanonicalizeKeys() []string {
	if o == nil || len(o.Entries) == 0 {
		return nil
	}
	var out []string
	for k, v := range o.Entries {
		if v.Canonicalize {
			out = append(out, k)
		}
	}
	slices.Sort(out)
	return out
}

func (o *LegacySSHOptions) TargetDirectiveKeys() []string {
	if o == nil || len(o.Entries) == 0 {
		return nil
	}
	var out []string
	for k, v := range o.Entries {
		if v.TargetDirective {
			out = append(out, k)
		}
	}
	slices.Sort(out)
	return out
}

type LegacyConfig struct {
	SchemaVersion         int
	Credential            LegacyCredentialConfig
	Identities            map[string]LegacyIdentity
	Hosts                 map[string]LegacyHost
	Nodes                 map[string]LegacyNode
	Guardrail             *LegacyGuardrailConfig
	MCP                   *LegacyMCPConfig
	PasswordPromptPattern string
	Execution             *LegacyExecutionConfig
	SSHOptions            *LegacySSHOptions
	UnknownFields         []UnknownField
}

func (c LegacyConfig) HasUnknownFields() bool {
	return len(c.UnknownFields) > 0
}
