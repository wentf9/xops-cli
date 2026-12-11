package ports

import (
	"bytes"
	"context"
	"net"
	"slices"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/secret"
)

type SecretVault interface {
	//xops:syncclosure
	//xops:borrowed
	WithSecret(ctx context.Context, ref secret.Ref, fn func(box *secret.SecretBox) error) error
	PutAndVerify(ctx context.Context, ref secret.Ref, box *secret.SecretBox) error
	Delete(ctx context.Context, ref secret.Ref) error
}

//xops:opaque
//xops:failclosed
type VaultState uint8

const (
	VaultStateInvalid VaultState = iota
	VaultStateUninitialized
	VaultStateLocked
	VaultStateUnlocked
)

type VaultStatusSpec struct {
	State          VaultState                           `json:"state"`
	KnownStores    []string                             `json:"known_stores,omitzero"`
	Detail         string                               `json:"detail,omitzero"`
	UnlockMode     algebraic.Option[VaultUnlockMode]    `json:"unlock_mode,omitzero"`
	NonInteractive bool                                 `json:"non_interactive,omitzero"`
	PromptTimeout  algebraic.Option[algebraic.Duration] `json:"prompt_timeout,omitzero"`
}

//xops:opaque
//xops:failclosed
type VaultStatus struct {
	s     VaultStatusSpec
	valid bool
}

func NewVaultStatus(spec VaultStatusSpec) (VaultStatus, error) {
	mode, hasMode := spec.UnlockMode.Get()
	stores, detail, err := validateVaultStatusFields(spec.State.IsValid(), spec.KnownStores, spec.Detail, hasMode, mode.IsValid(), spec.PromptTimeout)
	spec.KnownStores, spec.Detail = stores, detail
	if err != nil {
		return VaultStatus{}, err
	}
	return VaultStatus{s: spec, valid: true}, nil
}
func (s VaultStatus) IsValid() bool {
	if !s.valid || !s.s.State.IsValid() {
		return false
	}
	if m, ok := s.s.UnlockMode.Get(); ok && !m.IsValid() {
		return false
	}
	if pt, ok := s.s.PromptTimeout.Get(); ok && !pt.IsPositive() {
		return false
	}
	return true
}
func (s VaultStatus) IsZero() bool          { return !s.IsValid() }
func (s VaultStatus) State() VaultState     { return algebraic.OrZero(s.IsValid(), s.s.State) }
func (s VaultStatus) IsUnlocked() bool      { return s.IsValid() && s.s.State == VaultStateUnlocked }
func (s VaultStatus) KnownStores() []string { return slices.Clone(s.s.KnownStores) }
func (s VaultStatus) Detail() string        { return s.s.Detail }
func (s VaultStatus) UnlockMode() algebraic.Option[VaultUnlockMode] {
	return algebraic.OrZero(s.IsValid(), s.s.UnlockMode)
}

// 无效零值返回 Invalid；有效且未显式设置时向后兼容默认 VaultUnlockModePassphrase。
func (s VaultStatus) EffectiveUnlockMode() VaultUnlockMode {
	if !s.IsValid() {
		return VaultUnlockModeInvalid
	}
	return s.s.UnlockMode.OrElse(VaultUnlockModePassphrase)
}

func (s VaultStatus) NonInteractive() bool { return !s.IsValid() || s.s.NonInteractive }
func (s VaultStatus) PromptTimeout() algebraic.Option[algebraic.Duration] {
	return algebraic.OrZero(s.IsValid(), s.s.PromptTimeout)
}
func (s VaultStatus) Equal(o VaultStatus) bool {
	return s.IsValid() && o.IsValid() &&
		s.s.State == o.s.State &&
		slices.Equal(s.s.KnownStores, o.s.KnownStores) &&
		s.s.Detail == o.s.Detail &&
		optEqualFunc(s.s.UnlockMode, o.s.UnlockMode, func(a, b VaultUnlockMode) bool { return a == b }) &&
		s.s.NonInteractive == o.s.NonInteractive &&
		optEqualFunc(s.s.PromptTimeout, o.s.PromptTimeout, algebraic.Duration.Equal)
}

type VaultControlPort interface {
	Init(ctx context.Context, pass *secret.SecretBox) error   // 已初始化返回 ErrAlreadyExists
	Unlock(ctx context.Context, pass *secret.SecretBox) error // 口令错返回 ErrAuthFailed，未初始化返回 ErrNotFound
	Lock(ctx context.Context) error
	Status(ctx context.Context) (VaultStatus, error)
}

// 未登记或非法 store 名失败关闭返回 ErrNotFound/ErrInvalidArgument；ControlledStores 返回字典序去重防御性副本。
type VaultControlRouter interface {
	ControlFor(store string) (VaultControlPort, error)
	ControlledStores() []string
}

type VaultMaintenancePort interface {
	Inspect(ctx context.Context) (VaultInspectReport, error)

	Rewrap(
		ctx context.Context,
		req VaultRewrapRequest,
		//xops:borrowed
		currentPass *secret.SecretBox,
		//xops:borrowed
		newPass *secret.SecretBox,
	) (VaultRewrapReport, error)

	Reencrypt(
		ctx context.Context,
		req VaultReencryptRequest,
		//xops:borrowed
		pass *secret.SecretBox,
	) (VaultReencryptReport, error)

	Clone(ctx context.Context, req VaultCloneRequest) (VaultCloneReport, error)

	Restore(ctx context.Context, req VaultRestoreRequest) (VaultRestoreReport, error)

	Prune(ctx context.Context, req VaultPruneRequest) (VaultPruneReport, error)
}

type PublicKeyInfoSpec struct {
	Algorithm   string
	Fingerprint inventory.KeyFingerprint
	WireBlob    []byte
	Comment     string
}

//xops:opaque
//xops:failclosed
type PublicKeyInfo struct {
	s     PublicKeyInfoSpec
	valid bool
}

func NewPublicKeyInfo(spec PublicKeyInfoSpec) (PublicKeyInfo, error) {
	blob, comment, err := validatePublicKeyFields(spec.Algorithm, spec.Fingerprint.IsValid(), spec.WireBlob, spec.Comment)
	spec.WireBlob, spec.Comment = blob, comment
	if err != nil {
		return PublicKeyInfo{}, err
	}
	return PublicKeyInfo{s: spec, valid: true}, nil
}
func (k PublicKeyInfo) IsValid() bool {
	return k.valid && k.s.Algorithm != "" && k.s.Fingerprint.IsValid() && len(k.s.WireBlob) > 0
}
func (k PublicKeyInfo) IsZero() bool                          { return !k.IsValid() }
func (k PublicKeyInfo) Algorithm() string                     { return k.s.Algorithm }
func (k PublicKeyInfo) Fingerprint() inventory.KeyFingerprint { return k.s.Fingerprint }
func (k PublicKeyInfo) WireBlob() []byte                      { return bytes.Clone(k.s.WireBlob) }
func (k PublicKeyInfo) Comment() string                       { return k.s.Comment }
func (k PublicKeyInfo) Equal(o PublicKeyInfo) bool {
	return k.IsValid() && o.IsValid() && k.s.Algorithm == o.s.Algorithm && k.s.Fingerprint.Equal(o.s.Fingerprint) && bytes.Equal(k.s.WireBlob, o.s.WireBlob) && k.s.Comment == o.s.Comment
}

//xops:opaque
//xops:failclosed
type Signature struct {
	format string
	blob   []byte
	valid  bool
}

func NewSignature(format string, blob []byte) (Signature, error) {
	cloned, err := validateSignatureFields(format, blob)
	if err != nil {
		return Signature{}, err
	}
	return Signature{format: format, blob: cloned, valid: true}, nil
}
func (s Signature) IsValid() bool  { return s.valid && s.format != "" && len(s.blob) > 0 }
func (s Signature) IsZero() bool   { return !s.IsValid() }
func (s Signature) Format() string { return s.format }
func (s Signature) Blob() []byte   { return bytes.Clone(s.blob) }
func (s Signature) Equal(o Signature) bool {
	return s.IsValid() && o.IsValid() && s.format == o.format && bytes.Equal(s.blob, o.blob)
}

type KeySignerPort interface {
	ListPublicKeys(ctx context.Context, auth inventory.AuthMethod) ([]PublicKeyInfo, error)
	Sign(ctx context.Context, key inventory.KeyFingerprint, algorithm string, data []byte) (Signature, error)
	InspectPrivateKeyFingerprint(ctx context.Context, keyPath inventory.KeyPathSpec, passphrase algebraic.Option[secret.Ref]) (inventory.KeyFingerprint, error)
}

type SSHAgentPort interface {
	DialAgent(ctx context.Context, spec algebraic.Option[inventory.AgentSpec]) (net.Conn, error)
	ListAgentKeys(ctx context.Context, spec algebraic.Option[inventory.AgentSpec]) ([]PublicKeyInfo, error)
	SignWithAgent(ctx context.Context, spec algebraic.Option[inventory.AgentSpec], key inventory.KeyFingerprint, algorithm string, data []byte) (Signature, error)
}

//xops:opaque
//xops:failclosed
type HostTrustStatus uint8

const (
	HostTrustStatusInvalid HostTrustStatus = iota
	HostTrustTrusted
	HostTrustUnknown
	HostTrustMismatch
	HostTrustRevoked
)

type HostTrustRequestSpec struct {
	Endpoint   netaddr.Endpoint
	Presented  PublicKeyInfo
	Mode       option.StrictHostKeyCheckingMode
	KnownHosts option.KnownHostsList
}

//xops:opaque
//xops:failclosed
type HostTrustRequest struct {
	s     HostTrustRequestSpec
	valid bool
}

func NewHostTrustRequest(spec HostTrustRequestSpec) (HostTrustRequest, error) {
	if !spec.Endpoint.IsValid() || !spec.Presented.IsValid() || spec.Mode.String() == "" {
		return HostTrustRequest{}, fieldErr(ErrInvalidArgument, "host_trust_request")
	}
	return HostTrustRequest{s: spec, valid: true}, nil
}
func (r HostTrustRequest) IsValid() bool {
	return r.valid && r.s.Endpoint.IsValid() && r.s.Presented.IsValid() && r.s.Mode.String() != ""
}
func (r HostTrustRequest) IsZero() bool                           { return !r.IsValid() }
func (r HostTrustRequest) Endpoint() netaddr.Endpoint             { return r.s.Endpoint }
func (r HostTrustRequest) Presented() PublicKeyInfo               { return r.s.Presented }
func (r HostTrustRequest) Mode() option.StrictHostKeyCheckingMode { return r.s.Mode }
func (r HostTrustRequest) KnownHosts() option.KnownHostsList      { return r.s.KnownHosts }

type HostTrustCheckSpec struct {
	Status               HostTrustStatus            `json:"status"`
	Endpoint             netaddr.Endpoint           `json:"endpoint"`
	Presented            PublicKeyInfo              `json:"presented"`
	ExpectedFingerprints []inventory.KeyFingerprint `json:"expected_fingerprints,omitzero"`
	Reason               string                     `json:"reason,omitzero"`
}

//xops:opaque
//xops:failclosed
type HostTrustCheck struct {
	s     HostTrustCheckSpec
	valid bool
}

func NewHostTrustCheck(spec HostTrustCheckSpec) (HostTrustCheck, error) {
	expected, reason, err := validateHostTrustCheckFields(spec.Status.IsValid(), spec.Endpoint.IsValid(), spec.Presented.IsValid(), spec.ExpectedFingerprints, spec.Reason)
	spec.ExpectedFingerprints, spec.Reason = expected, reason
	if err != nil {
		return HostTrustCheck{}, err
	}
	return HostTrustCheck{s: spec, valid: true}, nil
}
func (c HostTrustCheck) IsValid() bool {
	return c.valid && c.s.Status.IsValid() && c.s.Endpoint.IsValid() && c.s.Presented.IsValid()
}
func (c HostTrustCheck) IsZero() bool               { return !c.IsValid() }
func (c HostTrustCheck) Status() HostTrustStatus    { return algebraic.OrZero(c.IsValid(), c.s.Status) }
func (c HostTrustCheck) IsTrusted() bool            { return c.IsValid() && c.s.Status == HostTrustTrusted }
func (c HostTrustCheck) Endpoint() netaddr.Endpoint { return c.s.Endpoint }
func (c HostTrustCheck) Presented() PublicKeyInfo   { return c.s.Presented }
func (c HostTrustCheck) Reason() string             { return c.s.Reason }
func (c HostTrustCheck) ExpectedFingerprints() []inventory.KeyFingerprint {
	return slices.Clone(c.s.ExpectedFingerprints)
}
func (c HostTrustCheck) Equal(o HostTrustCheck) bool {
	return c.IsValid() && o.IsValid() && c.s.Status == o.s.Status && c.s.Endpoint.Equal(o.s.Endpoint) && c.s.Presented.Equal(o.s.Presented) && slices.EqualFunc(
		c.s.ExpectedFingerprints,
		o.s.ExpectedFingerprints,
		inventory.KeyFingerprint.Equal,
	) && c.s.Reason == o.s.Reason
}

type HostTrustPort interface {
	PreferredAlgorithms(ctx context.Context, endpoint netaddr.Endpoint, knownHosts option.KnownHostsList) ([]string, error)
	VerifyHostKey(ctx context.Context, req HostTrustRequest) (HostTrustCheck, error)
	RecordHostKey(ctx context.Context, endpoint netaddr.Endpoint, key PublicKeyInfo, knownHosts option.KnownHostsList) error
}
