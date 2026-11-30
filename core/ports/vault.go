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
	pc "github.com/wentf9/xops-cli/core/ports/internal/portscheck"
)

// SecretVault 定义 100% 作用域闭包化的凭据存储出站端口（ADR-011 / RFC §3.2）。
type SecretVault interface {
	// WithSecret 按 ref 读取机密并在同步闭包内借出 *secret.SecretBox；退出前无条件清零。
	//xops:syncclosure
	//xops:borrowed
	WithSecret(ctx context.Context, ref secret.Ref, fn func(box *secret.SecretBox) error) error
	PutAndVerify(ctx context.Context, ref secret.Ref, box *secret.SecretBox) error
	Delete(ctx context.Context, ref secret.Ref) error
}

// VaultState 表示凭据库生命周期状态；零值 VaultStateInvalid 严格失败关闭。
//
//xops:opaque
//xops:failclosed
type VaultState uint8

const (
	VaultStateInvalid       VaultState = VaultState(pc.VaultStateInvalidCode)       // 无效状态（零值失败关闭）
	VaultStateUninitialized VaultState = VaultState(pc.VaultStateUninitializedCode) // 尚未初始化凭据库
	VaultStateLocked        VaultState = VaultState(pc.VaultStateLockedCode)        // 已初始化但处于锁定状态
	VaultStateUnlocked      VaultState = VaultState(pc.VaultStateUnlockedCode)      // 已解锁并可供读写
)

// VaultStatusSpec 是构造不可变 VaultStatus 的显式入参规格。
type VaultStatusSpec struct {
	State          VaultState                           `json:"state"`
	KnownStores    []string                             `json:"known_stores,omitzero"`
	Detail         string                               `json:"detail,omitzero"`
	UnlockMode     algebraic.Option[VaultUnlockMode]    `json:"unlock_mode,omitzero"`
	NonInteractive bool                                 `json:"non_interactive,omitzero"`
	PromptTimeout  algebraic.Option[algebraic.Duration] `json:"prompt_timeout,omitzero"`
}

// VaultStatus 描述凭据库当前锁定状态、可用存储后端清单、解锁/交互控制面策略与诊断摘要；零值恒无效。
//
//xops:opaque
//xops:failclosed
type VaultStatus struct {
	s     VaultStatusSpec
	valid bool
}

// NewVaultStatus 校验状态、存储后端清单与可选解锁/超时策略，并构造规范排序去重的不可变 VaultStatus。
func NewVaultStatus(spec VaultStatusSpec) (VaultStatus, error) {
	mode, hasMode := spec.UnlockMode.Get()
	stores, detail, err := pc.ValidateVaultStatusFields(spec.State.IsValid(), spec.KnownStores, spec.Detail, hasMode, mode.IsValid(), spec.PromptTimeout, ErrInvalidArgument)
	spec.KnownStores, spec.Detail = stores, detail
	return pc.PickIf(err == nil, VaultStatus{s: spec, valid: true}, VaultStatus{}), err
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
func (s VaultStatus) State() VaultState     { return pc.OrZero(s.IsValid(), s.s.State) }
func (s VaultStatus) IsUnlocked() bool      { return s.IsValid() && s.s.State == VaultStateUnlocked }
func (s VaultStatus) KnownStores() []string { return slices.Clone(s.s.KnownStores) }
func (s VaultStatus) Detail() string        { return s.s.Detail }
func (s VaultStatus) UnlockMode() algebraic.Option[VaultUnlockMode] {
	return pc.OrZero(s.IsValid(), s.s.UnlockMode)
}

// EffectiveUnlockMode 返回生效解锁模式：无效零值返回 VaultUnlockModeInvalid，有效且未显式设置时向后兼容默认 VaultUnlockModePassphrase。
func (s VaultStatus) EffectiveUnlockMode() VaultUnlockMode {
	if !s.IsValid() {
		return VaultUnlockModeInvalid
	}
	return s.s.UnlockMode.OrElse(VaultUnlockModePassphrase)
}

// NonInteractive 报告目标凭据库是否禁止交互式口令提示；无效零值严格失败关闭返回 true。
func (s VaultStatus) NonInteractive() bool { return !s.IsValid() || s.s.NonInteractive }
func (s VaultStatus) PromptTimeout() algebraic.Option[algebraic.Duration] {
	return pc.OrZero(s.IsValid(), s.s.PromptTimeout)
}
func (s VaultStatus) Equal(o VaultStatus) bool {
	return s.IsValid() && o.IsValid() &&
		s.s.State == o.s.State &&
		slices.Equal(s.s.KnownStores, o.s.KnownStores) &&
		s.s.Detail == o.s.Detail &&
		pc.OptEqualFunc(s.s.UnlockMode, o.s.UnlockMode, func(a, b VaultUnlockMode) bool { return a == b }) &&
		s.s.NonInteractive == o.s.NonInteractive &&
		pc.OptEqualFunc(s.s.PromptTimeout, o.s.PromptTimeout, algebraic.Duration.Equal)
}

// VaultControlPort 定义凭据库初始化、解锁、锁定与状态查询出站端口（P3-T1 <-> P4-T4）。
// Init / Unlock 无回调参数，借用的主口令 *secret.SecretBox 由 secretbox Rule 1 与具体实现参数级 //xops:borrowed 共同保证零逃逸。
type VaultControlPort interface {
	Init(ctx context.Context, pass *secret.SecretBox) error   // 使用借用主口令初始化；已初始化返回 ErrAlreadyExists
	Unlock(ctx context.Context, pass *secret.SecretBox) error // 解锁凭据库；口令错返回 ErrAuthFailed，未初始化返回 ErrNotFound
	Lock(ctx context.Context) error
	Status(ctx context.Context) (VaultStatus, error)
}

// VaultControlRouter 定义面向多离线凭据库实例的按存储名控制面路由出站端口（ADR-018）。
// 保留既有 VaultControlPort 单库契约零破坏，支撑 M1-T4 / M2-T1 按配置 store 名路由至对应后端控制器；
// 未登记或非法 store 名须失败关闭返回 ErrNotFound / ErrInvalidArgument，ControlledStores 须返回按字典序排序去重的防御性副本。
type VaultControlRouter interface {
	ControlFor(store string) (VaultControlPort, error)
	ControlledStores() []string
}

// VaultMaintenancePort 定义离线凭据库全生命周期维护渐进可选扩展端口（ADR-020，零匿名断言）。
// Rewrap 与 Reencrypt 的口令通过独立参数级 //xops:borrowed 传入，严禁置入 Request 结构体；
// 仅当对应解锁模式为 key_file 时允许传 nil。
type VaultMaintenancePort interface {
	// Inspect 只读检测离线库元数据、解锁模式、KDF 参数、代际、条目计数、密文完整性与残余暂存文件（零明文解密）。
	Inspect(ctx context.Context) (VaultInspectReport, error)

	// Rewrap 在不重加密条目的前提下重写 vault.meta.json 中的包装密钥：
	// 支持 passphrase 改密、passphrase <-> key_file 互切以及 Argon2id 参数升级。
	// currentPass 仅当当前模式为 key_file 时可为 nil；newPass 仅当目标模式为 key_file 时可为 nil。
	Rewrap(
		ctx context.Context,
		req VaultRewrapRequest,
		//xops:borrowed
		currentPass *secret.SecretBox,
		//xops:borrowed
		newPass *secret.SecretBox,
	) (VaultRewrapReport, error)

	// Reencrypt 全量轮换随机 32B 数据加密密钥（DEK）：在独立暂存目录逐条重加密并验签，
	// 用 pass（或 key_file）派生 kekAEAD 包装新 DEK，全部校验通过后原子提交。
	// pass 仅当当前模式为 key_file 时可为 nil。
	Reencrypt(
		ctx context.Context,
		req VaultReencryptRequest,
		//xops:borrowed
		pass *secret.SecretBox,
	) (VaultReencryptReport, error)

	// Clone 将当前离线库以一致性快照拷贝至受 ScopedRootFS 约束的目标目录（逐文件验签）。
	Clone(ctx context.Context, req VaultCloneRequest) (VaultCloneReport, error)

	// Restore 从经校验的备份源目录恢复至目标离线库（先验 vault.meta.json 与全部条目完整，防越界与误覆盖）。
	Restore(ctx context.Context, req VaultRestoreRequest) (VaultRestoreReport, error)

	// Prune 清理已确认孤立的暂存文件与中断的 reencrypt 残余目录；
	// 安全红线：物理禁止删除活跃 .lock 旁路锁文件或有效数据条目。
	Prune(ctx context.Context, req VaultPruneRequest) (VaultPruneReport, error)
}

// PublicKeyInfoSpec 是构造不可变 PublicKeyInfo 的显式入参规格。
type PublicKeyInfoSpec struct {
	Algorithm   string
	Fingerprint inventory.KeyFingerprint
	WireBlob    []byte
	Comment     string
}

// PublicKeyInfo 表示协议库无关的不可变 SSH 公钥元数据；零值恒无效。
//
//xops:opaque
//xops:failclosed
type PublicKeyInfo struct {
	s     PublicKeyInfoSpec
	valid bool
}

// NewPublicKeyInfo 校验算法名、指纹与非空公钥线缆载荷并构造不可变 PublicKeyInfo。
func NewPublicKeyInfo(spec PublicKeyInfoSpec) (PublicKeyInfo, error) {
	blob, comment, err := pc.ValidatePublicKeyFields(spec.Algorithm, spec.Fingerprint.IsValid(), spec.WireBlob, spec.Comment, ErrInvalidArgument)
	spec.WireBlob, spec.Comment = blob, comment
	return pc.PickIf(err == nil, PublicKeyInfo{s: spec, valid: true}, PublicKeyInfo{}), err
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

// Signature 表示协议库无关的不可变 SSH 数字签名值对象；零值恒无效。
//
//xops:opaque
//xops:failclosed
type Signature struct {
	format string
	blob   []byte
	valid  bool
}

// NewSignature 校验签名算法格式与非空载荷并构造不可变 Signature。
func NewSignature(format string, blob []byte) (Signature, error) {
	cloned, err := pc.ValidateSignatureFields(format, blob, ErrInvalidArgument)
	return pc.PickIf(err == nil, Signature{format: format, blob: cloned, valid: true}, Signature{}), err
}
func (s Signature) IsValid() bool  { return s.valid && s.format != "" && len(s.blob) > 0 }
func (s Signature) IsZero() bool   { return !s.IsValid() }
func (s Signature) Format() string { return s.format }
func (s Signature) Blob() []byte   { return bytes.Clone(s.blob) }
func (s Signature) Equal(o Signature) bool {
	return s.IsValid() && o.IsValid() && s.format == o.format && bytes.Equal(s.blob, o.blob)
}

// KeySignerPort 定义私钥解析、指纹核验与公钥签名出站端口。
type KeySignerPort interface {
	ListPublicKeys(ctx context.Context, auth inventory.AuthMethod) ([]PublicKeyInfo, error)
	Sign(ctx context.Context, key inventory.KeyFingerprint, algorithm string, data []byte) (Signature, error)
	InspectPrivateKeyFingerprint(ctx context.Context, keyPath inventory.KeyPathSpec, passphrase algebraic.Option[secret.Ref]) (inventory.KeyFingerprint, error)
}

// SSHAgentPort 定义本机 SSH Agent 通道连接、公钥列举与签名出站端口（统一封装 Unix $SSH_AUTH_SOCK 与 Windows 命名管道）。
type SSHAgentPort interface {
	DialAgent(ctx context.Context, spec algebraic.Option[inventory.AgentSpec]) (net.Conn, error)
	ListAgentKeys(ctx context.Context, spec algebraic.Option[inventory.AgentSpec]) ([]PublicKeyInfo, error)
	SignWithAgent(ctx context.Context, spec algebraic.Option[inventory.AgentSpec], key inventory.KeyFingerprint, algorithm string, data []byte) (Signature, error)
}

// SSHFPRecordSpec 是构造不可变 SSHFPRecord 的显式入参规格（RFC 4255 / RFC 6594）。
type SSHFPRecordSpec struct {
	Algorithm, FingerprintType uint8
	Digest                     []byte
	Authenticated              bool // DNSSEC AD 校验标记（零值 false 失败关闭）
}

// SSHFPRecord 表示单条经校验的 DNS SSHFP 记录；零值恒无效且 Authenticated==false。
//
//xops:opaque
//xops:failclosed
type SSHFPRecord struct {
	s     SSHFPRecordSpec
	valid bool
}

// NewSSHFPRecord 校验算法编号、摘要类型（1=SHA-1/20B, 2=SHA-256/32B）与长度并构造不可变记录。
func NewSSHFPRecord(spec SSHFPRecordSpec) (SSHFPRecord, error) {
	dig, err := pc.ValidateSSHFPFields(spec.Algorithm, spec.FingerprintType, spec.Digest, ErrInvalidArgument)
	spec.Digest = dig
	return pc.PickIf(err == nil, SSHFPRecord{s: spec, valid: true}, SSHFPRecord{}), err
}
func (r SSHFPRecord) IsValid() bool          { return r.valid && r.s.Algorithm != 0 && len(r.s.Digest) > 0 }
func (r SSHFPRecord) IsZero() bool           { return !r.IsValid() }
func (r SSHFPRecord) Algorithm() uint8       { return pc.OrZero(r.IsValid(), r.s.Algorithm) }
func (r SSHFPRecord) FingerprintType() uint8 { return pc.OrZero(r.IsValid(), r.s.FingerprintType) }
func (r SSHFPRecord) Digest() []byte         { return bytes.Clone(r.s.Digest) }
func (r SSHFPRecord) Authenticated() bool    { return r.IsValid() && r.s.Authenticated }
func (r SSHFPRecord) Equal(o SSHFPRecord) bool {
	return r.IsValid() && o.IsValid() && r.s.Algorithm == o.s.Algorithm && r.s.FingerprintType == o.s.FingerprintType && r.s.Authenticated == o.s.Authenticated && bytes.Equal(r.s.Digest, o.s.Digest)
}

// SSHFPLookupPort 定义 DNS SSHFP 记录只读查询出站端口（由 internal/host/sys 实现并注入 sshnet/hostkey）。
type SSHFPLookupPort interface {
	LookupSSHFP(ctx context.Context, host netaddr.CanonicalHost) ([]SSHFPRecord, error)
}

// HostTrustStatus 表示远端主机密钥核验状态枚举；零值 HostTrustStatusInvalid 恒拒绝。
//
//xops:opaque
//xops:failclosed
type HostTrustStatus uint8

const (
	HostTrustStatusInvalid HostTrustStatus = HostTrustStatus(pc.HostTrustInvalidCode)  // 无效状态（零值失败关闭）
	HostTrustTrusted       HostTrustStatus = HostTrustStatus(pc.HostTrustTrustedCode)  // 与信任库匹配
	HostTrustUnknown       HostTrustStatus = HostTrustStatus(pc.HostTrustUnknownCode)  // 尚无端点信任记录
	HostTrustMismatch      HostTrustStatus = HostTrustStatus(pc.HostTrustMismatchCode) // 与既有记录冲突（疑似 MITM）
	HostTrustRevoked       HostTrustStatus = HostTrustStatus(pc.HostTrustRevokedCode)  // 已被显式吊销（@revoked）
)

// HostTrustRequestSpec 是构造不可变 HostTrustRequest 的显式入参规格。
type HostTrustRequestSpec struct {
	Endpoint   netaddr.Endpoint
	Presented  PublicKeyInfo
	Mode       option.StrictHostKeyCheckingMode
	KnownHosts option.KnownHostsList
}

// HostTrustRequest 表示面向 HostTrustPort.VerifyHostKey 的强类型核验请求（INV-E2）。
//
//xops:opaque
//xops:failclosed
type HostTrustRequest struct {
	s     HostTrustRequestSpec
	valid bool
}

// NewHostTrustRequest 校验端点、远端公钥与校验模式并构造不可变 HostTrustRequest。
func NewHostTrustRequest(spec HostTrustRequestSpec) (HostTrustRequest, error) {
	if !spec.Endpoint.IsValid() || !spec.Presented.IsValid() || spec.Mode.String() == "" {
		return HostTrustRequest{}, pc.FieldErr(ErrInvalidArgument, "host_trust_request")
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

// HostTrustCheckSpec 是构造不可变 HostTrustCheck 的显式入参规格。
type HostTrustCheckSpec struct {
	Status               HostTrustStatus            `json:"status"`
	Endpoint             netaddr.Endpoint           `json:"endpoint"`
	Presented            PublicKeyInfo              `json:"presented"`
	ExpectedFingerprints []inventory.KeyFingerprint `json:"expected_fingerprints,omitzero"`
	Reason               string                     `json:"reason,omitzero"`
}

// HostTrustCheck 表示 HostTrustPort.VerifyHostKey 返回的不可变核验结论；零值恒无效并拒绝信任。
//
//xops:opaque
//xops:failclosed
type HostTrustCheck struct {
	s     HostTrustCheckSpec
	valid bool
}

// NewHostTrustCheck 校验核验状态、端点、呈递公钥与可选预期指纹列表并构造不可变 HostTrustCheck。
func NewHostTrustCheck(spec HostTrustCheckSpec) (HostTrustCheck, error) {
	expected, reason, err := pc.ValidateHostTrustCheckFields(spec.Status.IsValid(), spec.Endpoint.IsValid(), spec.Presented.IsValid(), spec.ExpectedFingerprints, spec.Reason, ErrInvalidArgument)
	spec.ExpectedFingerprints, spec.Reason = expected, reason
	return pc.PickIf(err == nil, HostTrustCheck{s: spec, valid: true}, HostTrustCheck{}), err
}
func (c HostTrustCheck) IsValid() bool {
	return c.valid && c.s.Status.IsValid() && c.s.Endpoint.IsValid() && c.s.Presented.IsValid()
}
func (c HostTrustCheck) IsZero() bool               { return !c.IsValid() }
func (c HostTrustCheck) Status() HostTrustStatus    { return pc.OrZero(c.IsValid(), c.s.Status) }
func (c HostTrustCheck) IsTrusted() bool            { return c.IsValid() && c.s.Status == HostTrustTrusted }
func (c HostTrustCheck) Endpoint() netaddr.Endpoint { return c.s.Endpoint }
func (c HostTrustCheck) Presented() PublicKeyInfo   { return c.s.Presented }
func (c HostTrustCheck) Reason() string             { return c.s.Reason }
func (c HostTrustCheck) ExpectedFingerprints() []inventory.KeyFingerprint {
	return slices.Clone(c.s.ExpectedFingerprints)
}
func (c HostTrustCheck) Equal(o HostTrustCheck) bool {
	return c.IsValid() && o.IsValid() && c.s.Status == o.s.Status && c.s.Endpoint.Equal(o.s.Endpoint) && c.s.Presented.Equal(o.s.Presented) && slices.EqualFunc(c.s.ExpectedFingerprints, o.s.ExpectedFingerprints, inventory.KeyFingerprint.Equal) && c.s.Reason == o.s.Reason
}

// HostTrustPort 定义主机密钥信任库（known_hosts / SSHFP）查询、校验与记录出站端口（INV-C5 / INV-E2）。
type HostTrustPort interface {
	PreferredAlgorithms(ctx context.Context, endpoint netaddr.Endpoint, knownHosts option.KnownHostsList) ([]string, error)
	VerifyHostKey(ctx context.Context, req HostTrustRequest) (HostTrustCheck, error)
	RecordHostKey(ctx context.Context, endpoint netaddr.Endpoint, key PublicKeyInfo, knownHosts option.KnownHostsList) error
}
