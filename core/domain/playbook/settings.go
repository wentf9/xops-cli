package playbook

import (
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"io"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
)

const playbookSettingsDomainTag = "xops.playbook.settings.v2"

// PlaybookSettingsSpec 是构造不可变 PlaybookSettings 的显式入参规格。
type PlaybookSettingsSpec struct {
	Concurrency algebraic.Option[uint32]
	Timeout     algebraic.Option[algebraic.Duration]
	Execution   algebraic.Option[execution.LaunchProfile]
	Privilege   algebraic.Option[inventory.PrivilegePolicy]
}

// PlaybookSettings 表示 Playbook 顶层可选运行期设置（并发度、超时、默认执行配置与默认提权策略）；
// 零值恒无效并失败关闭，且经 //xops:canonicalhash 校验全字段覆盖。
//
//xops:opaque
//xops:failclosed
//xops:canonicalhash
type PlaybookSettings struct {
	concurrency algebraic.Option[uint32]
	timeout     algebraic.Option[algebraic.Duration]
	execution   algebraic.Option[execution.LaunchProfile]
	privilege   algebraic.Option[inventory.PrivilegePolicy]
	valid       bool
}

// NewPlaybookSettings 校验并发度（1..MaxPlaybookConcurrency）、正时长超时、执行配置与提权策略并构造不可变 PlaybookSettings。
func NewPlaybookSettings(spec PlaybookSettingsSpec) (PlaybookSettings, error) {
	if c, ok := spec.Concurrency.Get(); ok {
		if c == 0 {
			return PlaybookSettings{}, domi18n.EF(ErrInvalidPlaybook, domi18n.KeyCommonFieldPositive, domi18n.Str("field", "settings.concurrency"))
		}
		if c > MaxPlaybookConcurrency {
			return PlaybookSettings{}, domi18n.EF(ErrInvalidPlaybook, domi18n.KeyCommonFieldMaxExceeded, domi18n.Str("field", "settings.concurrency"), domi18n.Uint64("value", uint64(c)), domi18n.Uint64("max", uint64(MaxPlaybookConcurrency)))
		}
	}
	if d, ok := spec.Timeout.Get(); ok && !d.IsPositive() {
		return PlaybookSettings{}, domi18n.EF(ErrInvalidPlaybook, domi18n.KeyCommonFieldPositive, domi18n.Str("field", "settings.timeout"))
	}
	if ex, ok := spec.Execution.Get(); ok && !ex.IsValid() {
		return PlaybookSettings{}, domi18n.EF(ErrInvalidPlaybook, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "settings.execution"))
	}
	if pr, ok := spec.Privilege.Get(); ok && !pr.IsValid() {
		return PlaybookSettings{}, domi18n.EF(ErrInvalidPlaybook, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "settings.privilege"))
	}
	return PlaybookSettings{
		concurrency: spec.Concurrency,
		timeout:     spec.Timeout,
		execution:   spec.Execution,
		privilege:   spec.Privilege,
		valid:       true,
	}, nil
}

// IsValid 报告 PlaybookSettings 是否经构造器合法初始化且全部可选字段满足边界不变量；零值返回 false。
func (s PlaybookSettings) IsValid() bool {
	if !s.valid {
		return false
	}
	if c, ok := s.concurrency.Get(); ok && (c == 0 || c > MaxPlaybookConcurrency) {
		return false
	}
	if d, ok := s.timeout.Get(); ok && !d.IsPositive() {
		return false
	}
	if ex, ok := s.execution.Get(); ok && !ex.IsValid() {
		return false
	}
	if pr, ok := s.privilege.Get(); ok && !pr.IsValid() {
		return false
	}
	return true
}
func (s PlaybookSettings) IsZero() bool { return !s.IsValid() }
func (s PlaybookSettings) IsEmpty() bool {
	return s.IsValid() && s.concurrency.IsNone() && s.timeout.IsNone() && s.execution.IsNone() && s.privilege.IsNone()
}
func (s PlaybookSettings) Concurrency() algebraic.Option[uint32] {
	return pickIf(s.IsValid(), s.concurrency, algebraic.None[uint32]())
}
func (s PlaybookSettings) Timeout() algebraic.Option[algebraic.Duration] {
	return pickIf(s.IsValid(), s.timeout, algebraic.None[algebraic.Duration]())
}
func (s PlaybookSettings) Execution() algebraic.Option[execution.LaunchProfile] {
	return pickIf(s.IsValid(), s.execution, algebraic.None[execution.LaunchProfile]())
}
func (s PlaybookSettings) Privilege() algebraic.Option[inventory.PrivilegePolicy] {
	return pickIf(s.IsValid(), s.privilege, algebraic.None[inventory.PrivilegePolicy]())
}
func (s PlaybookSettings) Equal(o PlaybookSettings) bool {
	return s.IsValid() && o.IsValid() &&
		algebraic.EqualOption(s.concurrency, o.concurrency) &&
		equalOptionFunc(s.timeout, o.timeout, algebraic.Duration.Equal) &&
		equalOptionFunc(s.execution, o.execution, execution.LaunchProfile.Equal) &&
		equalOptionFunc(s.privilege, o.privilege, inventory.PrivilegePolicy.Equal)
}

// WriteCanonical 以零反射、长度前缀与域分离方式写入 PlaybookSettings 全部字段（受 digestcover 校验）。
func (s PlaybookSettings) WriteCanonical(w io.Writer) error {
	if w == nil {
		return ErrNilWriter
	}
	if !s.valid || !s.IsValid() {
		return ErrInvalidPlaybook
	}
	enc := &canonicalEncoder{w: w}
	enc.writeString(playbookSettingsDomainTag)
	writeOptUint32(enc, s.concurrency)
	writeOptDuration(enc, s.timeout)
	writeOptLaunchProfile(enc, s.execution)
	writeOptPrivilegePolicy(enc, s.privilege)
	return enc.err
}

func writeOptUint32(enc *canonicalEncoder, v algebraic.Option[uint32]) {
	val, ok := v.Get()
	enc.writeBool(ok)
	if ok {
		enc.writeUint32(val)
	}
}

func writeOptDuration(enc *canonicalEncoder, v algebraic.Option[algebraic.Duration]) {
	d, ok := v.Get()
	enc.writeBool(ok)
	if ok {
		enc.writeInt64(int64(d.Std()))
	}
}

func writeOptLaunchProfile(enc *canonicalEncoder, v algebraic.Option[execution.LaunchProfile]) {
	p, ok := v.Get()
	enc.writeBool(ok)
	if ok && enc.err == nil {
		enc.fail(p.WriteCanonical(enc.w))
	}
}

func writeOptPrivilegePolicy(enc *canonicalEncoder, v algebraic.Option[inventory.PrivilegePolicy]) {
	pr, ok := v.Get()
	enc.writeBool(ok)
	if ok && enc.err == nil {
		enc.fail(pr.WriteCanonical(enc.w))
	}
}

type playbookSettingsWire struct {
	Concurrency algebraic.Option[uint32]                    `json:"concurrency,omitzero"`
	Timeout     algebraic.Option[algebraic.Duration]        `json:"timeout,omitzero"`
	Execution   algebraic.Option[execution.LaunchProfile]   `json:"execution,omitzero"`
	Privilege   algebraic.Option[inventory.PrivilegePolicy] `json:"privilege,omitzero"`
}

// MarshalJSONTo 为 PlaybookSettings 提供值接收者 Go 1.27 JSON/v2 确定性编码；零值失败关闭。
func (s PlaybookSettings) MarshalJSONTo(enc *jsontext.Encoder) error {
	if !s.IsValid() {
		return ErrInvalidPlaybook
	}
	return jsonv2.MarshalEncode(enc, playbookSettingsWire{
		Concurrency: s.concurrency,
		Timeout:     s.timeout,
		Execution:   s.execution,
		Privilege:   s.privilege,
	})
}

// UnmarshalJSONFrom 为 PlaybookSettings 提供严格失败关闭 JSON/v2 解码，拒绝 null、未知字段与越界配置。
func (s *PlaybookSettings) UnmarshalJSONFrom(dec *jsontext.Decoder) error {
	return unmarshalJSONStrict(s, dec, ErrInvalidPlaybook, func(w playbookSettingsWire) (PlaybookSettings, error) {
		return NewPlaybookSettings(PlaybookSettingsSpec(w))
	})
}
