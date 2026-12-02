// Package assembly 承担 core/engine 构造期（Engine.New）与运行期底层基础设施的组件装配与依赖接线职责：
// 包括主机密钥信任只读观测器（HostTrustObserver）、默认协议端口补齐（sshnet/*）、
// 拨号器适配链（ControlMaster 复用与可选 RemoteFS 覆写）、ControlMaster 活跃事件桥接（MuxActivityHub）、
// 入站原生 OpenSSH Mux 晚绑定门控授权桥接（NativeMuxAuthHub，ADR-019 D3）、
// 安全门控接线（BuildGate）、在途操作生命周期管理（OpLifecycle）、6 大用例服务装配，
// 以及 Engine/MCP 配置规格与公开安全策略值类型（PolicyProfile/NoElicitFallback/SSHPolicyPlan/HaltInfo）。
//
// 本包属 LayerCoreEngine 装配与基础设施子包，生产源码严格零导入 core/ports/tck 与 core/internal/sim。
package assembly

import (
	"context"
	"sync"

	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/engine/internal/engineutil"
	"github.com/wentf9/xops-cli/core/ports"
)

// HostTrustObserver 在 ports.HostTrustPort 外层只读记录最近经校验通过或合法登记的 (Endpoint -> KeyFingerprint)，
// 遇冲突或吊销立即驱逐旧记录，支撑 INV-F2 首连暂存探测返回真实服务端指纹（零伪造）。
type HostTrustObserver struct {
	inner ports.HostTrustPort
	mu    sync.Mutex
	byEP  map[string]inventory.KeyFingerprint
}

// NewHostTrustObserver 包装底层 HostTrustPort 并建立主机指纹只读观测表。
func NewHostTrustObserver(inner ports.HostTrustPort) *HostTrustObserver {
	return &HostTrustObserver{inner: inner, byEP: map[string]inventory.KeyFingerprint{}}
}

type (
	globalKnownHostsAlgoProvider interface {
		PreferredAlgorithmsWithGlobal(ctx context.Context, endpoint netaddr.Endpoint, userKnownHosts, globalKnownHosts option.KnownHostsList) ([]string, error)
	}
	policyHostTrustVerifier interface {
		VerifyHostKeyWithPolicy(ctx context.Context, req ports.HostTrustRequest, globalKnownHosts option.KnownHostsList, verifyDNS option.VerifyHostKeyDNSMode) (ports.HostTrustCheck, error)
	}
	sshfpPolicyCapable interface {
		HandlesVerifyHostKeyDNS() bool
	}
	hashedHostKeyRecorder interface {
		RecordHostKeyWithHash(ctx context.Context, endpoint netaddr.Endpoint, key ports.PublicKeyInfo, knownHosts option.KnownHostsList, hashHostnames bool) error
	}
)

// PreferredAlgorithms 透传至底层主机信任库。
func (o *HostTrustObserver) PreferredAlgorithms(ctx context.Context, ep netaddr.Endpoint, kh option.KnownHostsList) ([]string, error) {
	return o.inner.PreferredAlgorithms(ctx, ep, kh)
}

// PreferredAlgorithmsWithGlobal 在底层主机信任库支持只读全局 known_hosts 时透传查询，否则回退用户 known_hosts 查询。
func (o *HostTrustObserver) PreferredAlgorithmsWithGlobal(ctx context.Context, ep netaddr.Endpoint, userKH, globalKH option.KnownHostsList) ([]string, error) {
	if gp, ok := o.inner.(globalKnownHostsAlgoProvider); ok {
		return gp.PreferredAlgorithmsWithGlobal(ctx, ep, userKH, globalKH)
	}
	return o.inner.PreferredAlgorithms(ctx, ep, userKH)
}

// VerifyHostKey 透传校验并按结果更新或驱逐观测缓存。
func (o *HostTrustObserver) VerifyHostKey(ctx context.Context, req ports.HostTrustRequest) (ports.HostTrustCheck, error) {
	chk, err := o.inner.VerifyHostKey(ctx, req)
	o.observeCheck(chk, err)
	return chk, err
}

// VerifyHostKeyWithPolicy 在底层主机信任库支持全局 known_hosts 与 VerifyHostKeyDNS 策略时透传校验并同步更新观测缓存。
func (o *HostTrustObserver) VerifyHostKeyWithPolicy(ctx context.Context, req ports.HostTrustRequest, globalKH option.KnownHostsList, verifyDNS option.VerifyHostKeyDNSMode) (ports.HostTrustCheck, error) {
	var (
		chk ports.HostTrustCheck
		err error
	)
	if pv, ok := o.inner.(policyHostTrustVerifier); ok {
		chk, err = pv.VerifyHostKeyWithPolicy(ctx, req, globalKH, verifyDNS)
	} else {
		chk, err = o.inner.VerifyHostKey(ctx, req)
	}
	o.observeCheck(chk, err)
	return chk, err
}

// HandlesVerifyHostKeyDNS 透明委托底层主机信任库报告其是否实际执行 VerifyHostKeyDNS（SSHFP）策略核验：
// 底层实现 HandlesVerifyHostKeyDNS() 时直接透传；仅实现 policyHostTrustVerifier 时保守返回 true 维持单次查询去重；
// 底层为普通 ports.HostTrustPort 时返回 false，避免遮蔽 Dialer 的兜底 SSHFP 核验。
func (o *HostTrustObserver) HandlesVerifyHostKeyDNS() bool {
	if o == nil || o.inner == nil {
		return false
	}
	if sshfpCap, ok := o.inner.(sshfpPolicyCapable); ok {
		return sshfpCap.HandlesVerifyHostKeyDNS()
	}
	_, hasPolicy := o.inner.(policyHostTrustVerifier)
	return hasPolicy
}

// ObserveHostTrustCheck 供上层拨号器在兜底 SSHFP 核验改写最终信任状态后同步更新或驱逐观测缓存。
func (o *HostTrustObserver) ObserveHostTrustCheck(chk ports.HostTrustCheck) {
	if o == nil {
		return
	}
	o.observeCheck(chk, nil)
}

// RecordHostKey 透传记录已知主机密钥并在成功时缓存其指纹。
func (o *HostTrustObserver) RecordHostKey(ctx context.Context, ep netaddr.Endpoint, key ports.PublicKeyInfo, kh option.KnownHostsList) error {
	err := o.inner.RecordHostKey(ctx, ep, key, kh)
	o.observeRecord(ep, key, err)
	return err
}

// RecordHostKeyWithHash 在底层主机信任库支持单次 hash_known_hosts 策略时透传落盘并同步缓存其指纹。
func (o *HostTrustObserver) RecordHostKeyWithHash(ctx context.Context, ep netaddr.Endpoint, key ports.PublicKeyInfo, kh option.KnownHostsList, hashHostnames bool) error {
	var err error
	if hr, ok := o.inner.(hashedHostKeyRecorder); ok {
		err = hr.RecordHostKeyWithHash(ctx, ep, key, kh, hashHostnames)
	} else {
		err = o.inner.RecordHostKey(ctx, ep, key, kh)
	}
	o.observeRecord(ep, key, err)
	return err
}

func (o *HostTrustObserver) observeCheck(chk ports.HostTrustCheck, err error) {
	if err == nil && chk.Endpoint().IsValid() {
		switch chk.Status() {
		case ports.HostTrustTrusted:
			o.set(chk.Endpoint(), chk.Presented().Fingerprint(), chk.Presented().IsValid())
		case ports.HostTrustMismatch, ports.HostTrustRevoked:
			o.set(chk.Endpoint(), engineutil.ZeroVal[inventory.KeyFingerprint](), false)
		}
	}
}

func (o *HostTrustObserver) observeRecord(ep netaddr.Endpoint, key ports.PublicKeyInfo, err error) {
	if err == nil && ep.IsValid() && key.IsValid() {
		o.set(ep, key.Fingerprint(), true)
	}
}

func (o *HostTrustObserver) set(ep netaddr.Endpoint, fp inventory.KeyFingerprint, keep bool) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if keep {
		o.byEP[ep.String()] = fp
		return
	}
	delete(o.byEP, ep.String())
}

// Lookup 查询指定端点最近观测到的可信服务端主机密钥指纹。
func (o *HostTrustObserver) Lookup(ep netaddr.Endpoint) (inventory.KeyFingerprint, bool) {
	if o == nil || !ep.IsValid() {
		return engineutil.ZeroVal[inventory.KeyFingerprint](), false
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	fp, ok := o.byEP[ep.String()]
	return fp, ok && fp.IsValid()
}
