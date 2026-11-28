// Package assembly 承担 core/engine 构造期（Engine.New）的组件装配与依赖接线职责：
// 包括主机密钥信任只读观测器（HostTrustObserver）、默认协议端口补齐（sshnet/*）、
// 拨号器适配链（ControlMaster 复用与可选 RemoteFS 覆写）以及 6 大用例服务装配。
//
// 本包属 LayerCoreEngine 构造期装配子包，严禁包含运行期能力门控编排（0 gate.WithAuthorized），
// 且生产源码严格零导入 core/ports/tck 与 core/internal/sim。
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

// PreferredAlgorithms 透传至底层主机信任库。
func (o *HostTrustObserver) PreferredAlgorithms(ctx context.Context, ep netaddr.Endpoint, kh option.KnownHostsList) ([]string, error) {
	return o.inner.PreferredAlgorithms(ctx, ep, kh)
}

// VerifyHostKey 透传校验并按结果更新或驱逐观测缓存。
func (o *HostTrustObserver) VerifyHostKey(ctx context.Context, req ports.HostTrustRequest) (ports.HostTrustCheck, error) {
	chk, err := o.inner.VerifyHostKey(ctx, req)
	if err == nil && chk.Endpoint().IsValid() {
		switch chk.Status() {
		case ports.HostTrustTrusted:
			o.set(chk.Endpoint(), chk.Presented().Fingerprint(), chk.Presented().IsValid())
		case ports.HostTrustMismatch, ports.HostTrustRevoked:
			o.set(chk.Endpoint(), engineutil.ZeroVal[inventory.KeyFingerprint](), false)
		}
	}
	return chk, err
}

// RecordHostKey 透传记录已知主机密钥并在成功时缓存其指纹。
func (o *HostTrustObserver) RecordHostKey(ctx context.Context, ep netaddr.Endpoint, key ports.PublicKeyInfo, kh option.KnownHostsList) error {
	err := o.inner.RecordHostKey(ctx, ep, key, kh)
	if err == nil && ep.IsValid() && key.IsValid() {
		o.set(ep, key.Fingerprint(), true)
	}
	return err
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
