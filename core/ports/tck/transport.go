package tck

// 本文件以类型别名与一行式委托保留 DialerPort / TransportConn / RemoteSession 与 MuxSocketPort
// TCK 契约测试套件的公开 API；套件实现下沉至无环内部包 internal/tcktransport。

import (
	"testing"

	"github.com/wentf9/xops-cli/core/ports/tck/internal/tcktransport"
)

// DialerFixture 描述 DialerPort / TransportConn / RemoteSession 契约测试夹具（字段语义见 internal/tcktransport.DialerFixture）。
type DialerFixture = tcktransport.DialerFixture

// MuxSocketFixture 描述 MuxSocketPort 契约测试夹具（字段语义见 internal/tcktransport.MuxSocketFixture）。
type MuxSocketFixture = tcktransport.MuxSocketFixture

// RunDialerSuite 验证 DialerPort、TransportConn 与 RemoteSession 的单跳/多跳拨号、命令执行、保活与关闭幂等契约。
func RunDialerSuite(t *testing.T, fx DialerFixture) {
	t.Helper()
	tcktransport.RunDialerSuite(t, fx)
}

// RunMuxSocketSuite 验证 MuxSocketPort 的参数校验、统一 socketPath 作用域监听、Serve、OpenProxy 与精确身份 DialMux 契约（INV-A3 / INV-C4）。
func RunMuxSocketSuite(t *testing.T, fx MuxSocketFixture) {
	t.Helper()
	tcktransport.RunMuxSocketSuite(t, fx)
}
