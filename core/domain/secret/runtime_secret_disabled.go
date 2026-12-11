//go:build !goexperiment.runtimesecret

// 默认源码构建与正式发布二进制使用的无操作桩实现；runtime/secret 寄存器/栈清理
// 仅作为需显式开启 GOEXPERIMENT=runtimesecret 的实验性 opt-in 钩子保留。

package secret

//xops:syncclosure
func Do(fn func()) {
	if fn == nil {
		return
	}
	fn()
}

func InSecretScope() bool {
	return false
}

func RuntimeSecretBuildEnabled() bool {
	return false
}
