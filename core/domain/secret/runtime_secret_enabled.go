//go:build goexperiment.runtimesecret

// 仅在显式设置 GOEXPERIMENT=runtimesecret 时启用的实验性 opt-in 钩子，
// 默认源码构建与正式发布二进制均不启用。

package secret

import runtimesecret "runtime/secret"

//xops:syncclosure
func Do(fn func()) {
	if fn == nil {
		return
	}
	runtimesecret.Do(fn)
}

func InSecretScope() bool {
	return runtimesecret.Enabled()
}

func RuntimeSecretBuildEnabled() bool {
	return true
}
