package badproxy

import "github.com/wentf9/xops-cli/core/domain/option"

func BadRewrite() {
	option.RewriteProxyJumpHops() // want `seamguard\[SG-14\]: .*RememberOrchestrator`
}
