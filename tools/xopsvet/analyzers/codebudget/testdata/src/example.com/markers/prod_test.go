package markers

import (
	"testing"
	"time"
)

func TestWhiteboxMarkers(t *testing.T) {
	// 白盒测试仍豁免 time.Sleep，但必须拦截残留注释标记。
	time.Sleep(0)
	// TODO: whitebox test marker // want `codebudget: 禁止残留 TODO 注释标记`
	// FIXME(test): whitebox fixme // want `codebudget: 禁止残留 FIXME 注释标记`
}
