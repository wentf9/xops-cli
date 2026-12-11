package markers_test

import (
	"testing"
	"time"
)

func TestExternalMarkers(t *testing.T) {
	// 外置 *_test 包同样豁免包注释与 time.Sleep，但必须拦截残留注释标记。
	time.Sleep(0)
	// HACK: external test hack // want `codebudget: 禁止残留 HACK 注释标记`
	// XXX: external test xxx // want `codebudget: 禁止残留 XXX 注释标记`
}
