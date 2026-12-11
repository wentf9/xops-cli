package cleanmarkers_test

import "testing"

// TestCleanExternal 确认外置测试包无残留标记时完全通过且不要求包注释。
func TestCleanExternal(t *testing.T) {
	// See https://example.com/TODO:ok and "FIXME: quoted" and AutoDoas.
	_ = "HACK: string"
}
