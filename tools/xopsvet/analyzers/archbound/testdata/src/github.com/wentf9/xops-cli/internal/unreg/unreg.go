package unreg // want "未登记的仓内包路径"

// ZeroImportUnregisteredRoot 验证零 import 的未登记根模块仓内包同样被 fail-closed 拦截（G3）。
func ZeroImportUnregisteredRoot() int { return 42 }
