package sim

import "github.com/wentf9/xops-cli/core/internal/sim/simports"

// SimOperatorReadFS 复用 simports.OperatorReadFS 人工只读源内存仿真器定义
// （//xops:opaque 与 //xops:failclosed 契约唯一归属 simports 原定义，不在别名处重复标注）。
type SimOperatorReadFS = simports.OperatorReadFS

// NewSimOperatorReadFS 创建空白的操作员只读源仿真器。
func NewSimOperatorReadFS() *SimOperatorReadFS { return simports.NewOperatorReadFS() }
