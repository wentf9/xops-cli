package credutil

import (
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
)

// ErrInvalidRequest 表示凭据操作请求参数无效。
// 本哨兵由父包 credential 以只读重导出 credential.ErrInvalidRequest 对外暴露（同一错误值，errors.Is 判定零差异），
// 下沉至此以供内部子包（如诊断级别文本编解码）共享同一哨兵。
var ErrInvalidRequest = domi18n.Sentinel(domi18n.KeyUCCredInvalidRequest)

func zeroVal[T any]() (z T) { return z }
