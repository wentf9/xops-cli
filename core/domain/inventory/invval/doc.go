// Package invval 提供 core/domain/inventory 拆分的不可变资产标识、持久化提权策略、复用模板 Profile、
// 同步来源元数据 SyncSource、临时主机规则 AdHocRule 与叶子导入值对象公开子包。
//
// 本包为公开只读叶包（归属 LayerCoreDomain），严格遵守 core/domain/** 纯数学零副作用铁律
// （零 os/net/context/sync/reflect），零反向导入父包 core/domain/inventory 且严禁导入 core/domain/dns。
// 迁移自父包与共享领域值对象的导出类型、常量、哨兵错误与构造器均由父包 core/domain/inventory 在
// invval_aliases.go 中通过精确 Go 类型别名、单行转发函数与只读哨兵重导出对外保持 100% 源码与二进制兼容；
// 无错误布尔派生辅助函数 TryParse* 仅保留于本包，不向父包重导出；
// //xops:opaque、//xops:failclosed 与 //xops:canonicalhash 契约唯一归属本包原始定义处。
package invval

import (
	"encoding/json/jsontext"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory/internal/invgraph"
)

// 本包与父包 core/domain/inventory 共享的规范不可变哨兵错误（父包同源重导出，保证 errors.Is 指针同一性）。
var (
	// ErrInvalidID 表示资产标识符、别名、标签或目标名称不符合字符集或 INV-ID1 约束。
	ErrInvalidID = domi18n.Sentinel(domi18n.KeyInventoryInvalidID)
	// ErrInvalidKeySpec 表示私钥/证书路径、公钥指纹或口令指纹绑定无效。
	ErrInvalidKeySpec = domi18n.Sentinel(domi18n.KeyInventoryInvalidKeySpec)
	// ErrInvalidChallengeRule 表示质询应答规则类别或字段非法。
	ErrInvalidChallengeRule = domi18n.Sentinel(domi18n.KeyInventoryInvalidChallengeRule)
	// ErrInvalidAuthMethod 表示认证方式或 Agent 规格文本非法。
	ErrInvalidAuthMethod = domi18n.Sentinel(domi18n.KeyInventoryInvalidAuthMethod)
	// ErrInvalidNode 表示节点或持久化提权策略字段及组合约束非法。
	ErrInvalidNode = domi18n.Sentinel(domi18n.KeyInventoryInvalidNode)
	// ErrInvalidProfile 表示复用模板 Profile 字段、选项或提权约束非法。
	ErrInvalidProfile = domi18n.Sentinel(domi18n.KeyInventoryInvalidProfile)
	// ErrInvalidSyncSource 表示同步来源元数据 SyncSource 或同步作用域 SyncScope 非法。
	ErrInvalidSyncSource = domi18n.Sentinel(domi18n.KeyInventoryInvalidSyncSource)
	// ErrInvalidAdHocRule 表示临时主机匹配规则 AdHocRule 或规则集 AdHocRuleSet 非法。
	ErrInvalidAdHocRule = domi18n.Sentinel(domi18n.KeyInventoryInvalidAdHocRule)
	// ErrInvalidGraph 表示资产配置图、引用位置或代理图规格非法。
	ErrInvalidGraph = domi18n.Sentinel(domi18n.KeyInventoryInvalidGraph)
	// ErrInvalidImportBundle 表示导入包、导入告警、同步模式或导入决策枚举值非法。
	ErrInvalidImportBundle = domi18n.Sentinel(domi18n.KeyInventoryInvalidImportBundle)
	// ErrNilWriter 表示规范二进制摘要写入目标 io.Writer 为 nil。
	ErrNilWriter = domi18n.Sentinel(domi18n.KeyInventoryNilWriter)
	// ErrNilReceiver 表示反序列化目标指针接收者为 nil。
	ErrNilReceiver = domi18n.Sentinel(domi18n.KeyInventoryNilReceiver)
)

func pickIf[T any](ok bool, yes, no T) T {
	if ok {
		return yes
	}
	return no
}

func equalOptionFunc[T any](a, b algebraic.Option[T], eq func(T, T) bool) bool {
	va, oka := a.Get()
	vb, okb := b.Get()
	return oka == okb && (!oka || eq(va, vb))
}

func unmarshalText[T any](dst *T, text []byte, parse func(string) (T, error)) error {
	return invgraph.UnmarshalText(dst, text, ErrNilReceiver, parse)
}

func unmarshalJSON[T, W any](dst *T, dec *jsontext.Decoder, baseErr error, build func(W) (T, error)) error {
	return invgraph.UnmarshalJSON(dst, dec, ErrNilReceiver, baseErr, build)
}

func unmarshalJSONStrict[T, W any](dst *T, dec *jsontext.Decoder, baseErr error, build func(W) (T, error)) error {
	return invgraph.UnmarshalJSONStrict(dst, dec, ErrNilReceiver, baseErr, build)
}
