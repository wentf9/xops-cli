// Package option 提供 XOps v2 纯函数领域核的 OpenSSH 四层选项幺半群、协议级 %C 哈希与唯一纯策略求解器。
//
// 本包及无环内部叶包 internal/optparse 恪守 100% 纯数学与零副作用铁律（零 os、零 net、零 context、
// 零 sync/sync/atomic、零反射），并经 archbound 独占获准导入标准库 crypto/sha1 专供 OpenSSH ssh_config(5) %C 连接哈希计算。
//
// 核心代数结构（严格对齐校准后 RFC §3.6 与 ADR-018 §3.5，注册全部 52 项 OpenSSH 选项）：
//   - (PathList, Compose, Unset)：专用于 IdentityFile/CertificateFile 单指令单路径多行累积的三态路径幺半群；
//   - (KnownHostsList, Compose, Unset)：专用于 UserKnownHostsFile/GlobalKnownHostsFile 的独立不透明 FirstWins 幺半群；
//   - (AlgoPolicy, Compose, Unset)：单指令算法算子（exact/+/-（独占通配）/^），跨指令与跨层按 FirstWins 合并；
//   - (ProxyRoute, ComposeProxyRoute, ProxyUnset)：封闭和类型与双槽遮蔽代数（ProxyJump 与 ProxyCommand）；
//   - (ControlPolicy, Compose, Unset)：三槽 FirstWins 直积幺半群（!Path().IsEnabled() 时运行期投影归零）；
//   - (EnvFilter, Compose, Unset)：SendEnv 模式列表与 -PATTERN 通配减法幺半群；
//   - (EnvSet, Compose, Unset)：SetEnv KEY=VALUE 首条指令胜出（FirstWins）幺半群；
//   - (ForwardList/DynamicForwardList, Compose, Unset)：LocalForward/RemoteForward/DynamicForward 保序去重追加幺半群；
//   - (OptionLayer, Compose, Unset) 与唯一纯求解入口 ResolveEffectivePolicy(origin, endpoint, t1, t2, t3, t4)。
package option

import (
	"encoding/json/jsontext"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/option/internal/optparse"
)

const maxTokenLen = optparse.MaxTokenLen

// 包级哨兵错误：所有无效输入、未知选项与零值访问均严格失败关闭。
var (
	ErrInvalidOption        = domi18n.Sentinel(domi18n.KeyOptionInvalidOption)
	ErrUnknownOption        = domi18n.Sentinel(domi18n.KeyOptionUnknownOption)
	ErrInvalidOrigin        = domi18n.Sentinel(domi18n.KeyOptionInvalidOrigin)
	ErrInvalidEndpoint      = domi18n.Sentinel(domi18n.KeyOptionInvalidEndpoint)
	ErrInvalidPathList      = domi18n.Sentinel(domi18n.KeyOptionInvalidPathList)
	ErrInvalidAlgoPolicy    = domi18n.Sentinel(domi18n.KeyOptionInvalidAlgoPolicy)
	ErrEmptyAlgorithmList   = domi18n.Sentinel(domi18n.KeyOptionEmptyAlgorithmList)
	ErrInvalidProxyRoute    = domi18n.Sentinel(domi18n.KeyOptionInvalidProxyRoute)
	ErrInvalidControlPolicy = domi18n.Sentinel(domi18n.KeyOptionInvalidControlPolicy)
	ErrInvalidEnvFilter     = domi18n.Sentinel(domi18n.KeyOptionInvalidEnvFilter)
	ErrInvalidPercentInput  = domi18n.Sentinel(domi18n.KeyOptionInvalidPercentInput)
	ErrNilReceiver          = domi18n.Sentinel(domi18n.KeyOptionNilReceiver)
)

func um[T any](dst *T, t []byte, fn func(string) (T, error)) error {
	return optparse.UnmarshalTextVia(dst, t, ErrNilReceiver, fn)
}
func unJSON[T, W any](dst *T, dec *jsontext.Decoder, unset func() T, decode func(W) (T, error)) error {
	return optparse.UnmarshalNullableJSON(dst, dec, ErrNilReceiver, unset, decode)
}
func pickIf[T any](ok bool, yes, no T) T {
	if ok {
		return yes
	}
	return no
}
func appEnum[T interface {
	IsSet() bool
	String() string
}](b []byte, v T) ([]byte, error) {
	return optparse.AppendValidText(b, v.String(), v.IsSet(), ErrInvalidOption)
}
func appVal[T interface {
	IsValid() bool
	String() string
}](b []byte, v T) ([]byte, error) {
	return optparse.AppendValidText(b, v.String(), v.IsValid(), ErrInvalidOption)
}
