// Package sesspriv 为 core/internal/usecase/session 提供远端提权（sudo/su/doas 与 method=auto）
// 的无状态规划、作用域单调折叠门控、外层 Shell 方言校验/重投影、探针构建与流装配辅助组件。
//
// 本包属 LayerCoreUsecase 无环内部子包（仅可单向引用 core/domain、core/events、core/ports、
// core/internal/gate、core/internal/usecase/internal/cmdtexts 与 sessplan），严禁反向导入父包
// core/internal/usecase/session，零 init()、零可变包级 var、零 //nolint:。
package sesspriv
