// Package secret 提供 XOps v2 纯函数领域核的机密借用容器（SecretBox）、零明文并发核验器（Verifier）、
// 凭据引用标识（Ref）及 Go 1.27 runtime/secret 实验性硬件/运行时擦除作用域钩子。
//
// 本包恪守以下安全与架构不变量（ADR-011 / ADR-014 / ADR-016 / ADR-018）：
//   - 100% 零 sync 与零 sync/atomic：SecretBox 为单协程作用域借用容器，Verifier 生命周期内只读可并发核验；
//   - 零值失败关闭：SecretBox 同时具备正向有效门控 valid 与销毁标记 wiped，Verifier 与 Ref 零值恒无效；
//   - 故意零序列化接口：SecretBox 与 Verifier 均不实现任何 Text/JSON/Binary 编解码接口，使 encoding/json/v2 原生返回 SemanticError；
//   - 入站与明文消费权限分离：WithBytes、NewVerifier、VerifyBox、VerifyBytes 均不标 //xops:secretuse，
//     SecretBox.Use 仅允许 6 个白名单包调用，常量时间比对 Equal/Verifier 免除调用方的明文消费白名单扩张；
//   - 独占标准库 "runtime/secret" 与 "crypto/hmac" 导入权限（runtime/secret 通过 goexperiment.runtimesecret 构建标签隔离）。
package secret

import domi18n "github.com/wentf9/xops-cli/core/domain/i18n"

// ErrSecretInvalid 表示 SecretBox 为 nil 或未通过 WithBytes 初始化的无效零值。
var ErrSecretInvalid = domi18n.Sentinel(domi18n.KeySecretInvalid)

// ErrSecretWiped 表示 SecretBox 已被 Wipe 清零销毁，禁止再次访问明文。
var ErrSecretWiped = domi18n.Sentinel(domi18n.KeySecretWiped)

// ErrNilCallback 表示传入 WithBytes 或 SecretBox.Use 的作用域回调函数为 nil。
var ErrNilCallback = domi18n.Sentinel(domi18n.KeySecretNilCallback)

// ErrInvalidRef 表示凭据引用 Ref 的 store 或 item 标识为空、超长或包含非法字符。
var ErrInvalidRef = domi18n.Sentinel(domi18n.KeySecretInvalidRef)

// ErrNilReceiver 表示在 nil 指针接收者上调用反序列化方法。
var ErrNilReceiver = domi18n.Sentinel(domi18n.KeySecretNilReceiver)

// ErrInvalidOTPAuth 表示 OTPAuth URI 构造参数（Issuer、Account、Algorithm、Digits 或 Period）非法。
var ErrInvalidOTPAuth = domi18n.Sentinel(domi18n.KeySecretInvalidOTPAuth)

// ErrInvalidBase32 表示输入的 TOTP 种子不满足 RFC 4648 Base32 规范（非法字符、长度或非零尾随比特）。
var ErrInvalidBase32 = domi18n.Sentinel(domi18n.KeySecretInvalidBase32)
