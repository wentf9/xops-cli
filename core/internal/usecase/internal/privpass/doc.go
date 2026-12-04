// Package privpass 统一封装 XOps v2 用例层（session / transfer / automation）的提权口令来源求解、
// sudo/doas 登录密码自动复用、按需交互询问与批量分组延迟重试状态机。
//
// 核心安全与并发不变量：
//   - 四槽来源 CredentialSources{RequestRef, PromptMode, NodeRef, TargetHop} 统一委托
//     ports.ResolveEffectivePrivilegePasswordRef 求解唯一优先序：
//     RequestRef > PromptMode==Force > NodeRef > TargetHop（仅 sudo/doas 登录密码自动复用）；
//   - 仅当提权方式为 sudo 或 doas（含 method=auto 运行期探测为 sudo/doas）且未配置显式口令源时，
//     才自动复用目标跳已通过 INV-E2 作用域守卫的持久化登录密码引用（AuthPassword.PasswordRef）；
//     su 认证目标用户口令，严禁复用当前登录用户口令；
//   - 显式指定的 --password-ref、节点/Profile 显式 PrivilegePasswordRef 与显式 PrivilegePromptForce
//     严格失败关闭，绝不静默降级或重复弹窗；PrivilegePromptDeny 严格阻断一切即时与延迟交互弹窗，
//     同时保留静态凭据、登录密码复用与免密尝试；
//   - 所有取密（Vault.WithSecret 与 InteractionPort.PromptSecret）严格置于 pool.WithLease 之外执行，
//     AttemptInput 严禁存储 *secret.SecretBox，杜绝 LeaseScope 泄漏与机密引用逃逸；
//   - 泛型 Execute[T] 通过 ExecuteResult[T].ErrFromAttempt 精确区分“源自最后一次 attempt 的结果”与
//     “privpass 自身接管或改写的错误”（后者恒返回零值 Value），并合并回调退出后的 vaultErr 杜绝吞错；
//   - PromptGroup 将批量并发延迟重试按口令域划分为 PromptGroupUser（sudo/doas）与 PromptGroupTarget（su），
//     杜绝异构混用单密码。
package privpass
