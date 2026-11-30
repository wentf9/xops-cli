// Package sessapi 为 core/internal/usecase/session 提供强类型请求规格、不可变结果快照与策略投影值对象：
//   - RequestTTYMode 及其文本编解码与值语义方法；
//   - ServiceConfig 及全部会话、提权、探测、持久 PTY、转发、ControlMaster 与本地命令请求结构体；
//   - PTYReadResult、PTYStatus、ForwardInfo、ForwardStatus、ControlMasterInfo、ControlMasterStatus、
//     SSHPolicyPlan、ForwardActivationFailure 与 SSHForwardsActivationResult 等 //xops:opaque 失败关闭类型及其构造器。
//
// 本包属 LayerCoreUsecase 无环内部子包，由父包 core/internal/usecase/session 通过类型别名与薄封装零成本重导出，
// 严禁反向导入父包 core/internal/usecase/session，零 init()、零可变包级 var、零 //nolint:。
package sessapi
