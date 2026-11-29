// Package sessrt 为 core/internal/usecase/session 提供有状态并发长会话运行时资源驱动：
//   - ManagedPTY：跨请求持久 PTY 会话（池钉选 TransportConn、RemoteSession、core/conc.Nursery 输出泵与可取消写锁）；
//   - ManagedMuxMaster：受管 ControlMaster 监听服务、ControlPersist 空闲计时器与独立自动回收协程。
//
// 本包属 LayerCoreUsecase 无环内部子包（仅可单向引用 core/conc、core/domain、core/ports 与 sessplan，
// 严禁反向导入父包 core/internal/usecase/session），零裸 go、零 //nolint:、全资源两段式幂等关闭零泄漏。
package sessrt
