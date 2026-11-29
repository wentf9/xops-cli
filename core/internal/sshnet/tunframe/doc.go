// Package tunframe 实现零特权、纯内存的 OpenSSH tun@openssh.com L3 线缆帧状态机与 ControlMaster 复用单包帧桥接
// （ADR-019 §2.3 A1 / A1-mux）。
//
// 本包自动归类为 LayerCoreSSHNetOther，严禁导入 os / net / syscall / x/sys/* / x/crypto/ssh，
// 由 core/internal/sshnet/forward 与 core/internal/sshnet/mux 共同复用，消除 L3 拆帧状态机重复实现：
//   - L3 线缆帧格式：[4B big-endian OpenBSD AF (AF_INET=2 / AF_INET6=24)][完整裸 IPv4/IPv6 包]，总长上限 32768B；
//   - Mux 单包帧格式：[4B big-endian frameLen][4B big-endian OpenBSD AF][完整裸 IPv4/IPv6 包]，长度区间 [4, 32768]；
//   - RX 拆帧状态机仅在帧边界 0 字节处返回 io.EOF，任何非法 AF、版本、IHL、包长、IPv6 jumbogram、超限或帧内截断
//     一律立即 fail-closed 返回包装 ports.ErrCorruptData 的结构化错误（绝不包装 io.EOF）；
//   - BridgeMux 停机时恒先取消内部作用域上下文再关闭双端连接，彻底杜绝正常关闭将另一侧帧中阻塞读取误判为 ErrCorruptData。
package tunframe
