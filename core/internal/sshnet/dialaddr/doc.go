// Package dialaddr 提供 XOps v2 传输层零特权拨号地址归一化与地址族过滤纯辅助原语：
//   - 统一收口主跳 SSH 拨号（sshnet/dial）与反向端口转发/反向动态 SOCKS5（sshnet/forward）的
//     AddressFamily（any/inet/inet6）网络映射与候选 IP 归一化逻辑；
//   - 严格遵循「先在 Unmap 前判定地址族、再校验 IPv6 区段标识、最后 Unmap 保序去重并绑定
//     "tcp4"/"tcp6"」不变量，从根源阻断 IPv4-mapped IPv6（::ffff:a.b.c.d）借双栈套接字
//     绕过 -4/-6 约束或在 Any 下错绑 "tcp6" 的缺陷；
//   - 全包 0 OS 原语、0 裸 go、0 全局可变状态、0 nolint 豁免，零值 DialTarget 恒失败关闭。
package dialaddr
