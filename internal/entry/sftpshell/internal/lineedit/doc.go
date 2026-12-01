// Package lineedit 提供交互式 SFTP Shell 专用的纯 Go 零外部依赖 VT100/ANSI 行编辑器：
//   - VT/ANSI 流式输入解析器（支持方向键、词跳、Bracketed Paste 与 Fuzz 验证）；
//   - UTF-8 字素簇与东亚双宽字符显示列宽计算；
//   - 终端安全清洗器（剥离 7-bit/8-bit ANSI 转义序列、C0/C1 控制字符与 Unicode Bidi/Cf 格式符）；
//   - 严格遵循单行 WithRaw 与 //xops:borrowed 零逃逸不变量（绝不将裸终端句柄存入结构体或并发协程）。
package lineedit
