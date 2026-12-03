# 终端工作台（TUI）

XOps v2 内置基于 **Bubble Tea v2** 与 **Lipgloss v2** 构建的全功能实时交互式终端工作台（`xops tui`，零 `bubbles`/`huh` 外部表单依赖，支持响应 `tea.BackgroundColorMsg` 自动适配终端明暗主题），将 3 实体节点 CRUD 管理、多选批量打标、纯 `[]byte` 凭据库加解锁、彩色监控指标流、远端手动/Docker 容器日志流、操作/连接池投影与受监督的交互式 SSH 终端接管统一在一个纯事件驱动界面中。

## 1. 启动工作台

```bash
# 使用默认配置启动（启用交替屏幕缓冲区 AltScreen）
xops tui

# 指定初始聚焦节点、自定义指标刷新间隔或禁用交替屏幕
xops tui --node web-01 --refresh 2s
xops tui --no-alt-screen

# 搭配严格安全档或显式初始界面语言
xops tui --policy strict --lang zh
```

| 标志 | 说明 |
| --- | --- |
| `--node <id>` | 启动时初始聚焦的目标节点 ID |
| `--refresh <duration>` | 实时主机指标采样刷新间隔（如 `2s`、`5s`） |
| `--no-alt-screen` | 禁用终端交替屏幕缓冲区 |
| `--policy <profile>` | 策略配置档：`direct_operator` \| `strict` \| `strict_agent` |
| `--lang <en\|zh>` | 指定启动时的初始界面语言（未指定时按环境优先级探测；进入后可按大写 `L` 随时热切） |

> `xops tui` 为交互式终端界面，显式拒绝 `--json` 选项。

## 2. 五大工作台视图

顶部状态栏实时展示 5 个视图标签以及全局事件计数（`events`、`dropped`、`streams`）：

1. **`1:Hosts`（资产管理与节点视图）**：列出当前加载的全部托管主机/节点（ID、端点、用户名、来源 `origin`、已绑定 `profiles`、只读同步源 `sync_source` 与有效标签 `[tags]`）、当前配置修订号（`rev`）及全局 `default_identity`；支持单次 CAS 3 实体新建/无损合并编辑（`n`/`e`，支持绑定逗号分隔的 `Profiles`、留空 SSH 用户名以省略直接身份并从 `Profiles` 或 `default_identity` 静态继承、只读展示并在编辑/批量打标时无损保留 `sync_source`，表单内支持 `Ctrl+T` 异步 `ProbeShell` 探测、`Ctrl+S`/`Enter` 保存）、确认删除（`d`）、多选与批量标签（`Space`/`a`/`v`/`g`）、实时过滤与 `Enter` 一键接管进入交互式 SSH。
2. **`2:Metrics`（实时主机指标视图）**：以彩色进度条展示选中节点的实时 CPU、内存与磁盘使用率，以及 1/5/15 分钟负载与 Top 进程列表，支持 `p`/`Space` 暂停/恢复采样、`s` 切换 CPU/Mem/PID 排序、`o` 切换升降序。
3. **`3:Logs`（实时日志流与 Docker 容器日志视图）**：流式查看远端日志（默认 `/var/log/syslog`），在日志视图按 `l` 手动输入远端日志路径、按 `c` 打开受控 `CapInspect` Docker 容器选择器（`ListDockerContainers`，**永久不执行 `/var/log/*.log` 自动扫描**）；支持 `/` 搜索、`f` 仅显示匹配行、`h` 高亮与 `n`/`N` 匹配项跳转，超长行明确标记 `[truncated]`。
4. **`4:Operations`（操作、连接池与诊断投影视图）**：实时聚合单次操作状态（`RUNNING` / `OK` / `FAILED` / `UNKNOWN`）、连接池租约事件与系统诊断告警。
5. **`?:Help`（快捷键帮助视图）**：随时展示全部内置控制键位说明。

## 3. 完整快捷键参考

| 按键 | 适用范围 | 作用 |
| --- | --- | --- |
| `1` / `2` / `3` / `4` / `?` | 全局 | 直接切换至 Hosts / Metrics / Logs / Operations / Help 视图 |
| `Tab` / `Shift+Tab` | 全局 | 顺时针 / 逆时针循环切换视图 |
| `j` / `k` 或 `Down` / `Up`、`PgUp` / `PgDn` | Hosts / Logs | 移动选中光标或滚动日志 |
| `Home` / `G` / `End`（Logs 视图含 `g`） | Hosts / Logs | 跳至列表/日志顶部或底部 |
| `/` | 全局 | 进入搜索/过滤模式（输入关键词即时筛选，`Enter` 确认，`Esc` 清空，`Backspace` 删除） |
| `r` | 全局 | 从核心 Engine 刷新资产快照（原子快照查询，零撕裂读） |
| `Ctrl+U` / `Ctrl+L` | 全局 | 打开 Vault 解锁弹窗（纯 `[]byte` 掩码输入，按 `Tab` 切换口令/`key_file` 模式，提交/取消/`Esc` 全路径 `clear(buf)` 零化）/ 锁定 Vault |
| `m` | 全局 | 切换至 Metrics 视图并对当前选中主机启动实时指标流 |
| `l`（小写） | 全局 / Logs | 在其他视图启动选中主机日志流；在 Logs 视图打开手动日志路径弹窗 |
| `x` | 全局 | 停止当前所有活跃的指标流与日志流 |
| `L`（大写） | 全局 | **实时热切换界面语言**（英文 / 简体中文）：立即重绘全部 5 个视图与弹窗，且同步切换后续 `Enter` 交互接管提示语种 |
| `n` / `e` / `d` / `Ctrl+T` | Hosts | 新建托管节点 / 无损合并编辑托管节点（表单内 `Ctrl+S`/`Enter` 保存、`Ctrl+T` 探测） / 确认删除节点 / 探测选中主机 Shell |
| `Space` / `a` / `v` / `g` / `Esc` | Hosts | 勾选/取消当前节点 / 全选或取消当前可见节点 / 反选可见节点 / 打开批量标签弹窗 / 清空多选 |
| `Enter` | Hosts | **受监督交互式终端接管**：排空 TUI 渲染 -> 释放终端给交互式 SSH 会话 -> 退出 SSH 后自动恢复 TUI 工作台 |
| `p` / `Space` / `s` / `o` | Metrics | 暂停或恢复指标采样 / 切换 Top 进程排序字段（CPU / Mem / PID） / 切换升序或降序 |
| `c` / `f` / `h` / `n` / `N` | Logs | 打开 Docker 容器日志选择器 / 切换仅显示匹配行过滤 / 切换关键词高亮 / 下一个与上一个搜索命中 |
| `q` / `Ctrl+C` | 全局 | 干净退出工作台、清零弹窗缓冲并确定性恢复终端原始状态 |

### 实时语言切换（大写 `L`）行为说明

- **大小写严格区分**：大写 **`L`** 切换中英文界面；小写 **`l`** 保持启动远端实时日志流。
- **过滤输入模式不误触**：按 `/` 进入过滤编辑态时，输入大写 `L` 会作为搜索关键词追加到过滤框，绝不误触发语种切换；按 `Enter` 或 `Esc` 退出过滤编辑态后恢复快捷键功能。
- **接管交互提示同步切换**：按 `L` 切换语种时会即时同步底层交互适配器（`OnLocaleChange`），随后在主机视图按 `Enter` 接管进入交互式 SSH 会话时，主机密钥指纹确认与口令提示会自动使用切换后的语种，且退出 SSH 返回工作台后继续保留该语种。
- **会话级生效、零落盘**：热切换仅在当前 TUI 进程生命周期内生效，不改写 `~/.xops/config.yaml`。

## 4. 实时安全熔断与不确定态横幅

工作台顶部内置两类高优先级实时安全告警横幅：

- **红色熔断横幅（`SECURITY GATE HALTED`）**：当引擎在 `strict_agent` 等模式下因审计写失败触发不可逆熔断时立即醒目提示并展示熔断原因，提醒操作员立即排查本地审计日志与磁盘状态。
- **琥珀色警告横幅（`WARNING: OutcomeUnknown detected — DO NOT auto-retry`）**：当任意操作流中观测到 `OutcomeUnknown` 终态时常驻提示，防止误判与盲目重试。
