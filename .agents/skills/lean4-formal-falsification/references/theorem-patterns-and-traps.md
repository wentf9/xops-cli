# Lean 4 Bug-Hunting Theorem Patterns & Fake-Green Traps

配合 [SKILL.md](../SKILL.md) Phase 2–3 使用。不要从“我想把这个函数搬进 Lean 4”出发，而要从**下面 7 类通用高产定理模板**出发，反问目标代码能否经得起证伪。

> **披露边界**：本清单仅收录通用定理模式与抽象缺陷类型，禁止在此处记录尚未修复的具体代码漏洞、具体绕过载荷或未修函数点位。

---

## 一、7 大高产证伪定理模板

### 1. 外部参考语义封闭性（Reference-Semantics Alias Closure）
- **适用领域**：路径规范化与访问边界、跨平台文件系统/符号链接约束、网络地址/环回/来源校验、主机身份与撤销规则匹配。
- **核心思路**：独立建出目标 OS / 文件系统 / RFC / 协议的**参考操作语义 `refEval`**，证明实现侧守卫对所有语义等价的输入别名保持封闭（无绕过、无错误放行）。
- **定理骨架**：
  ```lean
  theorem guard_closed_under_ref_equiv :
      ∀ (rule : Rule) (raw : String) (canon : CanonTarget),
        refEval raw = some canon →
        ruleMatchesCanon rule canon →
        implGuardMatches rule raw = true

  theorem canonical_rule_roundtrip :
      ∀ (raw : String) (r : Rule),
        parseRule raw = .ok r → parseRule r.canonical = .ok r
  ```
- **专抓的通用缺陷类型**：
  - 命名空间前缀、设备路径、相对段折叠或尾缀规范化遗漏导致的边界绕过；
  - 通用 Unicode 大小写折叠与目标系统严格 ASCII / 本地文件系统折叠表不一致导致的越界匹配；
  - 多候选展开与否定模式组合求值时出现的跨候选误否决或优先级反转；
  - 规则规范化与目标规范化不对称导致的规则自匹配失效或非法结果产出。

### 2. Parser-Printer 往返与双层转义保义（Round-Trip & Injection Freedom）
- **适用领域**：多方言命令渲染与引号转义、流式控制帧/哨兵扫描、终端控制序列净化、敏感信息脱敏、脚本/模板输出转义、持久化帧编解码。
- **核心思路**：建立目标语法（目标 Shell 词法/引号状态机、终端解析器、目标文本格式）的独立解析模型 `parseTarget`，证明渲染或净化后能够**无损还原**、**不自包含控制哨兵**且**满足幂等与零泄漏**。
- **定理骨架**：
  ```lean
  theorem quote_roundtrip :
      ∀ (d : Dialect) (s q : String),
        implQuote d s = .ok q → parseSingleWord d q = .ok s

  theorem sentinel_non_self_containment :
      ∀ (req : Request) (tok : Nonce),
        ¬ isInfixOf tok (renderWrappedCommand req tok)

  theorem sanitizer_idempotent :
      ∀ (s : String), implSanitize (implSanitize s) = implSanitize s
  ```
- **专抓的通用缺陷类型**：
  - 两层包裹时的引号奇偶性翻转、外层分隔符逃逸与特殊操作数/空值语义偏移；
  - 渲染载荷中连续嵌入控制哨兵，被外部程序回显或报错日志误触发状态迁移；
  - 脱敏/净化扫描器对引号转义、定界字符或包装子命令处理不当导致的不幂等与尾部泄漏；
  - 多步净化管线（如去 token 与去控制序列）执行顺序颠倒导致的序列重拼泄漏；
  - 非 ASCII / 控制字符 / 非 BMP 码点在转义器中破坏目标语法合法性。

### 3. 格与幺半群代数律（Algebraic / Lattice / Monoid Laws）
- **适用领域**：风险/决策/审批策略格、分层配置与选项合并求解器、集合选择与排除过滤器、作用域升级判定器。
- **核心思路**：凡设计上具备 `Compose` / `Join` / `Meet` / `Fold` / `Filter` 语义的模块，系统检验**结合律、单位元、幂等性、单调性、单元素与批处理等价性、等价入口一致性、非法态封闭性**。
- **定理骨架**：
  ```lean
  theorem compose_preserves_validity :
      ∀ (a b : Layer), Valid (compose a b) ↔ Valid a ∧ Valid b

  theorem singleton_batch_equiv :
      ∀ (policy : Policy) (base : Level) (id : EntityID),
        policy.evalBatch base [id] = policy.evalSingle base id

  theorem exclusion_referential_transparency :
      ∀ (A B : Set Target), Disjoint A B →
        resolve (A ∪ B) (exclude := B) = resolve A (exclude := ∅)

  theorem filter_subtraction_sound :
      ∀ (f : PatternFilter) (pat name : String),
        matchPattern name pat = true → (compose (neg pat) f).match name = false
  ```
- **专抓的通用缺陷类型**：
  - 组合算子吞掉无效态标志，将非法对象静默洗白为合法默认值；
  - 通配符集合差仅做表面字面匹配，导致泛化规则未被扣除或过宽扣除误删全部规则；
  - 批处理入口与单元素入口初值不一致，导致单元素批结果偏离单元素求值或破坏单调性；
  - 前置统计/预展开与后置过滤顺序错位，导致被排除项反向污染存活项属性或不同入口结果分裂；
  - 用基数差代替集合包含关系判定升级，导致跨元素置换漏报。

### 4. 规范编码单射性与抗碰撞（Canonical / Key / Digest / ID Injectivity）
- **适用领域**：规范摘要/签名编码、派生 ID 与合成标识符、加密 AAD 与分槽目录命名、持久化文件名编解码。
- **核心思路**：静态分析器（如 `digestcover`）只检查字段是否被读取，**不检查拼接是否存在定界歧义**；Lean 4 直接证明编码函数在合法域上单射。
- **定理骨架**：
  ```lean
  theorem encode_injective :
      ∀ (x y : T), Valid x → Valid y → encode x = encode y → x = y
  ```
- **专抓的通用缺陷类型**：
  - 多段变长字符串以普通分隔符直接拼接、缺少长度前缀或逃逸/哈希定界导致的跨字段碰撞；
  - 摘要或缓存键遗漏中间跳、作用域上下文或可选字段存在性标签导致的等价类混叠；
  - 域标签未隔离导致不同变体或不同实体类型的编码空间重叠。

### 5. 关系图与多阶段事务不变量（Graph Integrity & Ordering）
- **适用领域**：资产图同步/裁剪/重命名、有向无环图校验与线性化、存在路径别名的文件系统原子变更、持久化目录中的增量符号链接校验。
- **核心思路**：对任意规模的图 `G` 与多阶段状态转移（匹配 → 裁剪 → 冲突回滚 → 引用重写），证明全过程保持引用完整性、无环性、拓扑序、权限单调性与不丢数据。
- **定理骨架**：
  ```lean
  theorem sync_preserves_graph_integrity :
      ∀ (g : Graph) (patch : Patch) (opts : Opts),
        ValidGraph g →
        let res := applySyncPlan g patch opts
        ¬ res.hasConflicts → ValidGraph res.graph

  theorem rename_preserves_source_inode :
      ∀ (fs : AliasedFS) (src dst : Path) (pol : OverwritePolicy),
        fs.exists src →
        let fs' := renameEntry fs src dst pol
        fs'.containsInode (fs.inodeOf src)
  ```
- **专抓的通用缺陷类型**：
  - 裁剪阶段先于冲突回滚阶段执行，导致回滚恢复了指向已被删除实体的悬空引用；
  - 重命名或级联变更守卫遗漏某种沙箱模式、遗漏传递依赖节点或记录不完整；
  - 菱形 DAG 去重遍历意外反转显式声明的跳转先后顺序；
  - 覆盖或回退路径未正确处理路径别名同一性，导致目标破坏或数据丢失；
  - 仅校验单次新增批次内的链接关系，忽略目标环境中已存在的链接形成的组合逃逸。

### 6. 定宽机器整数、字节偏移与资源终止性（Bounded Arithmetic & Termination）
- **适用领域**：有界流读写与分块重组流水线、环形队列与动态扩缩容缓冲、流式文本/字节匹配器、有界长度 ID 分配器、纯表达式/模板求值器。
- **核心思路**：使用定宽有符号/无符号整型建模算术边界，严格证明所有字节切片偏移合法、所有循环存在严格递减的终止测度，且资源消耗受显式步数/内存上限约束。
- **定理骨架**：
  ```lean
  theorem match_bounds_in_original_bytes :
      ∀ (data : ByteArray) (pat : String) (s e : Nat),
        matchToken data pat = some (s, e) → s < e ∧ e ≤ data.size

  theorem bounded_queue_grow_preserves_inv :
      ∀ (q : BoundedQueue Int32), QueueInv q → QueueInv q.grow

  theorem derive_id_terminates :
      ∀ (prefix body : String) (used : Finset String),
        ∃ n, deriveBoundedID prefix body n ∉ used
  ```
- **专抓的通用缺陷类型**：
  - 在变换后的字节缓冲区（如 Unicode 大小写变换后）求得的下标直接切回原始切片，引发越界 panic 或漏消费；
  - 预算/长度运算在极值附近发生有符号整数溢出，使上限判断反转或无符号强转归零导致静默截断；
  - 容器扩容倍增溢出回绕成极小容量，导致数据丢失或切片越界；
  - 截断后忽略差异后缀导致冲突重试循环永不终止，或按字节截断切碎多字节 UTF-8；
  - 纯解释器仅限制最终输出字节数而未限制步数/迭代次数/中间变量分配，产生零输出 CPU/内存放大。

### 7. 补齐 TLA+ 有界盲区的无界归纳与跨层精化（Unbounded-N Induction）
- **适用领域**：`specs/tla/manifest.json` 中显式列为 `out_of_scope` 或 `delegated_to_go` 的无界结构与纯算法核——任意深度/分支度的资源树、任意代际的持久化帧与双日志恢复、多实体有界驱逐表、纯文本补丁算法与单机确定性状态机。
- **核心思路**：将 TLC 只能检验的小常量上界（如有限跳数、有限代际、单实例模型）提升为对任意 `N / D / M : Nat` 与具体字节表示的归纳证明，并检验纯算法核的语义等价与不可达分支。
- **专抓的通用缺陷类型**：
  - 字节级损坏恢复循环的起始边界遗漏、截断定界歧义或有效负载内嵌魔数导致关键状态帧丢失；
  - 双日志/多代恢复在单侧损坏分支不对称，发生跨代回滚或丢失不确定提交态；
  - 多实体有界驱逐/围栏表在全量清理、时间戳刷新或极值边界下产生永久阻塞或旧帧复活窗口；
  - 多层级联回收破坏父子释放偏序或资源清理顺序约束；
  - 纯文本/算法核在规范化、恒等变换保持或边界分支上出现不可达逻辑或结构破坏。

---

## 二、常见假绿与低效陷阱（Anti-Pattern Checklist）

在进入 Phase 3/5 前逐条自查，避免做出“全绿但找不出任何真 bug”的形式化模型：

| 陷阱编号 | 假绿 / 返工反模式 | 正确做法 |
|---|---|---|
| **TRAP-01** | **用 `Nat` 建模 `int` / `int64` / `uint64`** | 涉及容器扩容、预算/长度边界运算与单调计数器递增时，必须使用 `Int32`/`Int64`/`UInt64`（或显式溢出判断）。 |
| **TRAP-02** | **把 UTF-8 字符串简化为 ASCII `List Char`** | 涉及大小写折叠、字节切片或按字节截断的函数，必须显式建模非 ASCII 折叠字符与字节长度变化。 |
| **TRAP-03** | **同义复述型规约（RHS 抄 LHS）** | 规约右侧必须来自独立领域语义（OS/RFC/代数公理/状态不变量），而不是把 Go 的 `if/else` 换种写法抄一遍。 |
| **TRAP-04** | **为消 `sorry` 悄悄加强前提** | 每次想加新前提 `h` 时，先查 Go 代码是否在**所有**入口强制了 `h`；若没有，这正是真 bug，禁止加前提掩盖！ |
| **TRAP-05** | **忽略跨阶段耦合，只孤立证单函数** | 高危缺陷常藏在两步组合缝隙（如“裁剪 → 回滚”、“预检 → 覆盖提交”、“净化 → 解码”、“统计 → 过滤”），建模必须覆盖完整组合边界。 |
| **TRAP-06** | **用 Lean 4 重造 TLA+ 并发模型** | 锁/channel 异步交错与时间活性留给 TLA+/TLC；Lean 4 只接手 TLC 做不到的无界结构（任意深度树、多实体驱逐、字节帧、纯算法核）。 |
| **TRAP-07** | **纯纸面反例不回 Go 核实** | 任何 Lean 4 反例必须回到 Go 生产源码核验全链路并写出红灯单测，避免把“上游已拦截的不可达状态”误报为缺陷。 |
| **TRAP-08** | **把 `sorry` / 自定义 `axiom` 留在闭合证明里** | 最终闭合必须对每条主定理运行 `#print axioms`，确认只使用 Lean 标准公理，零 `sorryAx`。 |
