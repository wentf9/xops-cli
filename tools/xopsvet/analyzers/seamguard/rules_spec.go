package seamguard

type RuleKind uint8

const (
	RuleKindCall RuleKind = iota + 1
	RuleKindSymbolUse
	RuleKindCallArgPrefix
	RuleKindRawANSISGR
	RuleKindCallArgExact
	RuleKindInterfaceMethod
	RuleKindReturnSymbol
)

type SymbolTarget struct {
	PkgPath  string
	Receiver string
	Names    []string
}

type SeamRule struct {
	ID              string
	Active          bool
	Kind            RuleKind
	ForbidMethodRef bool
	CallerScope     []string
	AllowPkgs       []string
	Targets         []SymbolTarget
	MethodNames     []string
	ArgIndex        int
	ArgPrefixes     []string
	ArgExactValues  []string
	CanonicalAPI    string
	Diagnostic      string
	ActivationRef   string
}

const xopsMod = "github.com/wentf9/xops-cli/"

func defaultRules() []SeamRule {
	return []SeamRule{
		ruleSG01RememberBypass(),
		ruleSG02SSHLaunchBypass(),
		ruleSG04PathWireBypass(),
		ruleSG05BuildInfoBypass(),
		ruleSG10aStdlibFlagBypass(),
		ruleSG11RemoteReadLinkBypass(),
		ruleSG14CLIRememberProxyRewriteBypass(),
		ruleSG15aRawANSISGR(),
		ruleSG15bAdHocColorEnv(),
		ruleSG17MCPNoRememberTarget(),
		ruleSG18DNSNoImplicitOperatorReadFS(),
		ruleSG19TUINoDirScanInterface(),
		ruleSG20EngineNoSecondAuditDispatcher(),
		ruleSG21StoreNoRawAppendLine(),
		ruleSG22GateNoSelfMatchesBlockedCommands(),
		ruleSG23MCPToolsNoRawErrGateHaltedReturn(),
	}
}

func ruleSG01RememberBypass() SeamRule {
	return SeamRule{
		ID:          "SG-01",
		Active:      true,
		Kind:        RuleKindCall,
		CallerScope: []string{"internal/entry/cli/cmdssh", "internal/entry/cli/cmdtransfer"},
		Targets: []SymbolTarget{
			{PkgPath: xopsMod + "core/engine", Receiver: "InventoryFacade", Names: []string{"UpsertManagedNodeBundle"}},
			{PkgPath: xopsMod + "internal/entry/cli/clikit", Receiver: "*", Names: []string{"UpsertManagedNodeBundle"}},
			{PkgPath: xopsMod + "internal/entry/cli/cmdssh", Receiver: "*", Names: []string{"UpsertManagedNodeBundle"}},
			{PkgPath: xopsMod + "internal/entry/cli/cmdssh/internal/sshfmt", Receiver: "*", Names: []string{"UpsertManagedNodeBundle"}},
			{PkgPath: xopsMod + "internal/entry/cli/cmdtransfer", Receiver: "*", Names: []string{"UpsertManagedNodeBundle"}},
			{PkgPath: xopsMod + "internal/entry/cli/cmdtransfer/internal/xferfmt", Receiver: "*", Names: []string{"UpsertManagedNodeBundle"}},
		},
		CanonicalAPI:  "core RememberMode / RememberOrchestrator",
		Diagnostic:    "禁止在 cmdssh/cmdtransfer 中绕过内核 RememberOrchestrator 直接落库目标；请通过核心请求 RememberMode 走单一规范接缝",
		ActivationRef: "Phase 3B (active)",
	}
}

func ruleSG02SSHLaunchBypass() SeamRule {
	return SeamRule{
		ID:          "SG-02",
		Active:      true,
		Kind:        RuleKindCall,
		CallerScope: []string{"internal/entry", "cmd/xops"},
		AllowPkgs:   []string{"internal/entry/internal/sshlaunch"},
		Targets: []SymbolTarget{
			{PkgPath: xopsMod + "core/engine", Receiver: "SessionFacade", Names: []string{"InteractiveSSH", "ActivateSSHPolicyForwards"}},
			{PkgPath: xopsMod + "internal/entry/internal/sshlaunch", Receiver: "PolicyForwardsClient", Names: []string{"ActivateSSHPolicyForwards"}},
			{PkgPath: xopsMod + "internal/entry/internal/sshlaunch", Receiver: "InteractiveSessionClient", Names: []string{"InteractiveSSH"}},
		},
		CanonicalAPI:  "internal/entry/internal/sshlaunch",
		Diagnostic:    "禁止直接调用底层 InteractiveSSH/ActivateSSHPolicyForwards；请经由 internal/entry/internal/sshlaunch 统一编排",
		ActivationRef: "Phase 3A (active)",
	}
}

func ruleSG04PathWireBypass() SeamRule {
	return SeamRule{
		ID:          "SG-04",
		Active:      true,
		Kind:        RuleKindCall,
		CallerScope: []string{"cmd/xops", "cmd/xops-migrate", "internal/migrate"},
		AllowPkgs:   []string{"internal/host/pathwire"},
		Targets: []SymbolTarget{
			{PkgPath: xopsMod + "core/osfs", Names: []string{"IsPathWithinRoot"}},
		},
		CanonicalAPI:  "internal/host/pathwire.ValidateMCPSandboxExclusion",
		Diagnostic:    "禁止在 cmd/xops、cmd/xops-migrate 与 internal/migrate 中直接拼接 osfs.IsPathWithinRoot 复写沙箱校验；请调用 internal/host/pathwire 规范接缝",
		ActivationRef: "Phase 3A (active)",
	}
}

func ruleSG05BuildInfoBypass() SeamRule {
	return SeamRule{
		ID:        "SG-05",
		Active:    true,
		Kind:      RuleKindCall,
		AllowPkgs: []string{"internal/buildinfo"},
		Targets: []SymbolTarget{
			{PkgPath: "runtime/debug", Names: []string{"ReadBuildInfo"}},
		},
		CanonicalAPI:  "internal/buildinfo.Current / internal/buildinfo.ResolveBuildInfo",
		Diagnostic:    "禁止散落调用 runtime/debug.ReadBuildInfo；请统一调用 internal/buildinfo.Current 或 internal/buildinfo.ResolveBuildInfo",
		ActivationRef: "Phase 3A (active)",
	}
}

func ruleSG10aStdlibFlagBypass() SeamRule {
	return SeamRule{
		ID:          "SG-10a",
		Active:      true,
		Kind:        RuleKindCall,
		CallerScope: []string{"cmd", "internal/entry/cli"},
		Targets: []SymbolTarget{
			{
				PkgPath: "flag",
				Names: []string{
					"Parse", "NewFlagSet",
					"String", "StringVar", "Bool", "BoolVar",
					"Int", "IntVar", "Int64", "Int64Var",
					"Uint", "UintVar", "Duration", "DurationVar", "Var",
				},
			},
		},
		CanonicalAPI:  "internal/cliflag",
		Diagnostic:    "禁止在 cmd/ 与 internal/entry/cli/ 中使用标准库 flag 包解析参数；请统一使用规范 internal/cliflag 解析器",
		ActivationRef: "Phase 1A (active immediately)",
	}
}

func ruleSG11RemoteReadLinkBypass() SeamRule {
	return SeamRule{
		ID:          "SG-11",
		Active:      true,
		Kind:        RuleKindCall,
		CallerScope: []string{"core/internal/usecase"},
		AllowPkgs: []string{
			"core/internal/usecase/internal/remotecanon",
			"core/internal/usecase/transfer/internal/xfrcore",
			"core/internal/usecase/transfer/internal/xfrtree",
		},
		Targets: []SymbolTarget{
			{PkgPath: xopsMod + "core/ports", Receiver: "RemoteFSPort", Names: []string{"ReadLink"}},
		},
		CanonicalAPI:  "core/internal/usecase/internal/remotecanon",
		Diagnostic:    "禁止在用例层直接调用 RemoteFSPort.ReadLink；请通过规范远端路径与符号链接解析接缝处理",
		ActivationRef: "Phase 1C (active immediately)",
	}
}

func ruleSG14CLIRememberProxyRewriteBypass() SeamRule {
	return SeamRule{
		ID:          "SG-14",
		Active:      true,
		Kind:        RuleKindCall,
		CallerScope: []string{"internal/entry/cli"},
		Targets: []SymbolTarget{
			{PkgPath: xopsMod + "core/domain/option", Names: []string{"RewriteProxyJumpHops"}},
		},
		CanonicalAPI:  "core RememberMode / RememberOrchestrator",
		Diagnostic:    "禁止在 internal/entry/cli 中手写 ProxyJump 跳板链改写；请通过核心 RememberOrchestrator / RenameNode 规范接缝统一处理",
		ActivationRef: "Phase 3B (active)",
	}
}

func ruleSG15aRawANSISGR() SeamRule {
	return SeamRule{
		ID:            "SG-15a",
		Active:        true,
		Kind:          RuleKindRawANSISGR,
		CallerScope:   []string{"cmd", "internal/entry", "internal/host", "internal/migrate"},
		AllowPkgs:     []string{"internal/termstyle"},
		CanonicalAPI:  "internal/termstyle.Styler",
		Diagnostic:    "禁止在 internal/termstyle 之外的生产代码中硬编码裸 ANSI SGR 色彩转义序列；请统一经由 internal/termstyle.Styler 语义化渲染",
		ActivationRef: "Phase 5 (active)",
	}
}

func ruleSG15bAdHocColorEnv() SeamRule {
	return SeamRule{
		ID:        "SG-15b",
		Active:    true,
		Kind:      RuleKindCallArgExact,
		AllowPkgs: []string{"internal/host/sys"},
		Targets: []SymbolTarget{
			{PkgPath: xopsMod + "core/ports", Receiver: "EnvPort", Names: []string{"LookupEnv"}},
			{PkgPath: xopsMod + "internal/host/sys", Receiver: "SystemEnv", Names: []string{"LookupEnv"}},
			{PkgPath: xopsMod + "internal/host/sys", Receiver: "HomeAwareEnv", Names: []string{"LookupEnv"}},
		},
		ArgIndex:       0,
		ArgExactValues: []string{"NO_COLOR", "FORCE_COLOR", "CLICOLOR", "CLICOLOR_FORCE", "XOPS_COLOR"},
		CanonicalAPI:   "internal/host/sys.DetectColorEnv / PrepareConsoleColor",
		Diagnostic: "禁止在 internal/host/sys 之外直接经由 EnvPort.LookupEnv 零散读取色彩环境变量" +
			"（NO_COLOR/FORCE_COLOR/CLICOLOR/CLICOLOR_FORCE/XOPS_COLOR）；" +
			"请统一经由 internal/host/sys.DetectColorEnv 或 PrepareConsoleColor 探测",
		ActivationRef: "Phase 5 (active)",
	}
}

func ruleSG17MCPNoRememberTarget() SeamRule {
	return SeamRule{
		ID:          "SG-17",
		Active:      true,
		Kind:        RuleKindSymbolUse,
		CallerScope: []string{"internal/entry/mcpcmd", "core/internal/mcpruntime"},
		Targets: []SymbolTarget{
			{PkgPath: xopsMod + "core/engine", Receiver: "InventoryFacade", Names: []string{"RememberTarget"}},
			{PkgPath: xopsMod + "core/engine", Names: []string{"RememberTargetRequest", "RememberTargetResult"}},
			{PkgPath: xopsMod + "core/internal/usecase/inventory", Receiver: "Service", Names: []string{"RememberTarget", "BuildRememberTargetGraph"}},
			{PkgPath: xopsMod + "core/internal/usecase/inventory", Names: []string{"RememberTargetRequest", "RememberTargetResult"}},
		},
		CanonicalAPI:  "CLI-only RememberTarget (MCP 物理隔离禁止暴露)",
		Diagnostic:    "禁止在 MCP 层（internal/entry/mcpcmd 与 core/internal/mcpruntime）调用或引用 RememberTarget；目标记忆建档仅限显式 CLI 路径",
		ActivationRef: "Phase 2A (active)",
	}
}

func ruleSG18DNSNoImplicitOperatorReadFS() SeamRule {
	return SeamRule{
		ID:          "SG-18",
		Active:      true,
		Kind:        RuleKindSymbolUse,
		CallerScope: []string{"internal/host/sys/dns"},
		Targets: []SymbolTarget{
			{PkgPath: xopsMod + "core/osfs", Names: []string{"NewOperatorReadFS", "OperatorFS"}},
		},
		CanonicalAPI:  "dns.Spec.OperatorFS (ports.OperatorReadFS)",
		Diagnostic:    "禁止在 internal/host/sys/dns 中隐式构造或引用 osfs.NewOperatorReadFS / osfs.OperatorFS；必须通过 Spec.OperatorFS 显式注入并在 nil 时失败关闭以维持 MCP 沙箱隔离",
		ActivationRef: "Phase 2A (active)",
	}
}

func ruleSG19TUINoDirScanInterface() SeamRule {
	return SeamRule{
		ID:            "SG-19",
		Active:        true,
		Kind:          RuleKindInterfaceMethod,
		CallerScope:   []string{"internal/entry/tui"},
		MethodNames:   []string{"ReadDir", "ListDir", "ListRemoteDir"},
		CanonicalAPI:  "tui.DockerContainerClient / 手动远端日志路径",
		Diagnostic:    "禁止在 internal/entry/tui/** 接口中声明或嵌入 ReadDir/ListDir/ListRemoteDir 目录扫描方法；日志选择仅限手动远端路径与受控 Docker 容器列表",
		ActivationRef: "Phase 2A (active)",
	}
}

func ruleSG20EngineNoSecondAuditDispatcher() SeamRule {
	return SeamRule{
		ID:          "SG-20",
		Active:      true,
		Kind:        RuleKindSymbolUse,
		CallerScope: []string{"core/engine"},
		Targets: []SymbolTarget{
			{PkgPath: xopsMod + "core/events", Names: []string{"NewAuditDispatcher", "AuditDispatcher", "AuditDispatcherConfig"}},
		},
		CanonicalAPI:  "core/internal/gate.Gate",
		Diagnostic:    "禁止在 core/engine/** 中装配或引用 events.NewAuditDispatcher / AuditDispatcher 作为第二套独立熔断状态机；审计落盘与 Halted 熔断由 core/internal/gate.Gate 唯一持有",
		ActivationRef: "Phase 2A (active)",
	}
}

func ruleSG21StoreNoRawAppendLine() SeamRule {
	return SeamRule{
		ID:              "SG-21",
		Active:          true,
		Kind:            RuleKindCall,
		ForbidMethodRef: true,
		CallerScope:     []string{"internal/host/store"},
		Targets: []SymbolTarget{
			{PkgPath: xopsMod + "core/ports", Receiver: "RootHandle", Names: []string{"AppendLine"}},
			{PkgPath: xopsMod + "core/osfs", Receiver: "*", Names: []string{"AppendLine"}},
		},
		CanonicalAPI:  "CreateExclusive (Seq==1) / AppendLineExisting (Seq>1)",
		Diagnostic:    "禁止在 internal/host/store 中调用带 O_CREAT 语义的 AppendLine 追加 WAL，避免复活已裁剪旧代文件；首帧请用 CreateExclusive，后续帧请用 AppendLineExisting",
		ActivationRef: "Formal Anti-Loop Gate (active)",
	}
}

func ruleSG22GateNoSelfMatchesBlockedCommands() SeamRule {
	return SeamRule{
		ID:              "SG-22",
		Active:          true,
		Kind:            RuleKindCall,
		ForbidMethodRef: true,
		CallerScope:     []string{"core/internal/gate", "core/internal/usecase/session"},
		Targets: []SymbolTarget{
			{PkgPath: xopsMod + "core/internal/gate", Receiver: "Gate", Names: []string{"MatchesBlockedCommands"}},
			{PkgPath: xopsMod + "core/internal/gate", Receiver: "Authorizer", Names: []string{"MatchesBlockedCommands"}},
		},
		CanonicalAPI:  "g.policy.MatchesBlockedCommands + 显式 g.haltedErr()（包外用 g.IsHalted() + g.Policy().MatchesBlockedCommands）",
		Diagnostic:    "禁止在 core/internal/gate 与 core/internal/usecase/session 调用 (*Gate)/Authorizer.MatchesBlockedCommands，防止将 Gate 熔断误判为命令命中黑名单",
		ActivationRef: "Formal Anti-Loop Gate (active)",
	}
}

func ruleSG23MCPToolsNoRawErrGateHaltedReturn() SeamRule {
	return SeamRule{
		ID:          "SG-23",
		Active:      true,
		Kind:        RuleKindReturnSymbol,
		CallerScope: []string{"core/internal/mcpruntime/tools"},
		Targets: []SymbolTarget{
			{PkgPath: xopsMod + "core/internal/gate", Names: []string{"ErrGateHalted"}},
		},
		CanonicalAPI:  "session.GateHaltedOrClientCancelErr(ctx) / gateHaltedOrClientCancelErr(ctx)",
		Diagnostic:    "禁止在 MCP 工具层直接 return、赋值或包装返回 gate.ErrGateHalted；必须经由 session.GateHaltedOrClientCancelErr(ctx) 保留纯客户端取消抑制语义",
		ActivationRef: "Formal Anti-Loop Gate (active)",
	}
}
