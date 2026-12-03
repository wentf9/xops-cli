package clispec_test

import (
	"slices"
	"testing"

	"github.com/wentf9/xops-cli/internal/entry/cli/cliflag"
	"github.com/wentf9/xops-cli/internal/entry/cli/clispec"
)

func TestAllSpecsPassValidateSpecAndInvariants(t *testing.T) {
	entries := []cliflag.CommandSpec{
		clispec.Root(),
		clispec.RootPrefix(),
		clispec.Help(),
		clispec.Version(),
		clispec.SSH(),
		clispec.Exec(),
		clispec.Tunnel(),
		clispec.Mux(),
		clispec.SCP(),
		clispec.SFTP(),
		clispec.Hosts(),
		clispec.HostsProfiles(),
		clispec.Vault(),
		clispec.Config(),
		clispec.Playbook(),
		clispec.Doctor(),
		clispec.Audit(),
		clispec.MCP(),
		clispec.TUI(),
	}
	for _, spec := range entries {
		if err := cliflag.ValidateSpec(spec); err != nil {
			t.Fatalf("ValidateSpec(%s) 失败: %v", spec.Name, err)
		}
		assertTreeInvariants(t, spec, false)
	}
}

func assertTreeInvariants(t *testing.T, spec cliflag.CommandSpec, isOptionalChild bool) {
	t.Helper()
	if !spec.StopPolicy.IsValid() {
		t.Fatalf("节点 %s 缺少合法 StopPolicy", spec.Name)
	}
	if len(spec.Subcommands) > 0 && !spec.AllowCommon {
		t.Fatalf("R-M10: 父节点 %s 必须显式声明 AllowCommon: true", spec.Name)
	}
	if isOptionalChild {
		if spec.AllowCommon || spec.AllowHelpOnlyCommon || len(spec.Subcommands) > 0 || spec.OptionalSubcommand {
			t.Fatalf("R-M11: OptionalSubcommand 子节点 %s 不得重复 Common 或嵌套子树", spec.Name)
		}
	} else if !spec.AllowCommon && !spec.AllowHelpOnlyCommon {
		t.Fatalf("R-M10: 非 OptionalSubcommand 节点 %s 必须显式声明 AllowCommon 或 AllowHelpOnlyCommon", spec.Name)
	}
	for _, f := range cliflag.EffectiveFlags(spec) {
		if slices.Contains(f.Shorts, 'h') {
			t.Fatalf("节点 %s 标志 %s 严禁注册保留短标 'h'", spec.Name, f.ID)
		}
	}
	for _, sub := range spec.Subcommands {
		assertTreeInvariants(t, sub, spec.OptionalSubcommand)
	}
}

func TestTopLevelAndSubcommandClosure(t *testing.T) {
	root := clispec.Root()
	if len(root.Subcommands) != 16 {
		t.Fatalf("顶层规范命令数期望 16，实际=%d", len(root.Subcommands))
	}
	assertWordMap(t, root, map[string]string{
		"help": "help", "version": "version", "ssh": "ssh", "exec": "exec",
		"tunnel": "tunnel", "forward": "tunnel", "mux": "mux",
		"scp": "scp", "sftp": "sftp",
		"hosts": "hosts", "host": "hosts", "inventory": "hosts",
		"creds": "creds", "cred": "creds", "vault": "creds",
		"config": "config", "playbook": "playbook", "play": "playbook",
		"doctor": "doctor", "audit": "audit", "mcp": "mcp", "tui": "tui",
	})
	assertSubtreeClosures(t)
}

func assertSubtreeClosures(t *testing.T) {
	t.Helper()
	assertWordMap(t, clispec.Tunnel(), map[string]string{
		"start": "start", "local": "local", "remote": "remote",
		"dynamic": "dynamic", "tun": "tun", "help": "help",
	})
	assertWordMap(t, clispec.Mux(), map[string]string{
		"start": "start", "check": "check", "status": "check",
		"info": "info", "conninfo": "info", "channels": "channels",
		"forward": "forward", "cancel": "cancel", "exit": "exit",
		"stop": "stop", "proxy": "proxy", "daemon": "daemon",
	})
	assertWordMap(t, clispec.SFTP(), map[string]string{
		"ls": "ls", "stat": "stat", "cat": "cat", "read": "cat",
		"write": "write", "patch": "patch", "mkdir": "mkdir",
		"mv": "mv", "rename": "mv", "rm": "rm", "rmdir": "rmdir",
		"chmod": "chmod", "realpath": "realpath", "readlink": "readlink",
		"recover": "recover", "get": "get", "put": "put", "help": "help",
	})
	assertHostsAndVaultClosures(t)
	assertWordMap(t, clispec.Config(), map[string]string{"formats": "formats", "import": "import"})
	assertWordMap(t, clispec.Playbook(), map[string]string{"validate": "validate", "run": "run"})
	assertWordMap(t, clispec.Audit(), map[string]string{
		"reconcile": "reconcile", "list": "list", "tail": "tail", "inspect": "inspect",
	})
	assertWordMap(t, clispec.MCP(), map[string]string{"serve": "serve"})
}

func assertHostsAndVaultClosures(t *testing.T) {
	t.Helper()
	assertWordMap(t, clispec.Hosts(), map[string]string{
		"list": "list", "ls": "list", "get": "get", "show": "get",
		"resolve": "resolve", "probe": "probe", "validate-dag": "validate-dag",
		"check-secret-refs": "check-secret-refs", "quick-add": "quick-add",
		"set-default-identity": "set-default-identity",
		"add-host":             "add-host", "create-host": "add-host", "update-host": "update-host", "delete-host": "delete-host",
		"add-identity": "add-identity", "create-identity": "add-identity", "update-identity": "update-identity", "delete-identity": "delete-identity",
		"add-node": "add-node", "create-node": "add-node", "update-node": "update-node", "rename-node": "rename-node", "delete-node": "delete-node",
		"profiles": "profiles", "profile": "profiles",
	})
	assertWordMap(t, clispec.HostsProfiles(), map[string]string{
		"list": "list", "ls": "list", "get": "get", "show": "get",
		"add": "add", "create": "add", "update": "update", "delete": "delete", "rm": "delete",
	})
	assertWordMap(t, clispec.Vault(), map[string]string{
		"status": "status", "init": "init", "unlock": "unlock", "lock": "lock",
		"doctor": "doctor", "refs": "refs", "delete": "delete", "rm": "delete",
		"gc": "gc", "enroll-key": "enroll-key", "enroll-password": "enroll-password",
		"set-node-privilege": "set-node-privilege", "rotate": "rotate",
		"inspect": "inspect", "rewrap": "rewrap", "reencrypt": "reencrypt",
		"clone": "clone", "restore": "restore", "prune": "prune",
		"enroll-totp": "enroll-totp", "enroll-challenge": "enroll-challenge",
	})
}

func assertWordMap(t *testing.T, parent cliflag.CommandSpec, expected map[string]string) {
	t.Helper()
	// 正向核验：所有期望词与别名均命中指定规范子命令名。
	for word, wantCanon := range expected {
		sub, ok := cliflag.FindSubcommand(parent, word)
		if !ok || sub.Name != wantCanon {
			t.Fatalf("%s 查找子命令 %q: got=(%q,%v), want=%q", parent.Name, word, sub.Name, ok, wantCanon)
		}
	}
	// 反向闭合：命令树中不存在未登记在 expected 中的多余名称或别名。
	totalWords := 0
	for _, sub := range parent.Subcommands {
		if want, ok := expected[sub.Name]; !ok || want != sub.Name {
			t.Fatalf("%s 存在未校验子命令 %q", parent.Name, sub.Name)
		}
		totalWords++
		for _, alias := range sub.Aliases {
			if want, ok := expected[alias]; !ok || want != sub.Name {
				t.Fatalf("%s 存在未校验别名 %q -> %q", parent.Name, alias, sub.Name)
			}
			totalWords++
		}
	}
	if totalWords != len(expected) {
		t.Fatalf("%s 动作词总数不闭合: tree=%d expected=%d", parent.Name, totalWords, len(expected))
	}
}

func TestKeyFlagContractsAndPolicies(t *testing.T) {
	assertRootPrefixHelpVersionPolicies(t)
	assertSSHExecMuxTransferFlags(t)
	assertHostsPlaybookDoctorFlags(t)
	assertLookupAndDefensiveCopy(t)
}

func TestLookupMaterializesOptionalSubcommands(t *testing.T) {
	cases := []struct {
		name        string
		colonPath   string
		path        []string
		parseArgs   []string
		wantIDs     []string
		wantPos     []string
		wantNoShort bool
	}{
		{
			name:      "sftp_ls",
			colonPath: "sftp:ls",
			path:      []string{"sftp", "ls"},
			parseArgs: []string{"-P", "2222", "-l", "alice", "--sftp-server", "/usr/libexec/sftp-server", "--json", "web", "/tmp"},
			wantIDs:   []string{"port", "user", "sftp-server", "json"},
			wantPos:   []string{"web", "/tmp"},
		},
		{
			name:        "sftp_help",
			colonPath:   "sftp:help",
			path:        []string{"sftp", "help"},
			parseArgs:   []string{"--json", "-h", "ls"},
			wantIDs:     []string{"json", "help"},
			wantPos:     []string{"ls"},
			wantNoShort: true,
		},
		{
			name:      "tunnel_local",
			colonPath: "tunnel:local",
			path:      []string{"tunnel", "local"},
			parseArgs: []string{"-p", "2222", "--json", "web", "8080:127.0.0.1:80"},
			wantIDs:   []string{"port", "json"},
			wantPos:   []string{"web", "8080:127.0.0.1:80"},
		},
		{
			name:      "mcp_serve",
			colonPath: "mcp:serve",
			path:      []string{"mcp", "serve"},
			parseArgs: []string{"--transport", "stdio", "--policy", "strict_agent", "--json"},
			wantIDs:   []string{"transport", "policy", "json"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assertMaterializedOptionalSubcommand(t, tc.colonPath, tc.path, tc.parseArgs, tc.wantIDs, tc.wantPos, tc.wantNoShort)
		})
	}
}

func assertMaterializedOptionalSubcommand(
	t *testing.T,
	colonPath string,
	path, parseArgs, wantIDs, wantPos []string,
	wantNoShort bool,
) {
	t.Helper()
	spec, ok := clispec.Lookup(path...)
	if !ok {
		t.Fatalf("Lookup(%v) 未命中", path)
	}
	colonSpec, ok := clispec.LookupColonPath(colonPath)
	if !ok || colonSpec.Name != spec.Name {
		t.Fatalf("LookupColonPath(%q) 失配: got=(%q,%v)", colonPath, colonSpec.Name, ok)
	}
	if err := cliflag.ValidateSpec(spec); err != nil {
		t.Fatalf("物化规格 ValidateSpec(%s) 失败: %v", colonPath, err)
	}
	if !spec.AllowCommon || spec.OptionalSubcommand || spec.DisableHelpShort != wantNoShort {
		t.Fatalf("物化规格开关失配 %s: allowCommon=%v optSub=%v disableHelp=%v",
			colonPath, spec.AllowCommon, spec.OptionalSubcommand, spec.DisableHelpShort)
	}
	parsed, err := cliflag.Parse(spec, parseArgs)
	if err != nil {
		t.Fatalf("物化规格 Parse(%s, %v) 失败: %v", colonPath, parseArgs, err)
	}
	assertParsedIDsAndPos(t, colonPath, parsed, wantIDs, wantPos)
}

func assertParsedIDsAndPos(t *testing.T, label string, parsed cliflag.Parsed, wantIDs, wantPos []string) {
	t.Helper()
	if len(parsed.Occurrences) != len(wantIDs) {
		t.Fatalf("%s Occurrences 数量失配: got=%d want=%d", label, len(parsed.Occurrences), len(wantIDs))
	}
	for i, wantID := range wantIDs {
		if parsed.Occurrences[i].ID != wantID {
			t.Fatalf("%s Occurrences[%d].ID=%q want %q", label, i, parsed.Occurrences[i].ID, wantID)
		}
	}
	if len(parsed.Positionals) != len(wantPos) {
		t.Fatalf("%s Positionals 失配: got=%v want=%v", label, parsed.Positionals, wantPos)
	}
	for i, want := range wantPos {
		if parsed.Positionals[i] != want {
			t.Fatalf("%s Positionals[%d]=%q want %q", label, i, parsed.Positionals[i], want)
		}
	}
}

func assertRootPrefixHelpVersionPolicies(t *testing.T) {
	t.Helper()
	rp := clispec.RootPrefix()
	if rp.StopPolicy != cliflag.StopAtFirstPositional || !rp.DisableHelpShort || !rp.StopOnUnknownFlag || !rp.AllowCommon {
		t.Fatalf("RootPrefix 契约失配: %+v", rp)
	}
	hp := clispec.Help()
	if !hp.AllowHelpOnlyCommon || !hp.DisableHelpShort {
		t.Fatalf("Help 契约失配: %+v", hp)
	}
	vp := clispec.Version()
	if !vp.AllowHelpOnlyCommon || vp.DisableHelpShort {
		t.Fatalf("Version 契约失配: %+v", vp)
	}
}

func assertSSHExecMuxTransferFlags(t *testing.T) {
	t.Helper()
	sshSpec := clispec.SSH()
	if sshSpec.StopPolicy != cliflag.StopAfterTargetBeforeCommand {
		t.Fatalf("SSH StopPolicy=%v", sshSpec.StopPolicy)
	}
	assertFlagContract(t, sshSpec, "ipv4", cliflag.FlagBool, true, cliflag.FlagRoleNone)
	assertFlagContract(t, sshSpec, "ipv6", cliflag.FlagBool, true, cliflag.FlagRoleNone)
	assertFlagContract(t, sshSpec, "control-path", cliflag.FlagValue, false, cliflag.FlagRoleNone)

	execSpec := clispec.Exec()
	if execSpec.StopPolicy != cliflag.StopExecAware {
		t.Fatalf("Exec StopPolicy=%v", execSpec.StopPolicy)
	}
	assertFlagContract(t, execSpec, "all", cliflag.FlagBool, false, cliflag.FlagRoleInclusionSelector)
	assertFlagContract(t, execSpec, "exclude-nodes", cliflag.FlagValue, false, cliflag.FlagRoleExclusionSelector)
	assertFlagContract(t, execSpec, "shell", cliflag.FlagValue, false, cliflag.FlagRoleScriptMode)
	assertFlagContract(t, execSpec, "symlink-policy", cliflag.FlagValue, false, cliflag.FlagRoleNone)

	muxDaemon, ok := clispec.MuxSubcommand("daemon")
	if !ok {
		t.Fatal("MuxSubcommand(daemon) 失败")
	}
	daemonDef := assertFlagContract(t, muxDaemon, "daemon", cliflag.FlagBool, false, cliflag.FlagRoleNone)
	if !slices.Equal(daemonDef.Shorts, []byte{'f'}) {
		t.Fatalf("mux -f/--daemon 必须合一: %+v", daemonDef)
	}

	scpSpec := clispec.SCP()
	ifileDef := assertFlagContract(t, scpSpec, "ifile", cliflag.FlagValue, false, cliflag.FlagRoleNone)
	if !slices.Equal(ifileDef.Shorts, []byte{'I'}) {
		t.Fatalf("scp -I/--ifile 必须为 FlagValue 且绑定 'I': %+v", ifileDef)
	}
	portDef := assertFlagContract(t, scpSpec, "port", cliflag.FlagValue, false, cliflag.FlagRoleNone)
	if !slices.Equal(portDef.Shorts, []byte{'P'}) {
		t.Fatalf("scp 端口短标必须为 'P': %+v", portDef)
	}
}

func assertHostsPlaybookDoctorFlags(t *testing.T) {
	t.Helper()
	probeSpec, ok := clispec.Lookup("hosts", "probe")
	if !ok {
		t.Fatal("Lookup(hosts, probe) 失败")
	}
	assertFlagContract(t, probeSpec, "privilege", cliflag.FlagBool, false, cliflag.FlagRoleNone)
	assertFlagContract(t, probeSpec, "port", cliflag.FlagValue, false, cliflag.FlagRoleNone)

	addNodeSpec, ok := clispec.Lookup("hosts", "add-node")
	if !ok {
		t.Fatal("Lookup(hosts, add-node) 失败")
	}
	assertFlagContract(t, addNodeSpec, "privilege", cliflag.FlagValue, false, cliflag.FlagRoleNone)

	resolveSpec, ok := clispec.Lookup("hosts", "resolve")
	if !ok {
		t.Fatal("Lookup(hosts, resolve) 失败")
	}
	assertFlagContract(t, resolveSpec, "jump", cliflag.FlagValue, false, cliflag.FlagRoleNone)

	pbRun, ok := clispec.Lookup("play", "run")
	if !ok {
		t.Fatal("Lookup(play, run) 失败")
	}
	assertFlagContract(t, pbRun, "prompt-privilege-password", cliflag.FlagBool, false, cliflag.FlagRoleNone)
	for _, f := range cliflag.EffectiveFlags(pbRun) {
		if f.ID == "sudo" || f.ID == "sftp-server" {
			t.Fatalf("R-M4: playbook 严禁引入宽提权标志 %q", f.ID)
		}
	}

	docYes := assertFlagContract(t, clispec.Doctor(), "yes", cliflag.FlagBool, false, cliflag.FlagRoleNone)
	if !slices.Equal(docYes.Shorts, []byte{'y'}) {
		t.Fatalf("doctor -y/--yes 必须合一: %+v", docYes)
	}
}

func assertLookupAndDefensiveCopy(t *testing.T) {
	t.Helper()
	spec3, ok := clispec.LookupColonPath("host:profile:create")
	if !ok || spec3.Name != "add" {
		t.Fatalf("LookupColonPath(host:profile:create) 失配: got=(%q,%v)", spec3.Name, ok)
	}
	if _, ok := clispec.LookupColonPath("hosts:probe"); !ok {
		t.Fatal("LookupColonPath(hosts:probe) 必须命中")
	}
	for _, bad := range []string{"", ":", "hosts:", ":probe", "hosts:unknown", "unknown"} {
		if _, ok := clispec.LookupColonPath(bad); ok {
			t.Fatalf("LookupColonPath(%q) 不得命中", bad)
		}
	}
	if _, ok := clispec.Lookup(); ok {
		t.Fatal("空路径 Lookup 不得命中")
	}
	// 纯函数防篡改：修改返回的副本不得污染后续调用。
	r1 := clispec.Root()
	r1.Name = "mutated"
	r1.Subcommands[0].Name = "mutated"
	r2 := clispec.Root()
	if r2.Name != "xops" || r2.Subcommands[0].Name != "help" {
		t.Fatalf("clispec 必须返回独立纯函数副本: %q / %q", r2.Name, r2.Subcommands[0].Name)
	}
}

func assertFlagContract(
	t *testing.T,
	spec cliflag.CommandSpec,
	id string,
	kind cliflag.FlagKind,
	noValueEq bool,
	role cliflag.FlagRole,
) cliflag.FlagDef {
	t.Helper()
	for _, f := range cliflag.EffectiveFlags(spec) {
		if f.ID == id {
			if f.Kind != kind || f.NoValueEq != noValueEq || f.Role != role {
				t.Fatalf("%s 标志 %q 契约失配: got=%+v want=(kind=%v,noEq=%v,role=%v)",
					spec.Name, id, f, kind, noValueEq, role)
			}
			return f
		}
	}
	t.Fatalf("%s 缺少预期标志 %q", spec.Name, id)
	return cliflag.FlagDef{}
}
