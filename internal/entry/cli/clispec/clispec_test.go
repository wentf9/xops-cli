package clispec_test

import (
	"slices"
	"testing"

	"github.com/wentf9/xops-cli/internal/cliflag"
	"github.com/wentf9/xops-cli/internal/entry/cli/clispec"
)

func TestAllSpecsPassValidateSpecAndInvariants(t *testing.T) {
	entries := []cliflag.CommandSpec{
		clispec.Root(),
		clispec.RootPrefix(),
		clispec.Help(),
		clispec.Version(),
		clispec.Upgrade(),
		clispec.Init(),
		clispec.SSH(),
		clispec.Exec(),
		clispec.Tunnel(),
		clispec.Mux(),
		clispec.SCP(),
		clispec.SFTP(),
		clispec.Hosts(),
		clispec.HostsNode(),
		clispec.HostsHost(),
		clispec.HostsIdentity(),
		clispec.HostsProfile(),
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
	if len(spec.Subcommands) > 0 && spec.CommonFlags != cliflag.CommonFlagsFull {
		t.Fatalf("R-M10: 父节点 %s 必须显式声明 CommonFlags: CommonFlagsFull", spec.Name)
	}
	if isOptionalChild {
		if spec.CommonFlags != cliflag.CommonFlagsNone || len(spec.Subcommands) > 0 || spec.OptionalSubcommand {
			t.Fatalf("R-M11: OptionalSubcommand 子节点 %s 不得重复 Common 或嵌套子树", spec.Name)
		}
	} else if spec.CommonFlags == cliflag.CommonFlagsNone {
		t.Fatalf("R-M10: 非 OptionalSubcommand 节点 %s 必须显式声明 CommonFlagsFull 或 CommonFlagsHelpOnly", spec.Name)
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
	if len(root.Subcommands) != 18 {
		t.Fatalf("顶层规范命令数期望 18，实际=%d", len(root.Subcommands))
	}
	assertWordMap(t, root, map[string]string{
		"help": "help", "version": "version",
		"upgrade": "upgrade", "self-update": "upgrade",
		"init": "init",
		"ssh":  "ssh", "exec": "exec",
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
	assertWordMap(t, clispec.Config(), map[string]string{"init": "init", "formats": "formats", "schema": "schema", "import": "import"})
	assertWordMap(t, clispec.Playbook(), map[string]string{"init": "init", "schema": "schema", "validate": "validate", "run": "run"})
	assertWordMap(t, clispec.Audit(), map[string]string{
		"reconcile": "reconcile", "list": "list", "tail": "tail", "inspect": "inspect",
	})
	assertWordMap(t, clispec.MCP(), map[string]string{"serve": "serve"})
}

func assertHostsAndVaultClosures(t *testing.T) {
	t.Helper()
	assertWordMap(t, clispec.Hosts(), map[string]string{
		"list": "list", "ls": "list", "get": "get", "show": "get",
		"add": "add", "resolve": "resolve", "probe": "probe",
		"validate-dag": "validate-dag", "check-secret-refs": "check-secret-refs",
		"default-identity": "default-identity",
		"node":             "node", "nodes": "node",
		"host": "host", "hosts": "host",
		"identity": "identity", "identities": "identity",
		"profile": "profile", "profiles": "profile",
	})
	assertWordMap(t, clispec.HostsNode(), map[string]string{
		"list": "list", "ls": "list", "get": "get", "show": "get",
		"add": "add", "create": "add", "update": "update", "rename": "rename",
		"delete": "delete", "rm": "delete",
	})
	crudMap := map[string]string{
		"list": "list", "ls": "list", "get": "get", "show": "get",
		"add": "add", "create": "add", "update": "update",
		"delete": "delete", "rm": "delete",
	}
	assertWordMap(t, clispec.HostsHost(), crudMap)
	assertWordMap(t, clispec.HostsIdentity(), crudMap)
	assertWordMap(t, clispec.HostsProfile(), map[string]string{
		"list": "list", "ls": "list", "get": "get", "show": "get",
		"add": "add", "create": "add", "update": "update",
		"delete": "delete", "rm": "delete",
		"attach": "attach", "detach": "detach",
	})
	assertWordMap(t, clispec.Vault(), map[string]string{
		"status": "status", "init": "init", "unlock": "unlock", "lock": "lock",
		"doctor": "doctor", "refs": "refs", "delete": "delete", "rm": "delete",
		"gc": "gc", "enroll-key": "enroll-key", "enroll-password": "enroll-password",
		"set-node-privilege": "set-node-privilege", "rotate": "rotate", "migrate": "migrate",
		"inspect": "inspect", "rewrap": "rewrap", "reencrypt": "reencrypt",
		"clone": "clone", "restore": "restore", "prune": "prune",
		"enroll-totp": "enroll-totp", "enroll-challenge": "enroll-challenge",
	})
}

func assertWordMap(t *testing.T, parent cliflag.CommandSpec, expected map[string]string) {
	t.Helper()
	for word, wantCanon := range expected {
		sub, ok := cliflag.FindSubcommand(parent, word)
		if !ok || sub.Name != wantCanon {
			t.Fatalf("%s 查找子命令 %q: got=(%q,%v), want=%q", parent.Name, word, sub.Name, ok, wantCanon)
		}
	}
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
			parseArgs: []string{"--transport", "stdio", "--policy", "strict_agent", "--unlock-vault", "--unlock-store", "offline", "--unlock-passphrase-env", "XOPS_PASS", "--json"},
			wantIDs:   []string{"transport", "policy", "unlock-vault", "unlock-store", "unlock-passphrase-env", "json"},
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
	if spec.CommonFlags != cliflag.CommonFlagsFull || spec.OptionalSubcommand || spec.DisableHelpShort != wantNoShort {
		t.Fatalf("物化规格开关失配 %s: commonFlags=%v optSub=%v disableHelp=%v",
			colonPath, spec.CommonFlags, spec.OptionalSubcommand, spec.DisableHelpShort)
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
	if rp.StopPolicy != cliflag.StopAtFirstPositional || !rp.DisableHelpShort || !rp.StopOnUnknownFlag || rp.CommonFlags != cliflag.CommonFlagsFull {
		t.Fatalf("RootPrefix 契约失配: %+v", rp)
	}
	hp := clispec.Help()
	if hp.CommonFlags != cliflag.CommonFlagsHelpOnly || !hp.DisableHelpShort {
		t.Fatalf("Help 契约失配: %+v", hp)
	}
	vp := clispec.Version()
	if vp.CommonFlags != cliflag.CommonFlagsHelpOnly || vp.DisableHelpShort {
		t.Fatalf("Version 契约失配: %+v", vp)
	}
	up := clispec.Upgrade()
	if up.CommonFlags != cliflag.CommonFlagsHelpOnly || up.DisableHelpShort {
		t.Fatalf("Upgrade 契约失配: %+v", up)
	}
	assertFlagContract(t, up, "check", cliflag.FlagBool, false, cliflag.FlagRoleNone)
	assertFlagContract(t, up, "version", cliflag.FlagValue, false, cliflag.FlagRoleNone)
	assertFlagContract(t, up, "repo", cliflag.FlagValue, false, cliflag.FlagRoleNone)
	assertFlagContract(t, up, "force", cliflag.FlagBool, false, cliflag.FlagRoleNone)
	for _, f := range cliflag.EffectiveFlags(up) {
		if f.ID == "with-migrate" {
			t.Fatalf("upgrade 严禁注册 --with-migrate 标志: %+v", f)
		}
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
	fx11Def := assertFlagContract(t, sshSpec, "forward-x11", cliflag.FlagBool, false, cliflag.FlagRoleNone)
	if !slices.Equal(fx11Def.Shorts, []byte{'X'}) {
		t.Fatalf("ssh forward-x11 必须绑定短标 'X': %+v", fx11Def)
	}
	fx11TrDef := assertFlagContract(t, sshSpec, "forward-x11-trusted", cliflag.FlagBool, false, cliflag.FlagRoleNone)
	if !slices.Equal(fx11TrDef.Shorts, []byte{'Y'}) {
		t.Fatalf("ssh forward-x11-trusted 必须绑定短标 'Y': %+v", fx11TrDef)
	}
	noFX11Def := assertFlagContract(t, sshSpec, "no-forward-x11", cliflag.FlagBool, false, cliflag.FlagRoleNone)
	if !slices.Equal(noFX11Def.Shorts, []byte{'x'}) {
		t.Fatalf("ssh no-forward-x11 必须绑定短标 'x': %+v", noFX11Def)
	}
	for _, other := range []cliflag.CommandSpec{clispec.Exec(), clispec.Tunnel(), clispec.Mux(), clispec.SCP(), clispec.SFTP()} {
		for _, f := range cliflag.EffectiveFlags(other) {
			if f.ID == "forward-x11" || f.ID == "forward-x11-trusted" || f.ID == "no-forward-x11" ||
				slices.Contains(f.Shorts, 'X') || slices.Contains(f.Shorts, 'Y') || slices.Contains(f.Shorts, 'x') {
				t.Fatalf("%s 不得注册 -X/-Y/-x X11 专用短标志: %+v", other.Name, f)
			}
		}
	}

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
	scpForceDef := assertFlagContract(t, scpSpec, "force", cliflag.FlagBool, false, cliflag.FlagRoleNone)
	if !slices.Equal(scpForceDef.Shorts, []byte{'f'}) {
		t.Fatalf("scp -f/--force 必须绑定短标 'f': %+v", scpForceDef)
	}
	scpNoClobberDef := assertFlagContract(t, scpSpec, "no-clobber", cliflag.FlagBool, false, cliflag.FlagRoleNone)
	if !slices.Equal(scpNoClobberDef.Shorts, []byte{'n'}) {
		t.Fatalf("scp -n/--no-clobber 必须绑定短标 'n': %+v", scpNoClobberDef)
	}

	sftpSpec := clispec.SFTP()
	forceDef := assertFlagContract(t, sftpSpec, "force", cliflag.FlagBool, false, cliflag.FlagRoleNone)
	if !slices.Equal(forceDef.Shorts, []byte{'f'}) {
		t.Fatalf("sftp -f/--force 必须绑定短标 'f': %+v", forceDef)
	}
	noClobberDef := assertFlagContract(t, sftpSpec, "no-clobber", cliflag.FlagBool, false, cliflag.FlagRoleNone)
	if !slices.Equal(noClobberDef.Shorts, []byte{'n'}) {
		t.Fatalf("sftp -n/--no-clobber 必须绑定短标 'n': %+v", noClobberDef)
	}
	sftpPortDef := assertFlagContract(t, sftpSpec, "port", cliflag.FlagValue, false, cliflag.FlagRoleNone)
	if !slices.Equal(sftpPortDef.Shorts, []byte{'P', 'p'}) {
		t.Fatalf("sftp 端口短标必须保持 'P','p': %+v", sftpPortDef)
	}
	for _, f := range cliflag.EffectiveFlags(sftpSpec) {
		if f.ID == "task" || f.ID == "thread" || slices.Contains(f.Aliases, "task") || slices.Contains(f.Aliases, "thread") {
			t.Fatalf("sftp 严禁引入冗余 --task/--thread 别名: %+v", f)
		}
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

	addNodeSpec, ok := clispec.Lookup("hosts", "node", "add")
	if !ok {
		t.Fatal("Lookup(hosts, node, add) 失败")
	}
	assertFlagContract(t, addNodeSpec, "privilege", cliflag.FlagValue, false, cliflag.FlagRoleNone)
	updateNodeSpec, ok := clispec.Lookup("hosts", "nodes", "update")
	if !ok {
		t.Fatal("Lookup(hosts, nodes, update) 失败")
	}
	assertFlagContract(t, updateNodeSpec, "privilege", cliflag.FlagValue, false, cliflag.FlagRoleNone)
	listSpec, ok := clispec.Lookup("hosts", "list")
	if !ok {
		t.Fatal("Lookup(hosts, list) 失败")
	}
	assertFlagContract(t, listSpec, "wide", cliflag.FlagBool, false, cliflag.FlagRoleNone)

	resolveSpec, ok := clispec.Lookup("hosts", "resolve")
	if !ok {
		t.Fatal("Lookup(hosts, resolve) 失败")
	}
	assertFlagContract(t, resolveSpec, "jump", cliflag.FlagValue, false, cliflag.FlagRoleNone)

	pbRun, ok := clispec.Lookup("play", "run")
	if !ok {
		t.Fatal("Lookup(play, run) 失败")
	}
	assertFlagContract(t, pbRun, "priv", cliflag.FlagBool, false, cliflag.FlagRoleNone)
	assertFlagContract(t, pbRun, "sudo", cliflag.FlagBool, false, cliflag.FlagRoleNone)
	assertFlagContract(t, pbRun, "su", cliflag.FlagBool, false, cliflag.FlagRoleNone)
	assertFlagContract(t, pbRun, "doas", cliflag.FlagBool, false, cliflag.FlagRoleNone)
	assertFlagContract(t, pbRun, "prompt-password", cliflag.FlagBool, false, cliflag.FlagRoleNone)
	assertFlagContract(t, pbRun, "local-root", cliflag.FlagValue, false, cliflag.FlagRoleNone)
	for _, f := range cliflag.EffectiveFlags(pbRun) {
		if f.ID == "sftp-server" {
			t.Fatalf("R-M4: playbook 严禁引入传输专用标志 %q", f.ID)
		}
	}

	docYes := assertFlagContract(t, clispec.Doctor(), "yes", cliflag.FlagBool, false, cliflag.FlagRoleNone)
	if !slices.Equal(docYes.Shorts, []byte{'y'}) {
		t.Fatalf("doctor -y/--yes 必须合一: %+v", docYes)
	}

	migrateSpec, ok := clispec.Lookup("creds", "migrate")
	if !ok {
		t.Fatal("Lookup(creds, migrate) 失败")
	}
	assertFlagContract(t, migrateSpec, "from", cliflag.FlagValue, false, cliflag.FlagRoleNone)
	assertFlagContract(t, migrateSpec, "to", cliflag.FlagValue, false, cliflag.FlagRoleNone)
	assertFlagContract(t, migrateSpec, "delete-source", cliflag.FlagBool, false, cliflag.FlagRoleNone)
	assertFlagContract(t, migrateSpec, "set-default", cliflag.FlagBool, false, cliflag.FlagRoleNone)
	assertFlagContract(t, migrateSpec, "dry-run", cliflag.FlagBool, false, cliflag.FlagRoleNone)
	assertFlagContract(t, migrateSpec, "expected-revision", cliflag.FlagValue, false, cliflag.FlagRoleNone)

	cfgInitSpec, ok := clispec.Lookup("config", "init")
	if !ok {
		t.Fatal("Lookup(config, init) 失败")
	}
	for _, spec := range []cliflag.CommandSpec{clispec.Init(), cfgInitSpec} {
		assertFlagContract(t, spec, "force", cliflag.FlagBool, false, cliflag.FlagRoleNone)
		assertFlagContract(t, spec, "store", cliflag.FlagValue, false, cliflag.FlagRoleNone)
		assertFlagContract(t, spec, "unlock", cliflag.FlagValue, false, cliflag.FlagRoleNone)
		assertFlagContract(t, spec, "key-file", cliflag.FlagValue, false, cliflag.FlagRoleNone)
	}

	mcpServeSpec, ok := clispec.Lookup("mcp", "serve")
	if !ok {
		t.Fatal("Lookup(mcp, serve) 失败")
	}
	for _, spec := range []cliflag.CommandSpec{clispec.MCP(), mcpServeSpec} {
		assertFlagContract(t, spec, "unlock-vault", cliflag.FlagBool, false, cliflag.FlagRoleNone)
		assertFlagContract(t, spec, "unlock-store", cliflag.FlagValue, false, cliflag.FlagRoleNone)
		assertFlagContract(t, spec, "unlock-passphrase-stdin", cliflag.FlagBool, false, cliflag.FlagRoleNone)
		assertFlagContract(t, spec, "unlock-passphrase-env", cliflag.FlagValue, false, cliflag.FlagRoleNone)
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
