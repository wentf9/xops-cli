package toolutil

import (
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/domain/fsm"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime/protocol"
	ucobs "github.com/wentf9/xops-cli/core/internal/usecase/observability"
	uctrans "github.com/wentf9/xops-cli/core/internal/usecase/transfer"
	"github.com/wentf9/xops-cli/core/ports"
)

// CommandPlanInput 描述编译 MCP 远端单命令计划所需的无状态参数。
type CommandPlanInput struct {
	Command        string
	WorkDir        string
	Env            map[string]string
	Timeout        algebraic.Option[algebraic.Duration]
	MaxOutputBytes uint64
	PTY            bool
}

// CompileCommandPlan 校验并编译 MCP terminal_exec 工具的不可变 CommandPlan。
func CompileCommandPlan(in CommandPlanInput) (execution.CommandPlan, error) {
	if strings.TrimSpace(in.Command) == "" {
		return ZeroVal[execution.CommandPlan](), domi18n.EF(protocol.ErrInvalidParams, domi18n.KeyCommonFieldEmpty, domi18n.Str("field", "command"))
	}
	var wdOpt algebraic.Option[pathalg.RemotePath]
	if in.WorkDir != "" {
		wd, err := ParseRemotePathParam("work_dir", in.WorkDir)
		if err != nil {
			return ZeroVal[execution.CommandPlan](), err
		}
		wdOpt = algebraic.Some(wd)
	}
	var maxOutOpt algebraic.Option[uint64]
	if in.MaxOutputBytes > 0 {
		maxOutOpt = algebraic.Some(in.MaxOutputBytes)
	}
	cp, err := execution.NewCommandPlan(execution.CommandPlanSpec{
		Kind:           execution.PlanKindCommand,
		Profile:        execution.DefaultServerLaunchProfile(),
		Command:        in.Command,
		WorkDir:        wdOpt,
		Env:            in.Env,
		Timeout:        in.Timeout,
		MaxOutputBytes: maxOutOpt,
		PTY:            in.PTY,
	})
	if err != nil {
		return ZeroVal[execution.CommandPlan](), domi18n.WrapSentinel(protocol.ErrInvalidParams, err)
	}
	return cp, nil
}

// PrivilegeInput 描述编译 MCP 提权执行请求所需的无状态参数与节点持久化回退元数据。
type PrivilegeInput struct {
	Command                  CommandPlanInput
	PrivilegeMethod          algebraic.Option[string]
	TargetUser               string
	NonInteractive           algebraic.Option[bool]
	PasswordRef              string
	NodePrivilege            algebraic.Option[inventory.PrivilegePolicy]
	NodePrivilegePasswordRef algebraic.Option[secret.Ref]
}

// CompiledPrivilegeSpec 封装 MCP exec_privileged 编译后的规范提权参数：
// 显式具体提权方式（sudo/su/doas）填充 Privilege，节点策略回退或 method=auto 填充 Policy + Command（两者互斥）。
type CompiledPrivilegeSpec struct {
	Privilege   ports.PrivilegeRequest
	Policy      algebraic.Option[inventory.PrivilegePolicy]
	Command     algebraic.Option[execution.CommandPlan]
	TargetUser  algebraic.Option[option.Username]
	Timeout     algebraic.Option[algebraic.Duration]
	PasswordRef algebraic.Option[secret.Ref]
}

// BuildPrivilegeReq 解析提权方式（支持显式 sudo/su/doas/auto 与节点持久化 PrivilegePolicy 回退）、
// 目标用户、可选凭据引用（支持节点 PrivilegePasswordRef 回退）与命令计划，返回规范 CompiledPrivilegeSpec。
func BuildPrivilegeReq(in PrivilegeInput) (CompiledPrivilegeSpec, error) {
	cp, err := CompileCommandPlan(in.Command)
	if err != nil {
		return CompiledPrivilegeSpec{}, err
	}
	targetUser, err := parseOptionalTargetUser(in.TargetUser)
	if err != nil {
		return CompiledPrivilegeSpec{}, err
	}
	pwRef, err := resolvePrivilegePasswordRef(in.PasswordRef, in.NodePrivilegePasswordRef)
	if err != nil {
		return CompiledPrivilegeSpec{}, err
	}
	rawMethod, hasMethod := in.PrivilegeMethod.Get()
	if !hasMethod {
		return compileInheritedPrivilegePolicy(cp, targetUser, in.Command.Timeout, pwRef, in.NonInteractive, in.NodePrivilege)
	}
	if rawMethod == "auto" {
		return compileAutoPrivilegePolicy(cp, targetUser, in.Command.Timeout, pwRef, in.NonInteractive, in.NodePrivilege)
	}
	return compileConcretePrivilegeSpec(rawMethod, cp, targetUser, in.Command.Timeout, pwRef, in.NonInteractive)
}

func parseOptionalTargetUser(raw string) (algebraic.Option[option.Username], error) {
	if raw == "" {
		return algebraic.None[option.Username](), nil
	}
	u, err := option.ParseUsername(raw)
	if err != nil {
		return algebraic.None[option.Username](), domi18n.WrapS(protocol.ErrInvalidParams, err, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "target_user"))
	}
	return algebraic.Some(u), nil
}

func resolvePrivilegePasswordRef(explicit string, nodeFallback algebraic.Option[secret.Ref]) (algebraic.Option[secret.Ref], error) {
	var reqRef algebraic.Option[secret.Ref]
	if explicit != "" {
		ref, err := secret.ParseRef(explicit)
		if err != nil {
			return algebraic.None[secret.Ref](), domi18n.WrapS(protocol.ErrInvalidParams, err, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "password_ref"))
		}
		reqRef = algebraic.Some(ref)
	}
	return ports.ResolveEffectivePrivilegePasswordRef(reqRef, ports.PrivilegePromptDeny, nodeFallback), nil
}

func compileInheritedPrivilegePolicy(
	cp execution.CommandPlan,
	targetUser algebraic.Option[option.Username],
	timeout algebraic.Option[algebraic.Duration],
	pwRef algebraic.Option[secret.Ref],
	nonInteractiveOpt algebraic.Option[bool],
	nodePrivOpt algebraic.Option[inventory.PrivilegePolicy],
) (CompiledPrivilegeSpec, error) {
	nodePol, hasNodePol := nodePrivOpt.Get()
	if !hasNodePol || !nodePol.IsValid() {
		return CompiledPrivilegeSpec{}, domi18n.EF(protocol.ErrInvalidParams, domi18n.KeyCommonFieldRequired, domi18n.Str("field", "privilege_method"))
	}
	effPol := nodePol
	if nonInt, hasNonInt := nonInteractiveOpt.Get(); hasNonInt && nonInt != nodePol.NonInteractive() {
		var err error
		effPol, err = inventory.NewPrivilegePolicy(inventory.PrivilegePolicySpec{
			Method: nodePol.Method(), NonInteractive: nonInt, PromptPattern: nodePol.PromptPattern(),
		})
		if err != nil {
			return CompiledPrivilegeSpec{}, domi18n.WrapSentinel(protocol.ErrInvalidParams, err)
		}
	}
	return CompiledPrivilegeSpec{
		Policy: algebraic.Some(effPol), Command: algebraic.Some(cp),
		TargetUser: targetUser, Timeout: timeout, PasswordRef: pwRef,
	}, nil
}

func compileAutoPrivilegePolicy(
	cp execution.CommandPlan,
	targetUser algebraic.Option[option.Username],
	timeout algebraic.Option[algebraic.Duration],
	pwRef algebraic.Option[secret.Ref],
	nonInteractiveOpt algebraic.Option[bool],
	nodePrivOpt algebraic.Option[inventory.PrivilegePolicy],
) (CompiledPrivilegeSpec, error) {
	nonInteractive := false
	if v, ok := nonInteractiveOpt.Get(); ok {
		nonInteractive = v
	} else if np, ok := nodePrivOpt.Get(); ok && np.IsValid() && np.Method() == inventory.PrivilegePolicyAuto {
		nonInteractive = np.NonInteractive()
	}
	pol, err := inventory.NewPrivilegePolicy(inventory.PrivilegePolicySpec{
		Method: inventory.PrivilegePolicyAuto, NonInteractive: nonInteractive,
	})
	if err != nil {
		return CompiledPrivilegeSpec{}, domi18n.WrapSentinel(protocol.ErrInvalidParams, err)
	}
	return CompiledPrivilegeSpec{
		Policy: algebraic.Some(pol), Command: algebraic.Some(cp),
		TargetUser: targetUser, Timeout: timeout, PasswordRef: pwRef,
	}, nil
}

func compileConcretePrivilegeSpec(
	rawMethod string,
	cp execution.CommandPlan,
	targetUser algebraic.Option[option.Username],
	timeout algebraic.Option[algebraic.Duration],
	pwRef algebraic.Option[secret.Ref],
	nonInteractiveOpt algebraic.Option[bool],
) (CompiledPrivilegeSpec, error) {
	method, err := ports.ParsePrivilegeMethod(rawMethod)
	if err != nil {
		return CompiledPrivilegeSpec{}, domi18n.WrapS(protocol.ErrInvalidParams, err, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "privilege_method"))
	}
	privReq, err := ports.NewPrivilegeRequest(ports.PrivilegeRequestSpec{
		Method: method, Command: cp, TargetUser: targetUser,
		NonInteractive: nonInteractiveOpt.OrElse(false), Timeout: timeout,
	})
	if err != nil {
		return CompiledPrivilegeSpec{}, domi18n.WrapSentinel(protocol.ErrInvalidParams, err)
	}
	return CompiledPrivilegeSpec{Privilege: privReq, PasswordRef: pwRef}, nil
}

// EncodeExecResult 将单命令或提权执行输出编码为规范 MCP CallToolResult。
func EncodeExecResult(nodeID string, out execution.ExecutionOutcome, stdout, stderr *BoundedBuffer) (protocol.CallToolResult, error) {
	return protocol.NewToolSuccessResult(struct {
		NodeID    string      `json:"node_id"`
		Outcome   OutcomeJSON `json:"outcome"`
		Stdout    string      `json:"stdout"`
		Stderr    string      `json:"stderr"`
		Truncated bool        `json:"truncated"`
	}{nodeID, OutcomeJSON{Outcome: out}, stdout.String(), stderr.String(), stdout.Truncated() || stderr.Truncated()})
}

// ForwardSpecInput 描述构造 SSH 端口转发或 TUN 隧道规格的无状态输入参数。
type ForwardSpecInput struct {
	Direction     string
	BindKind      string
	BindAddr      string
	TargetKind    string
	TargetAddr    string
	TUNMode       string
	TUNLocalUnit  algebraic.Option[uint32]
	TUNRemoteUnit algebraic.Option[uint32]
}

// ParseForwardSpec 解析并校验 -L/-R/-D/StreamLocal/TUN 转发规格。
func ParseForwardSpec(in ForwardSpecInput) (ports.ForwardSpec, error) {
	dir, err := ports.ParseForwardDirection(in.Direction)
	if err != nil {
		return ZeroVal[ports.ForwardSpec](), domi18n.WrapS(protocol.ErrInvalidParams, err, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "direction"))
	}
	if dir == ports.ForwardTUN {
		mode, mErr := ports.ParseTUNMode(in.TUNMode)
		if mErr != nil {
			return ZeroVal[ports.ForwardSpec](), domi18n.WrapS(protocol.ErrInvalidParams, mErr, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "tun_mode"))
		}
		tunSpec, tErr := ports.NewTUNSpec(mode, in.TUNLocalUnit.OrElse(ports.TUNUnitAny), in.TUNRemoteUnit.OrElse(ports.TUNUnitAny))
		if tErr != nil {
			return ZeroVal[ports.ForwardSpec](), domi18n.WrapSentinel(protocol.ErrInvalidParams, tErr)
		}
		return ports.NewForwardTUNSpec(tunSpec)
	}
	bindKind, targetKind, err := parseForwardEndpointKinds(dir, in)
	if err != nil {
		return ZeroVal[ports.ForwardSpec](), err
	}
	spec, err := ports.NewTypedForwardSpec(dir, bindKind, in.BindAddr, targetKind, in.TargetAddr)
	if err != nil {
		return ZeroVal[ports.ForwardSpec](), domi18n.WrapSentinel(protocol.ErrInvalidParams, err)
	}
	return spec, nil
}

func parseForwardEndpointKinds(dir ports.ForwardDirection, in ForwardSpecInput) (ports.ForwardEndpointKind, ports.ForwardEndpointKind, error) {
	bindKind := ports.ForwardEndpointTCP
	if in.BindKind != "" {
		k, err := ports.ParseForwardEndpointKind(in.BindKind)
		if err != nil {
			return ports.ForwardEndpointInvalid, ports.ForwardEndpointInvalid, domi18n.WrapS(protocol.ErrInvalidParams, err, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "bind_kind"))
		}
		bindKind = k
	}
	if dir == ports.ForwardDynamic || (dir == ports.ForwardRemote && in.TargetKind == "" && strings.TrimSpace(in.TargetAddr) == "") {
		return bindKind, ports.ForwardEndpointInvalid, nil
	}
	targetKind := ports.ForwardEndpointTCP
	if in.TargetKind != "" {
		k, err := ports.ParseForwardEndpointKind(in.TargetKind)
		if err != nil {
			return ports.ForwardEndpointInvalid, ports.ForwardEndpointInvalid, domi18n.WrapS(protocol.ErrInvalidParams, err, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "target_kind"))
		}
		targetKind = k
	}
	return bindKind, targetKind, nil
}

// ParseControlMasterOptions 将隧道工具的 ControlPath/ControlMaster/ControlPersist 入参编译为 OptionLayer。
func ParseControlMasterOptions(socketPath, controlMaster, controlPersist string) (option.OptionLayer, error) {
	var directives []string
	if socketPath != "" {
		directives = append(directives, "ControlPath="+socketPath)
	}
	if controlMaster != "" {
		directives = append(directives, "ControlMaster="+controlMaster)
	}
	if controlPersist != "" {
		directives = append(directives, "ControlPersist="+controlPersist)
	}
	if len(directives) == 0 {
		return option.UnsetOptionLayer(), nil
	}
	cliOpts, err := option.ParseOptionLayer(directives...)
	if err != nil {
		return option.UnsetOptionLayer(), domi18n.WrapS(protocol.ErrInvalidParams, err, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "control_master_options"))
	}
	return cliOpts, nil
}

// ParseOptionalSocketPath 解析可选 ControlMaster 本地套接字路径参数。
func ParseOptionalSocketPath(raw string) (algebraic.Option[pathalg.LocalSourcePath], error) {
	if strings.TrimSpace(raw) == "" {
		return algebraic.None[pathalg.LocalSourcePath](), nil
	}
	sp, err := pathalg.ParseLocalSourcePath(raw)
	if err != nil {
		return algebraic.None[pathalg.LocalSourcePath](), domi18n.WrapS(protocol.ErrInvalidParams, err, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "socket_path"))
	}
	return algebraic.Some(sp), nil
}

// ResolveGUIArtifact 校验 GUI 截图产物相对落盘路径并绑定沙箱根目录（ArtifactRoot 优先，回退 TransferRoot）。
func ResolveGUIArtifact(artifactFile string, artifactRoot, transferRoot algebraic.Option[pathalg.LocalDir]) (algebraic.Option[ucobs.GUIArtifactDest], error) {
	if strings.TrimSpace(artifactFile) == "" {
		return algebraic.None[ucobs.GUIArtifactDest](), nil
	}
	rootDir, okRoot := artifactRoot.Get()
	if !okRoot {
		rootDir, okRoot = transferRoot.Get()
	}
	if !okRoot || !rootDir.IsValid() {
		return algebraic.None[ucobs.GUIArtifactDest](), domi18n.EF(ucobs.ErrScopedFSUnavailable, domi18n.KeyCommonMissingDep, domi18n.Str("component", "ArtifactRoot/TransferRoot"))
	}
	dest, err := pathalg.ParseLocalRootedDest(artifactFile)
	if err != nil {
		return algebraic.None[ucobs.GUIArtifactDest](), domi18n.WrapS(protocol.ErrInvalidParams, err, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "artifact_file"))
	}
	return algebraic.Some(ucobs.GUIArtifactDest{RootDir: rootDir, File: dest}), nil
}

// ParseOptionalScrollDir 解析可选 GUI 滚轮方向。
func ParseOptionalScrollDir(raw string) (ucobs.ScrollDirection, error) {
	if raw == "" {
		return ucobs.ScrollDirectionInvalid, nil
	}
	dir, err := ucobs.ParseScrollDirection(raw)
	if err != nil {
		return ucobs.ScrollDirectionInvalid, domi18n.WrapS(protocol.ErrInvalidParams, err, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "direction"))
	}
	return dir, nil
}

// TransferDestInput 描述编译流式传输目标与会话选项所需的无状态参数。
type TransferDestInput struct {
	Direction      fsm.TransferDirection
	RemotePath     string
	LocalDest      string
	Perm           algebraic.Option[uint32]
	NoClobber      bool
	PreserveTimes  bool
	ExpectedAnchor algebraic.Option[ports.RemoteFileAnchor]
	TransferRoot   algebraic.Option[pathalg.LocalDir]
}

// BuildTransferDestAndOpts 编译上传/下载传输目标与沙箱路径绑定选项（严格限定 TransferRoot，零 OperatorReadFS）。
func BuildTransferDestAndOpts(in TransferDestInput) (fsm.TransferDest, uctrans.TransferSessionOptions, error) {
	zeroDest := ZeroVal[fsm.TransferDest]()
	permOpt, err := ParseOptionalPerm(in.Perm)
	if err != nil {
		return zeroDest, uctrans.TransferSessionOptions{}, err
	}
	rp, err := ParseRemotePathParam("remote_path", in.RemotePath)
	if err != nil {
		return zeroDest, uctrans.TransferSessionOptions{}, err
	}
	opts := uctrans.TransferSessionOptions{
		NoClobber: in.NoClobber, PreserveTimes: in.PreserveTimes, ExpectedAnchor: in.ExpectedAnchor, Perm: permOpt,
	}
	if in.Direction == fsm.TransferDirectionUpload {
		dest, dErr := fsm.NewUploadDest(rp)
		return dest, opts, dErr
	}
	localRoot, okRoot := in.TransferRoot.Get()
	if !okRoot || !localRoot.IsValid() {
		return zeroDest, uctrans.TransferSessionOptions{}, domi18n.EF(uctrans.ErrScopedFSUnavailable, domi18n.KeyCommonMissingDep, domi18n.Str("component", "TransferRoot"))
	}
	localDest, lErr := pathalg.ParseLocalRootedDest(in.LocalDest)
	if lErr != nil {
		return zeroDest, uctrans.TransferSessionOptions{}, domi18n.WrapS(protocol.ErrInvalidParams, lErr, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "local_dest"))
	}
	dest, dErr := fsm.NewDownloadDest(localDest)
	if dErr != nil {
		return zeroDest, uctrans.TransferSessionOptions{}, dErr
	}
	opts.LocalRoot, opts.RemoteSource = algebraic.Some(localRoot), algebraic.Some(rp)
	return dest, opts, nil
}

// EncodeRecoverAllResult 将全量日志恢复结果编码为规范 MCP CallToolResult。
func EncodeRecoverAllResult(res uctrans.RecoverAllResult) (protocol.CallToolResult, error) {
	type entryDTO struct {
		TransferID        security.OperationID  `json:"transfer_id"`
		StateKind         fsm.TransferStateKind `json:"state_kind,omitzero"`
		SelectedGen       uint64                `json:"selected_gen"`
		PrunedGenerations []uint64              `json:"pruned_generations,omitzero"`
		UncertainCommit   bool                  `json:"uncertain_commit,omitzero"`
		Error             string                `json:"error,omitzero"`
	}
	items := make([]entryDTO, 0, len(res.Entries))
	for _, e := range res.Entries {
		item := entryDTO{
			TransferID: e.TransferID, SelectedGen: e.Result.SelectedGen,
			PrunedGenerations: e.Result.PrunedGenerations, UncertainCommit: e.Result.UncertainCommit,
		}
		if e.Result.State != nil && e.Result.State.IsValid() {
			item.StateKind = e.Result.State.Kind()
		}
		if e.Err != nil {
			item.Error = security.SanitizePromptText(e.Err.Error())
		}
		items = append(items, item)
	}
	return protocol.NewToolSuccessResult(struct {
		Entries []entryDTO `json:"entries"`
	}{items})
}

// TransferRecoveryDTO 将单条传输恢复结果投影为脱敏 JSON 响应结构。
func TransferRecoveryDTO(res uctrans.TransferRecoveryResult) any {
	kind := fsm.TransferKindInvalid
	if res.State != nil && res.State.IsValid() {
		kind = res.State.Kind()
	}
	return struct {
		TransferID        security.OperationID  `json:"transfer_id"`
		StateKind         fsm.TransferStateKind `json:"state_kind,omitzero"`
		SelectedGen       uint64                `json:"selected_gen"`
		PrunedGenerations []uint64              `json:"pruned_generations,omitzero"`
		UncertainCommit   bool                  `json:"uncertain_commit,omitzero"`
	}{res.TransferID, kind, res.SelectedGen, res.PrunedGenerations, res.UncertainCommit}
}
