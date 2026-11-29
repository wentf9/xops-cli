package option

import (
	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/option/optval"
)

// 下述常量、类型别名与构造转发函数完整重导出子包 core/domain/option/optval，
// 保持 core/domain/option 既有公开 API 100% 二进制与源码兼容；
// //xops:opaque 与 //xops:failclosed 契约唯一归属 optval 定义处，绝不在别名处重复标注。
const (
	DefaultStreamLocalBindMask uint32 = optval.DefaultStreamLocalBindMask
	TunnelIDAny                uint32 = optval.TunnelIDAny
	DefaultCanonicalizeMaxDots        = optval.DefaultCanonicalizeMaxDots
	MaxCanonicalizeMaxDots            = optval.MaxCanonicalizeMaxDots

	CanonicalizeUnset  = optval.CanonicalizeUnset
	CanonicalizeNo     = optval.CanonicalizeNo
	CanonicalizeYes    = optval.CanonicalizeYes
	CanonicalizeAlways = optval.CanonicalizeAlways

	ForwardAgentUnset      = optval.ForwardAgentUnset
	ForwardAgentDisabled   = optval.ForwardAgentDisabled
	ForwardAgentDefault    = optval.ForwardAgentDefault
	ForwardAgentCustomPath = optval.ForwardAgentCustomPath

	ControlMasterUnset   = optval.ControlMasterUnset
	ControlMasterNo      = optval.ControlMasterNo
	ControlMasterYes     = optval.ControlMasterYes
	ControlMasterAsk     = optval.ControlMasterAsk
	ControlMasterAuto    = optval.ControlMasterAuto
	ControlMasterAutoAsk = optval.ControlMasterAutoAsk

	ControlPathUnset    = optval.ControlPathUnset
	ControlPathDisabled = optval.ControlPathDisabled
	ControlPathTemplate = optval.ControlPathTemplate
	ControlPathLiteral  = optval.ControlPathLiteral

	ControlPersistUnset      = optval.ControlPersistUnset
	ControlPersistNo         = optval.ControlPersistNo
	ControlPersistIndefinite = optval.ControlPersistIndefinite
	ControlPersistTimeout    = optval.ControlPersistTimeout

	IdentityAgentUnset       = optval.IdentityAgentUnset
	IdentityAgentDisabled    = optval.IdentityAgentDisabled
	IdentityAgentSSHAuthSock = optval.IdentityAgentSSHAuthSock
	IdentityAgentEnvVar      = optval.IdentityAgentEnvVar
	IdentityAgentPath        = optval.IdentityAgentPath

	EscapeCharUnset    = optval.EscapeCharUnset
	EscapeCharDisabled = optval.EscapeCharDisabled
	EscapeCharByte     = optval.EscapeCharByte

	RemoteCommandUnset    = optval.RemoteCommandUnset
	RemoteCommandDisabled = optval.RemoteCommandDisabled
	RemoteCommandSet      = optval.RemoteCommandSet
)

// 转发、多路复用与认证/会话不可变领域值对象公开类型别名（与 optval 同一类型）。
type (
	ForwardEndpoint     = optval.ForwardEndpoint
	ForwardSpec         = optval.ForwardSpec
	ForwardList         = optval.ForwardList
	DynamicForwardList  = optval.DynamicForwardList
	StreamLocalBindMask = optval.StreamLocalBindMask
	TunnelDeviceSpec    = optval.TunnelDeviceSpec

	ControlMasterMode  = optval.ControlMasterMode
	ControlPathKind    = optval.ControlPathKind
	ControlPersistKind = optval.ControlPersistKind
	ControlPathSpec    = optval.ControlPathSpec
	ControlPersistSpec = optval.ControlPersistSpec
	ControlPolicy      = optval.ControlPolicy

	IdentityAgentKind = optval.IdentityAgentKind
	EscapeCharKind    = optval.EscapeCharKind
	RemoteCommandKind = optval.RemoteCommandKind
	IdentityAgentSpec = optval.IdentityAgentSpec
	PreferredAuthList = optval.PreferredAuthList
	EscapeCharSpec    = optval.EscapeCharSpec
	RemoteCommandSpec = optval.RemoteCommandSpec
	EnvFilter         = optval.EnvFilter
	EnvAssignment     = optval.EnvAssignment
	EnvSet            = optval.EnvSet

	CanonicalizeMode            = optval.CanonicalizeMode
	CanonicalDomains            = optval.CanonicalDomains
	CNAMEPermittedRule          = optval.CNAMEPermittedRule
	CanonicalizePermittedCNAMEs = optval.CanonicalizePermittedCNAMEs
	ForwardAgentKind            = optval.ForwardAgentKind
	ForwardAgentSpec            = optval.ForwardAgentSpec
	TokenContext                = optval.TokenContext
	CommandTemplate             = optval.CommandTemplate
)

// 转发相关构造与幺半群折叠薄转发函数。
func ParseDynamicForward(raw string) (ForwardEndpoint, error) { return optval.ParseDynamicForward(raw) }
func ParseLocalForward(s string) (ForwardSpec, error)         { return optval.ParseLocalForward(s) }
func ParseRemoteForward(s string) (ForwardSpec, error)        { return optval.ParseRemoteForward(s) }
func UnsetForwardList() ForwardList                           { return optval.UnsetForwardList() }
func NewForwardList(specs ...ForwardSpec) (ForwardList, error) {
	return optval.NewForwardList(specs...)
}
func ParseLocalForwardList(raws []string) (ForwardList, error) {
	return optval.ParseLocalForwardList(raws)
}
func ParseRemoteForwardList(raws []string) (ForwardList, error) {
	return optval.ParseRemoteForwardList(raws)
}
func FoldForwardLists(ls ...ForwardList) ForwardList { return optval.FoldForwardLists(ls...) }
func UnsetDynamicForwardList() DynamicForwardList    { return optval.UnsetDynamicForwardList() }
func NewDynamicForwardList(eps ...ForwardEndpoint) (DynamicForwardList, error) {
	return optval.NewDynamicForwardList(eps...)
}
func ParseDynamicForwardList(raws []string) (DynamicForwardList, error) {
	return optval.ParseDynamicForwardList(raws)
}
func FoldDynamicForwardLists(ls ...DynamicForwardList) DynamicForwardList {
	return optval.FoldDynamicForwardLists(ls...)
}
func NewStreamLocalBindMask(mask uint32) (StreamLocalBindMask, error) {
	return optval.NewStreamLocalBindMask(mask)
}
func ParseStreamLocalBindMask(raw string) (StreamLocalBindMask, error) {
	return optval.ParseStreamLocalBindMask(raw)
}
func DefaultTunnelDeviceSpec() TunnelDeviceSpec { return optval.DefaultTunnelDeviceSpec() }
func NewTunnelDeviceSpec(localUnit, remoteUnit uint32) (TunnelDeviceSpec, error) {
	return optval.NewTunnelDeviceSpec(localUnit, remoteUnit)
}
func ParseTunnelDevice(raw string) (TunnelDeviceSpec, error) { return optval.ParseTunnelDevice(raw) }

// 多路复用策略构造与幺半群折叠薄转发函数。
func ParseControlMasterMode(raw string) (ControlMasterMode, error) {
	return optval.ParseControlMasterMode(raw)
}
func UnsetControlPath() ControlPathSpec                  { return optval.UnsetControlPath() }
func DisabledControlPath() ControlPathSpec               { return optval.DisabledControlPath() }
func ParseControlPath(s string) (ControlPathSpec, error) { return optval.ParseControlPath(s) }
func NewLiteralControlPath(s string) (ControlPathSpec, error) {
	return optval.NewLiteralControlPath(s)
}
func UnsetControlPersist() ControlPersistSpec      { return optval.UnsetControlPersist() }
func DisabledControlPersist() ControlPersistSpec   { return optval.DisabledControlPersist() }
func IndefiniteControlPersist() ControlPersistSpec { return optval.IndefiniteControlPersist() }
func TimeoutControlPersist(d algebraic.Duration) (ControlPersistSpec, error) {
	return optval.TimeoutControlPersist(d)
}
func ParseControlPersist(raw string) (ControlPersistSpec, error) {
	return optval.ParseControlPersist(raw)
}
func UnsetControlPolicy() ControlPolicy { return optval.UnsetControlPolicy() }
func FoldControlPolicies(ls ...ControlPolicy) ControlPolicy {
	return optval.FoldControlPolicies(ls...)
}

// 认证与会话值对象构造与幺半群折叠薄转发函数。
func DisabledIdentityAgent() IdentityAgentSpec    { return optval.DisabledIdentityAgent() }
func SSHAuthSockIdentityAgent() IdentityAgentSpec { return optval.SSHAuthSockIdentityAgent() }
func ParseIdentityAgent(raw string) (IdentityAgentSpec, error) {
	return optval.ParseIdentityAgent(raw)
}
func ParsePreferredAuthentications(raw string) (PreferredAuthList, error) {
	return optval.ParsePreferredAuthentications(raw)
}
func NewPreferredAuthentications(methods ...string) (PreferredAuthList, error) {
	return optval.NewPreferredAuthentications(methods...)
}
func DefaultEscapeCharSpec() EscapeCharSpec              { return optval.DefaultEscapeCharSpec() }
func DisabledEscapeCharSpec() EscapeCharSpec             { return optval.DisabledEscapeCharSpec() }
func ParseEscapeChar(raw string) (EscapeCharSpec, error) { return optval.ParseEscapeChar(raw) }
func DisabledRemoteCommand() RemoteCommandSpec           { return optval.DisabledRemoteCommand() }
func ParseRemoteCommand(raw string) (RemoteCommandSpec, error) {
	return optval.ParseRemoteCommand(raw)
}
func UnsetEnvFilter() EnvFilter                          { return optval.UnsetEnvFilter() }
func ParseEnvFilter(raw string) (EnvFilter, error)       { return optval.ParseEnvFilter(raw) }
func ParseEnvFilterTokens(t []string) (EnvFilter, error) { return optval.ParseEnvFilterTokens(t) }
func FoldEnvFilters(ls ...EnvFilter) EnvFilter           { return optval.FoldEnvFilters(ls...) }
func NewEnvAssignment(name, value string) (EnvAssignment, error) {
	return optval.NewEnvAssignment(name, value)
}
func UnsetEnvSet() EnvSet { return optval.UnsetEnvSet() }
func NewEnvSet(items ...EnvAssignment) (EnvSet, error) {
	return optval.NewEnvSet(items...)
}
func ParseEnvSet(raw string) (EnvSet, error)            { return optval.ParseEnvSet(raw) }
func ParseEnvSetTokens(tokens []string) (EnvSet, error) { return optval.ParseEnvSetTokens(tokens) }
func FoldEnvSets(layers ...EnvSet) EnvSet               { return optval.FoldEnvSets(layers...) }

// 主机规范化与四态 ForwardAgent 领域值对象薄转发函数。
func ParseCanonicalizeMode(s string) (CanonicalizeMode, error) {
	return optval.ParseCanonicalizeMode(s)
}
func UnsetCanonicalDomains() CanonicalDomains    { return optval.UnsetCanonicalDomains() }
func DisabledCanonicalDomains() CanonicalDomains { return optval.DisabledCanonicalDomains() }
func NewCanonicalDomains(d ...string) (CanonicalDomains, error) {
	return optval.NewCanonicalDomains(d...)
}
func ParseCanonicalDomains(t []string) (CanonicalDomains, error) {
	return optval.ParseCanonicalDomains(t)
}
func FoldCanonicalDomains(ls ...CanonicalDomains) CanonicalDomains {
	return optval.FoldCanonicalDomains(ls...)
}
func ParseCNAMEPermittedRule(s string) (CNAMEPermittedRule, error) {
	return optval.ParseCNAMEPermittedRule(s)
}
func NewCNAMEPermittedRule(s, t []string) (CNAMEPermittedRule, error) {
	return optval.NewCNAMEPermittedRule(s, t)
}
func UnsetCanonicalizePermittedCNAMEs() CanonicalizePermittedCNAMEs {
	return optval.UnsetCanonicalizePermittedCNAMEs()
}
func DisabledCanonicalizePermittedCNAMEs() CanonicalizePermittedCNAMEs {
	return optval.DisabledCanonicalizePermittedCNAMEs()
}
func NewCanonicalizePermittedCNAMEs(r ...CNAMEPermittedRule) (CanonicalizePermittedCNAMEs, error) {
	return optval.NewCanonicalizePermittedCNAMEs(r...)
}
func ParseCanonicalizePermittedCNAMEs(t []string) (CanonicalizePermittedCNAMEs, error) {
	return optval.ParseCanonicalizePermittedCNAMEs(t)
}
func FoldCanonicalizePermittedCNAMEs(ls ...CanonicalizePermittedCNAMEs) CanonicalizePermittedCNAMEs {
	return optval.FoldCanonicalizePermittedCNAMEs(ls...)
}
func UnsetForwardAgent() ForwardAgentSpec                  { return optval.UnsetForwardAgent() }
func DisabledForwardAgent() ForwardAgentSpec               { return optval.DisabledForwardAgent() }
func DefaultForwardAgent() ForwardAgentSpec                { return optval.DefaultForwardAgent() }
func ParseForwardAgent(s string) (ForwardAgentSpec, error) { return optval.ParseForwardAgent(s) }
