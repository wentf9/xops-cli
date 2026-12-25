package plan

import (
	"bytes"
	"encoding/json/jsontext"
	"fmt"
	"io"
	"slices"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/option"
)

const transportPolicyDomainTag = "xops.plan.transport_policy.v1"

//xops:opaque
//xops:failclosed
//xops:canonicalhash
type TransportPolicySpec struct {
	ciphers                      []string
	macs                         []string
	kexAlgorithms                []string
	hostKeyAlgorithms            []string
	addressFamily                option.AddressFamily
	tcpKeepAlive                 bool
	strictHostKeyChecking        option.StrictHostKeyCheckingMode
	userKnownHostsFiles          option.KnownHostsList
	globalKnownHostsFiles        option.KnownHostsList
	hashKnownHosts               bool
	verifyHostKeyDNS             option.VerifyHostKeyDNSMode
	identityFiles                option.PathList
	certificateFiles             option.PathList
	identityAgent                algebraic.Option[option.IdentityAgentSpec]
	pubkeyAuthentication         bool
	passwordAuthentication       bool
	kbdInteractiveAuthentication bool
	identitiesOnly               bool
	preferredAuthentications     algebraic.Option[option.PreferredAuthList]
	batchMode                    bool
	forwardAgent                 bool
	forwardX11                   bool
	forwardX11Trusted            bool
	connectTimeout               algebraic.Option[algebraic.Duration]
	serverAliveInterval          algebraic.Duration
	serverAliveCountMax          uint32
	proxyRoute                   option.ProxyRoute
	controlPolicy                option.ControlPolicy
	sendEnv                      option.EnvFilter
	permitLocalCommand           bool
	localCommand                 algebraic.Option[option.SanitizedCmd]
	valid                        bool
}

func TransportPolicyFromEffective(ep option.EffectivePolicy) (TransportPolicySpec, error) {
	if !ep.IsValid() {
		return TransportPolicySpec{}, fmt.Errorf("%w: effective_policy is invalid", ErrInvalidTransportPolicy)
	}
	ciphers, macs, kex, hk := ep.Ciphers(), ep.MACs(), ep.KexAlgorithms(), ep.HostKeyAlgorithms()
	if len(ciphers) == 0 || len(macs) == 0 || len(kex) == 0 || len(hk) == 0 {
		return TransportPolicySpec{}, fmt.Errorf("%w: algorithms must not be empty", ErrInvalidTransportPolicy)
	}
	if !ep.AddressFamily().IsSet() || !ep.StrictHostKeyChecking().IsSet() || !ep.VerifyHostKeyDNS().IsSet() {
		return TransportPolicySpec{}, fmt.Errorf("%w: transport_policy is invalid", ErrInvalidTransportPolicy)
	}
	if err := option.ValidateProxyRoute(ep.Proxy()); err != nil {
		return TransportPolicySpec{}, fmt.Errorf("%w: %w", ErrInvalidTransportPolicy, err)
	}
	forwardX11 := ep.ForwardX11()
	forwardX11Trusted := forwardX11 && ep.ForwardX11Trusted()
	return TransportPolicySpec{
		ciphers: ciphers, macs: macs, kexAlgorithms: kex, hostKeyAlgorithms: hk,
		addressFamily:                ep.AddressFamily(),
		tcpKeepAlive:                 ep.TCPKeepAlive(),
		strictHostKeyChecking:        ep.StrictHostKeyChecking(),
		userKnownHostsFiles:          ep.UserKnownHostsFiles(),
		globalKnownHostsFiles:        ep.GlobalKnownHostsFiles(),
		hashKnownHosts:               ep.HashKnownHosts(),
		verifyHostKeyDNS:             ep.VerifyHostKeyDNS(),
		identityFiles:                ep.IdentityFiles(),
		certificateFiles:             ep.CertificateFiles(),
		identityAgent:                ep.IdentityAgent(),
		pubkeyAuthentication:         ep.PubkeyAuthentication(),
		passwordAuthentication:       ep.PasswordAuthentication(),
		kbdInteractiveAuthentication: ep.KbdInteractiveAuthentication(),
		identitiesOnly:               ep.IdentitiesOnly(),
		preferredAuthentications:     ep.PreferredAuthentications(),
		batchMode:                    ep.BatchMode(),
		forwardAgent:                 ep.ForwardAgent(),
		forwardX11:                   forwardX11,
		forwardX11Trusted:            forwardX11Trusted,
		connectTimeout:               ep.ConnectTimeout(),
		serverAliveInterval:          ep.ServerAliveInterval(),
		serverAliveCountMax:          ep.ServerAliveCountMax(),
		proxyRoute:                   ep.Proxy(),
		controlPolicy:                ep.Control(),
		sendEnv:                      ep.SendEnv(),
		permitLocalCommand:           ep.PermitLocalCommand(),
		localCommand:                 ep.LocalCommand(),
		valid:                        true,
	}, nil
}

func (t TransportPolicySpec) StripForIntermediateHop() TransportPolicySpec {
	if !t.IsValid() {
		return TransportPolicySpec{}
	}
	out := t.cloneImmutable()
	out.forwardAgent = false
	out.forwardX11 = false
	out.forwardX11Trusted = false
	out.sendEnv = option.UnsetEnvFilter()
	out.permitLocalCommand = false
	out.localCommand = algebraic.None[option.SanitizedCmd]()
	return out
}

func (t TransportPolicySpec) cloneImmutable() TransportPolicySpec {
	out := t
	out.ciphers = slices.Clone(t.ciphers)
	out.macs = slices.Clone(t.macs)
	out.kexAlgorithms = slices.Clone(t.kexAlgorithms)
	out.hostKeyAlgorithms = slices.Clone(t.hostKeyAlgorithms)
	out.proxyRoute = option.ComposeProxyRoute(t.proxyRoute, nil)
	return out
}

func (t TransportPolicySpec) withoutControlPolicy() TransportPolicySpec {
	if !t.IsValid() {
		return TransportPolicySpec{}
	}
	out := t.cloneImmutable()
	out.controlPolicy = option.UnsetControlPolicy().WithMaster(option.ControlMasterNo)
	return out
}

func (t TransportPolicySpec) withoutForwardAgent() TransportPolicySpec {
	if !t.IsValid() {
		return TransportPolicySpec{}
	}
	out := t.cloneImmutable()
	out.forwardAgent = false
	return out
}

func (t TransportPolicySpec) withoutForwardX11() TransportPolicySpec {
	if !t.IsValid() {
		return TransportPolicySpec{}
	}
	out := t.cloneImmutable()
	out.forwardX11 = false
	out.forwardX11Trusted = false
	return out
}

func (t TransportPolicySpec) IsValid() bool {
	if !t.valid || len(t.ciphers) == 0 || len(t.macs) == 0 || len(t.kexAlgorithms) == 0 || len(t.hostKeyAlgorithms) == 0 {
		return false
	}
	if !t.addressFamily.IsSet() || !t.strictHostKeyChecking.IsSet() || !t.verifyHostKeyDNS.IsSet() {
		return false
	}
	if ia, ok := t.identityAgent.Get(); ok && !ia.IsValid() {
		return false
	}
	if pa, ok := t.preferredAuthentications.Get(); ok && !pa.IsValid() {
		return false
	}
	if !t.forwardX11 && t.forwardX11Trusted {
		return false
	}
	return true
}
func (t TransportPolicySpec) IsZero() bool            { return !t.IsValid() }
func (t TransportPolicySpec) Ciphers() []string       { return slices.Clone(t.ciphers) }
func (t TransportPolicySpec) MACs() []string          { return slices.Clone(t.macs) }
func (t TransportPolicySpec) KexAlgorithms() []string { return slices.Clone(t.kexAlgorithms) }
func (t TransportPolicySpec) HostKeyAlgos() []string  { return slices.Clone(t.hostKeyAlgorithms) }
func (t TransportPolicySpec) AddressFamily() option.AddressFamily {
	if !t.valid {
		return option.AddressFamilyUnset
	}
	return t.addressFamily
}
func (t TransportPolicySpec) TCPKeepAlive() bool { return t.valid && t.tcpKeepAlive }
func (t TransportPolicySpec) StrictHostKeyChecking() option.StrictHostKeyCheckingMode {
	if !t.valid {
		return option.StrictHostKeyCheckingUnset
	}
	return t.strictHostKeyChecking
}
func (t TransportPolicySpec) UserKnownHostsFiles() option.KnownHostsList {
	return t.userKnownHostsFiles
}
func (t TransportPolicySpec) GlobalKnownHostsFiles() option.KnownHostsList {
	return t.globalKnownHostsFiles
}
func (t TransportPolicySpec) HashKnownHosts() bool { return t.valid && t.hashKnownHosts }
func (t TransportPolicySpec) VerifyHostKeyDNS() option.VerifyHostKeyDNSMode {
	if !t.valid {
		return option.VerifyHostKeyDNSUnset
	}
	return t.verifyHostKeyDNS
}
func (t TransportPolicySpec) IdentityFiles() option.PathList    { return t.identityFiles }
func (t TransportPolicySpec) CertificateFiles() option.PathList { return t.certificateFiles }
func (t TransportPolicySpec) IdentityAgent() algebraic.Option[option.IdentityAgentSpec] {
	return algebraic.OrZero(t.valid, t.identityAgent)
}
func (t TransportPolicySpec) PubkeyAuthentication() bool { return t.valid && t.pubkeyAuthentication }
func (t TransportPolicySpec) PasswordAuthentication() bool {
	return t.valid && t.passwordAuthentication
}
func (t TransportPolicySpec) KbdInteractiveAuthentication() bool {
	return t.valid && t.kbdInteractiveAuthentication
}
func (t TransportPolicySpec) IdentitiesOnly() bool { return t.valid && t.identitiesOnly }
func (t TransportPolicySpec) PreferredAuthentications() algebraic.Option[option.PreferredAuthList] {
	return algebraic.OrZero(t.valid, t.preferredAuthentications)
}
func (t TransportPolicySpec) BatchMode() bool    { return t.valid && t.batchMode }
func (t TransportPolicySpec) ForwardAgent() bool { return t.valid && t.forwardAgent }
func (t TransportPolicySpec) ForwardX11() bool   { return t.valid && t.forwardX11 }
func (t TransportPolicySpec) ForwardX11Trusted() bool {
	return t.valid && t.forwardX11 && t.forwardX11Trusted
}
func (t TransportPolicySpec) ConnectTimeout() algebraic.Option[algebraic.Duration] {
	return t.connectTimeout
}
func (t TransportPolicySpec) ServerAliveInterval() algebraic.Duration { return t.serverAliveInterval }
func (t TransportPolicySpec) ServerAliveCountMax() uint32 {
	return algebraic.OrZero(t.valid, t.serverAliveCountMax)
}
func (t TransportPolicySpec) ProxyRoute() option.ProxyRoute {
	return option.ComposeProxyRoute(t.proxyRoute, nil)
}
func (t TransportPolicySpec) ControlPolicy() option.ControlPolicy { return t.controlPolicy }
func (t TransportPolicySpec) SendEnv() option.EnvFilter           { return t.sendEnv }
func (t TransportPolicySpec) PermitLocalCommand() bool            { return t.valid && t.permitLocalCommand }
func (t TransportPolicySpec) LocalCommand() algebraic.Option[option.SanitizedCmd] {
	if !t.PermitLocalCommand() {
		return algebraic.None[option.SanitizedCmd]()
	}
	return t.localCommand
}

func (t TransportPolicySpec) Equal(o TransportPolicySpec) bool {
	return t.IsValid() && o.IsValid() && t.equalTransportTrust(o) && t.equalAuthSession(o)
}

func (t TransportPolicySpec) equalTransportTrust(o TransportPolicySpec) bool {
	ctA, okCA := t.connectTimeout.Get()
	ctB, okCB := o.connectTimeout.Get()
	return slices.Equal(t.ciphers, o.ciphers) && slices.Equal(t.macs, o.macs) &&
		slices.Equal(t.kexAlgorithms, o.kexAlgorithms) && slices.Equal(t.hostKeyAlgorithms, o.hostKeyAlgorithms) &&
		t.addressFamily == o.addressFamily && t.tcpKeepAlive == o.tcpKeepAlive &&
		t.strictHostKeyChecking == o.strictHostKeyChecking &&
		t.userKnownHostsFiles.Equal(o.userKnownHostsFiles) &&
		t.globalKnownHostsFiles.Equal(o.globalKnownHostsFiles) &&
		t.hashKnownHosts == o.hashKnownHosts && t.verifyHostKeyDNS == o.verifyHostKeyDNS &&
		okCA == okCB && (!okCA || ctA.Equal(ctB)) &&
		t.serverAliveInterval.Equal(o.serverAliveInterval) &&
		t.serverAliveCountMax == o.serverAliveCountMax
}

func (t TransportPolicySpec) equalAuthSession(o TransportPolicySpec) bool {
	iaA, okIA := t.identityAgent.Get()
	iaB, okIB := o.identityAgent.Get()
	paA, okPA := t.preferredAuthentications.Get()
	paB, okPB := o.preferredAuthentications.Get()
	lcA, okLA := t.localCommand.Get()
	lcB, okLB := o.localCommand.Get()
	return t.identityFiles.Equal(o.identityFiles) && t.certificateFiles.Equal(o.certificateFiles) &&
		okIA == okIB && (!okIA || iaA.Equal(iaB)) &&
		t.pubkeyAuthentication == o.pubkeyAuthentication &&
		t.passwordAuthentication == o.passwordAuthentication &&
		t.kbdInteractiveAuthentication == o.kbdInteractiveAuthentication &&
		t.identitiesOnly == o.identitiesOnly &&
		okPA == okPB && (!okPA || paA.Equal(paB)) &&
		t.batchMode == o.batchMode && t.forwardAgent == o.forwardAgent &&
		t.forwardX11 == o.forwardX11 && t.forwardX11Trusted == o.forwardX11Trusted &&
		option.EqualProxyRoute(t.proxyRoute, o.proxyRoute) &&
		t.controlPolicy.Equal(o.controlPolicy) && t.sendEnv.Equal(o.sendEnv) &&
		t.permitLocalCommand == o.permitLocalCommand &&
		okLA == okLB && (!okLA || lcA.Equal(lcB))
}

func (t TransportPolicySpec) WriteCanonical(w io.Writer) error {
	if w == nil {
		return ErrNilWriter
	}
	if !t.valid || !t.IsValid() {
		return ErrInvalidTransportPolicy
	}
	enc := &canonicalEncoder{w: w}
	enc.writeString(transportPolicyDomainTag)
	enc.writeStrings(t.ciphers)
	enc.writeStrings(t.macs)
	enc.writeStrings(t.kexAlgorithms)
	enc.writeStrings(t.hostKeyAlgorithms)
	enc.writeUint8(uint8(t.addressFamily))
	enc.writeBool(t.tcpKeepAlive)
	enc.writeUint8(uint8(t.strictHostKeyChecking))
	writeKnownHostsCanonical(enc, t.userKnownHostsFiles)
	writeKnownHostsCanonical(enc, t.globalKnownHostsFiles)
	enc.writeBool(t.hashKnownHosts)
	enc.writeUint8(uint8(t.verifyHostKeyDNS))
	writePathListCanonical(enc, t.identityFiles)
	writePathListCanonical(enc, t.certificateFiles)
	writeOptIdentityAgentCanonical(enc, t.identityAgent)
	enc.writeBool(t.pubkeyAuthentication)
	enc.writeBool(t.passwordAuthentication)
	enc.writeBool(t.kbdInteractiveAuthentication)
	enc.writeBool(t.identitiesOnly)
	writeOptPreferredAuthCanonical(enc, t.preferredAuthentications)
	enc.writeBool(t.batchMode)
	enc.writeBool(t.forwardAgent)
	enc.writeBool(t.forwardX11)
	enc.writeBool(t.forwardX11Trusted)
	writeOptDurationCanonical(enc, t.connectTimeout)
	enc.writeInt64(int64(t.serverAliveInterval.Std()))
	enc.writeUint32(t.serverAliveCountMax)
	enc.fail(writeProxyRouteCanonical(enc, t.proxyRoute))
	writeControlPolicyCanonical(enc, t.controlPolicy)
	writeEnvFilterCanonical(enc, t.sendEnv)
	enc.writeBool(t.permitLocalCommand)
	writeOptLocalCmdCanonical(enc, t.localCommand)
	return enc.err
}

func writePathListCanonical(enc *canonicalEncoder, pl option.PathList) {
	enc.writeUint8(uint8(pl.State()))
	enc.writeBool(pl.Terminated())
	enc.writeStrings(pl.RawItems())
}

func writeKnownHostsCanonical(enc *canonicalEncoder, kh option.KnownHostsList) {
	enc.writeUint8(uint8(kh.State()))
	enc.writeStrings(kh.RawItems())
}

func writeOptDurationCanonical(enc *canonicalEncoder, opt algebraic.Option[algebraic.Duration]) {
	if d, ok := opt.Get(); ok {
		enc.writeUint8(1)
		enc.writeInt64(int64(d.Std()))
	} else {
		enc.writeUint8(0)
	}
}

func writeOptIdentityAgentCanonical(enc *canonicalEncoder, opt algebraic.Option[option.IdentityAgentSpec]) {
	if ia, ok := opt.Get(); ok {
		enc.writeUint8(1)
		enc.writeUint8(uint8(ia.Kind()))
		enc.writeString(ia.String())
	} else {
		enc.writeUint8(0)
	}
}

func writeOptPreferredAuthCanonical(enc *canonicalEncoder, opt algebraic.Option[option.PreferredAuthList]) {
	if pa, ok := opt.Get(); ok {
		enc.writeUint8(1)
		enc.writeStrings(pa.Methods())
	} else {
		enc.writeUint8(0)
	}
}

func writeOptLocalCmdCanonical(enc *canonicalEncoder, opt algebraic.Option[option.SanitizedCmd]) {
	if lc, ok := opt.Get(); ok {
		enc.writeUint8(1)
		enc.writeString(lc.String())
	} else {
		enc.writeUint8(0)
	}
}

func writeProxyRouteCanonical(enc *canonicalEncoder, route option.ProxyRoute) error {
	if route == nil {
		route = option.NewProxyUnset()
	}
	if err := option.ValidateProxyRoute(route); err != nil {
		enc.fail(ErrInvalidTransportPolicy)
		return fmt.Errorf("%w: %w", ErrInvalidTransportPolicy, err)
	}
	var buf bytes.Buffer
	if err := option.MarshalProxyRouteTo(jsontext.NewEncoder(&buf), route); err != nil {
		enc.fail(ErrInvalidTransportPolicy)
		return fmt.Errorf("%w: %w", ErrInvalidTransportPolicy, err)
	}
	enc.writeBytes(buf.Bytes())
	return enc.err
}

func writeControlPolicyCanonical(enc *canonicalEncoder, cp option.ControlPolicy) {
	enc.writeUint8(uint8(cp.Master()))
	enc.writeUint8(uint8(cp.Path().Kind()))
	enc.writeString(cp.Path().String())
	enc.writeUint8(uint8(cp.Persist().Kind()))
	if d, ok := cp.Persist().Timeout(); ok {
		enc.writeUint8(1)
		enc.writeInt64(int64(d.Std()))
	} else {
		enc.writeUint8(0)
	}
}

func writeEnvFilterCanonical(enc *canonicalEncoder, ef option.EnvFilter) {
	enc.writeStrings(ef.Tokens())
}
