package option

import (
	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
)

func (l OptionLayer) ApplyParsedOption(opt ParsedOption) OptionLayer {
	if !opt.valid {
		return l
	}
	if opt.key == KeySendEnv {
		out := l.clone()
		out.sf.send = opt.layer.sf.send.Compose(out.sf.send)
		return out
	}
	return l.Compose(opt.layer)
}

func (l OptionLayer) clone() OptionLayer {
	out := l
	out.proxy = ComposeProxyRoute(l.proxy, nil)
	out.ciph, out.macs, out.kex, out.hka = l.ciph.clone(), l.macs.clone(), l.kex.clone(), l.hka.clone()
	out.ids, out.certs = l.ids.clone(), l.certs.clone()
	if pa, ok := l.pref.Get(); ok {
		out.pref = algebraic.NewFirstWins(pa.Clone())
	}
	out.ukh, out.gkh = l.ukh.clone(), l.gkh.clone()
	out.sf.lf, out.sf.rf, out.sf.df = l.sf.lf.Clone(), l.sf.rf.Clone(), l.sf.df.Clone()
	out.sf.send, out.sf.set = l.sf.send.Clone(), l.sf.set.Clone()
	return out
}

func badFW[T interface{ IsValid() bool }](fw algebraic.FirstWins[T]) bool {
	v, ok := fw.Get()
	return ok && !v.IsValid()
}
func badEnumFW[T interface{ IsSet() bool }](fw algebraic.FirstWins[T]) bool {
	v, ok := fw.Get()
	return ok && !v.IsSet()
}

func (l OptionLayer) Validate() error {
	if err := ValidateProxyRoute(l.proxy); err != nil {
		return err
	}
	if l.hasInvalidConnScalar() || l.sf.hasInvalidScalar() || !l.sf.hasValidContainers() {
		return domi18n.EF(ErrInvalidOption, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "option_layer"))
	}
	if cmd, ok := l.sf.lcmd.Get(); ok {
		if !cmd.IsValid() {
			return domi18n.EF(ErrInvalidOption, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "local_command"))
		}
		if _, err := validateLocalSanitizedCmd(cmd.raw, ErrInvalidOption, ErrInvalidPercentInput); err != nil {
			return err
		}
	}
	return nil
}

func (l OptionLayer) hasInvalidConnScalar() bool {
	return (l.port.IsSet() && l.port.OrElse(0) == 0) || badFW(l.host) || badFW(l.user) ||
		badEnumFW(l.af) || badEnumFW(l.shk) || badEnumFW(l.dns) || badFW(l.ag) || badFW(l.pref) ||
		(l.ct.IsSet() && l.ct.OrElse(algebraic.ZeroDuration()).IsNegative()) ||
		(l.sai.IsSet() && l.sai.OrElse(algebraic.ZeroDuration()).IsNegative())
}
func (s sessionFwdLayer) hasInvalidScalar() bool {
	return badFW(s.fa) ||
		(s.fx11To.IsSet() && !IsValidForwardX11Timeout(s.fx11To.OrElse(algebraic.ZeroDuration()))) ||
		badFW(s.xauthLoc) || badEnumFW(s.gp) || badFW(s.slbm) || badEnumFW(s.tun) || badFW(s.tdev) ||
		badEnumFW(s.tty) || badFW(s.rcmd) || badFW(s.esc) || badEnumFW(s.st)
}
func (s sessionFwdLayer) hasValidContainers() bool {
	return s.lf.IsValidLocal() && s.rf.IsValidRemote() && s.df.IsValidAll() && s.set.IsValidAll()
}

func (l OptionLayer) Compose(lo OptionLayer) OptionLayer {
	pref := l.pref.Combine(lo.pref)
	if pa, ok := pref.Get(); ok {
		pref = algebraic.NewFirstWins(pa.Clone())
	}
	return OptionLayer{
		l.host.Combine(lo.host), l.port.Combine(lo.port), l.user.Combine(lo.user),
		ComposeProxyRoute(l.proxy, lo.proxy), l.ctrl.Compose(lo.ctrl),
		l.af.Combine(lo.af), l.ct.Combine(lo.ct), l.sai.Combine(lo.sai), l.sacm.Combine(lo.sacm), l.ka.Combine(lo.ka),
		l.ciph.Compose(lo.ciph), l.macs.Compose(lo.macs), l.kex.Compose(lo.kex), l.hka.Compose(lo.hka),
		l.ids.Compose(lo.ids), l.certs.Compose(lo.certs),
		l.ag.Combine(lo.ag), l.pk.Combine(lo.pk), l.pw.Combine(lo.pw), l.ki.Combine(lo.ki),
		l.idOnly.Combine(lo.idOnly), pref, l.batch.Combine(lo.batch), l.shk.Combine(lo.shk),
		l.ukh.Compose(lo.ukh), l.gkh.Compose(lo.gkh), l.hkh.Combine(lo.hkh), l.dns.Combine(lo.dns),
		l.sf.compose(lo.sf),
	}
}
func (s sessionFwdLayer) compose(lo sessionFwdLayer) sessionFwdLayer {
	return sessionFwdLayer{
		s.fa.Combine(lo.fa), s.fx11.Combine(lo.fx11), s.fx11Tr.Combine(lo.fx11Tr),
		s.fx11To.Combine(lo.fx11To), s.xauthLoc.Combine(lo.xauthLoc),
		s.lf.Compose(lo.lf), s.rf.Compose(lo.rf), s.df.Compose(lo.df),
		s.gp.Combine(lo.gp), s.eoff.Combine(lo.eoff), s.caf.Combine(lo.caf),
		s.slbu.Combine(lo.slbu), s.slbm.Combine(lo.slbm), s.tun.Combine(lo.tun), s.tdev.Combine(lo.tdev),
		s.tty.Combine(lo.tty), s.send.Compose(lo.send), s.set.Compose(lo.set),
		s.rcmd.Combine(lo.rcmd), s.esc.Combine(lo.esc), s.st.Combine(lo.st),
		s.sn.Combine(lo.sn), s.faa.Combine(lo.faa), s.plc.Combine(lo.plc), s.lcmd.Combine(lo.lcmd),
	}
}

func FoldOptionLayers(layers ...OptionLayer) OptionLayer {
	return foldMonoid(UnsetOptionLayer(), OptionLayer.Compose, layers)
}

func (l OptionLayer) StripIntermediateHopOptions() OptionLayer {
	out := l.clone()
	out.sf = sessionFwdLayer{}
	return out
}

func (l OptionLayer) WithoutEntityTargetAndProxyFields() OptionLayer {
	out := l.clone()
	out.host = algebraic.UnsetFirstWins[HostNameSpec]()
	out.port = algebraic.UnsetFirstWins[uint16]()
	out.user = algebraic.UnsetFirstWins[Username]()
	out.proxy = nil
	return out
}

func (l OptionLayer) FirstNodeForbiddenOptionField() (string, bool) {
	switch {
	case l.host.IsSet():
		return "hostname", true
	case l.port.IsSet():
		return "port", true
	case l.user.IsSet():
		return "user", true
	case !isProxyUnsetOrNil(l.proxy):
		return "proxy", true
	default:
		return "", false
	}
}

func isProxyUnsetOrNil(route ProxyRoute) bool {
	if route == nil {
		return true
	}
	_, isUnset := route.(*ProxyUnset)
	return isUnset
}

func (l OptionLayer) Equal(o OptionLayer) bool {
	return l.eqTMT(o) && l.eqAT(o) && l.sf.equal(o.sf)
}
func (l OptionLayer) eqTMT(o OptionLayer) bool {
	return algebraic.EqualFirstWins(l.host, o.host) && algebraic.EqualFirstWins(l.port, o.port) &&
		algebraic.EqualFirstWins(l.user, o.user) && EqualProxyRoute(l.proxy, o.proxy) &&
		l.ctrl.Equal(o.ctrl) && algebraic.EqualFirstWins(l.af, o.af) &&
		algebraic.EqualFirstWins(l.ct, o.ct) && algebraic.EqualFirstWins(l.sai, o.sai) &&
		algebraic.EqualFirstWins(l.sacm, o.sacm) && algebraic.EqualFirstWins(l.ka, o.ka) &&
		l.ciph.Equal(o.ciph) && l.macs.Equal(o.macs) && l.kex.Equal(o.kex) && l.hka.Equal(o.hka)
}
func (l OptionLayer) eqAT(o OptionLayer) bool {
	paA, okA := l.pref.Get()
	paB, okB := o.pref.Get()
	return l.ids.Equal(o.ids) && l.certs.Equal(o.certs) && algebraic.EqualFirstWins(l.ag, o.ag) &&
		algebraic.EqualFirstWins(l.pk, o.pk) && algebraic.EqualFirstWins(l.pw, o.pw) &&
		algebraic.EqualFirstWins(l.ki, o.ki) && algebraic.EqualFirstWins(l.idOnly, o.idOnly) &&
		okA == okB && (!okA || paA.Equal(paB)) && algebraic.EqualFirstWins(l.batch, o.batch) &&
		algebraic.EqualFirstWins(l.shk, o.shk) && l.ukh.Equal(o.ukh) && l.gkh.Equal(o.gkh) &&
		algebraic.EqualFirstWins(l.hkh, o.hkh) && algebraic.EqualFirstWins(l.dns, o.dns)
}
func (s sessionFwdLayer) equal(o sessionFwdLayer) bool {
	return algebraic.EqualFirstWins(s.fa, o.fa) &&
		algebraic.EqualFirstWins(s.fx11, o.fx11) && algebraic.EqualFirstWins(s.fx11Tr, o.fx11Tr) &&
		algebraic.EqualFirstWins(s.fx11To, o.fx11To) && algebraic.EqualFirstWins(s.xauthLoc, o.xauthLoc) &&
		s.lf.Equal(o.lf) && s.rf.Equal(o.rf) &&
		s.df.Equal(o.df) && algebraic.EqualFirstWins(s.gp, o.gp) && algebraic.EqualFirstWins(s.eoff, o.eoff) &&
		algebraic.EqualFirstWins(s.caf, o.caf) && algebraic.EqualFirstWins(s.slbu, o.slbu) &&
		algebraic.EqualFirstWins(s.slbm, o.slbm) && algebraic.EqualFirstWins(s.tun, o.tun) &&
		algebraic.EqualFirstWins(s.tdev, o.tdev) && algebraic.EqualFirstWins(s.tty, o.tty) &&
		s.send.Equal(o.send) && s.set.Equal(o.set) && algebraic.EqualFirstWins(s.rcmd, o.rcmd) &&
		algebraic.EqualFirstWins(s.esc, o.esc) && algebraic.EqualFirstWins(s.st, o.st) &&
		algebraic.EqualFirstWins(s.sn, o.sn) && algebraic.EqualFirstWins(s.faa, o.faa) &&
		algebraic.EqualFirstWins(s.plc, o.plc) && algebraic.EqualFirstWins(s.lcmd, o.lcmd)
}
