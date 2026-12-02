package option

import (
	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/option/internal/optparse"
)

// ApplyParsedOption 按同层自上而下 OpenSSH 语义将单条已解析选项合入当前层。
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
	out.canon.domains, out.canon.cnames = l.canon.domains.Clone(), l.canon.cnames.Clone()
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

// Validate 校验当前层所有内部值对象的合法性。
func (l OptionLayer) Validate() error {
	if err := ValidateProxyRoute(l.proxy); err != nil {
		return err
	}
	if l.hasInvalidConnScalar() || l.canon.hasInvalid() || l.sf.hasInvalidScalar() || !l.sf.hasValidContainers() {
		return domi18n.EF(ErrInvalidOption, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "option_layer"))
	}
	if cmd, ok := l.sf.lcmd.Get(); ok {
		if !cmd.IsValid() {
			return domi18n.EF(ErrInvalidOption, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "local_command"))
		}
		if _, err := optparse.ValidateLocalSanitizedCmd(cmd.raw, ErrInvalidOption, ErrInvalidPercentInput); err != nil {
			return err
		}
	}
	return nil
}

func (c canonicalizeLayer) hasInvalid() bool {
	dots, hasDots := c.maxDots.Get()
	return badEnumFW(c.mode) || !c.domains.IsValid() || (hasDots && (dots < 0 || dots > MaxCanonicalizeMaxDots)) || !c.cnames.IsValid()
}
func (l OptionLayer) hasInvalidConnScalar() bool {
	return (l.port.IsSet() && l.port.OrElse(0) == 0) || badFW(l.host) || badFW(l.user) ||
		badEnumFW(l.af) || badEnumFW(l.shk) || badEnumFW(l.dns) || badFW(l.ag) || badFW(l.pref) ||
		(l.ct.IsSet() && l.ct.OrElse(algebraic.ZeroDuration()).IsNegative()) ||
		(l.sai.IsSet() && l.sai.OrElse(algebraic.ZeroDuration()).IsNegative())
}
func (s sessionFwdLayer) hasInvalidScalar() bool {
	return badFW(s.fa) || badEnumFW(s.gp) || badFW(s.slbm) || badEnumFW(s.tun) || badFW(s.tdev) ||
		badEnumFW(s.tty) || badFW(s.rcmd) || badFW(s.esc) || badEnumFW(s.st)
}
func (s sessionFwdLayer) hasValidContainers() bool {
	return s.lf.IsValidLocal() && s.rf.IsValidRemote() && s.df.IsValidAll() && s.set.IsValidAll()
}

// Compose 执行高优先级 l 覆合低优先级 lower 的总幺半群运算（l ⊕ lower）。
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
		l.canon.compose(lo.canon), l.sf.compose(lo.sf),
	}
}
func (c canonicalizeLayer) compose(lo canonicalizeLayer) canonicalizeLayer {
	return canonicalizeLayer{
		c.mode.Combine(lo.mode), c.domains.Compose(lo.domains),
		c.maxDots.Combine(lo.maxDots), c.fbLocal.Combine(lo.fbLocal), c.cnames.Compose(lo.cnames),
	}
}
func (s sessionFwdLayer) compose(lo sessionFwdLayer) sessionFwdLayer {
	return sessionFwdLayer{
		s.fa.Combine(lo.fa), s.lf.Compose(lo.lf), s.rf.Compose(lo.rf), s.df.Compose(lo.df),
		s.gp.Combine(lo.gp), s.eoff.Combine(lo.eoff), s.caf.Combine(lo.caf),
		s.slbu.Combine(lo.slbu), s.slbm.Combine(lo.slbm), s.tun.Combine(lo.tun), s.tdev.Combine(lo.tdev),
		s.tty.Combine(lo.tty), s.send.Compose(lo.send), s.set.Compose(lo.set),
		s.rcmd.Combine(lo.rcmd), s.esc.Combine(lo.esc), s.st.Combine(lo.st),
		s.sn.Combine(lo.sn), s.faa.Combine(lo.faa), s.plc.Combine(lo.plc), s.lcmd.Combine(lo.lcmd),
	}
}

// FoldOptionLayers 按从高优先级到低优先级顺序折叠多个 OptionLayer。
func FoldOptionLayers(layers ...OptionLayer) OptionLayer {
	return optparse.FoldMonoid(UnsetOptionLayer(), OptionLayer.Compose, layers)
}

// FilterForNonOpenSSHOrigin 按 INV-D2 对非 OpenSSH 来源节点的 t4（~/.ssh/config 层）执行安全裁剪：
// 严格仅保留 OptionClassMux ∪ OptionClassTransport，完整剥离 Target（含 5 项 Canonicalize*）、Auth、Trust、Forward、Session 与 LocalExec。
func (l OptionLayer) FilterForNonOpenSSHOrigin() OptionLayer {
	return OptionLayer{
		ctrl: l.ctrl, af: l.af, ct: l.ct, sai: l.sai, sacm: l.sacm, ka: l.ka,
		ciph: l.ciph.clone(), macs: l.macs.clone(), kex: l.kex.clone(), hka: l.hka.clone(),
	}
}

// StripIntermediateHopOptions 按 INV-D2 剥离中间跳板禁止生效的全部 Forward/Session/LocalExec 及规范化策略，
// 严格保留核心 Target、Mux、Transport、Auth 与 Trust 策略。
func (l OptionLayer) StripIntermediateHopOptions() OptionLayer {
	out := l.clone()
	out.canon = canonicalizeLayer{}
	out.sf = sessionFwdLayer{}
	return out
}

// WithoutEntityTargetAndProxyFields 剥离由托管资产主字段独占承载的 4 项字段（hostname、port、user、proxy），
// 完整保留其余 52 项 OpenSSH 选项，供导入器、迁移器与 --remember 消除 node.options 冗余双写。
func (l OptionLayer) WithoutEntityTargetAndProxyFields() OptionLayer {
	out := l.clone()
	out.host = algebraic.UnsetFirstWins[HostNameSpec]()
	out.port = algebraic.UnsetFirstWins[uint16]()
	out.user = algebraic.UnsetFirstWins[Username]()
	out.proxy = nil
	return out
}

// FirstNodeForbiddenOptionField 检测当前层是否包含托管节点 options 严禁设置的 4 项主字段之一
// （hostname、port、user、非 ProxyUnset 的 proxy），按固定确定性顺序返回首个违规字段名。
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

// Equal 判断两个 OptionLayer 是否代表同一总幺半群元素。
func (l OptionLayer) Equal(o OptionLayer) bool {
	return l.eqTMT(o) && l.eqAT(o) && l.canon.equal(o.canon) && l.sf.equal(o.sf)
}
func (c canonicalizeLayer) equal(o canonicalizeLayer) bool {
	return algebraic.EqualFirstWins(c.mode, o.mode) && c.domains.Equal(o.domains) &&
		algebraic.EqualFirstWins(c.maxDots, o.maxDots) && algebraic.EqualFirstWins(c.fbLocal, o.fbLocal) &&
		c.cnames.Equal(o.cnames)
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
	return algebraic.EqualFirstWins(s.fa, o.fa) && s.lf.Equal(o.lf) && s.rf.Equal(o.rf) &&
		s.df.Equal(o.df) && algebraic.EqualFirstWins(s.gp, o.gp) && algebraic.EqualFirstWins(s.eoff, o.eoff) &&
		algebraic.EqualFirstWins(s.caf, o.caf) && algebraic.EqualFirstWins(s.slbu, o.slbu) &&
		algebraic.EqualFirstWins(s.slbm, o.slbm) && algebraic.EqualFirstWins(s.tun, o.tun) &&
		algebraic.EqualFirstWins(s.tdev, o.tdev) && algebraic.EqualFirstWins(s.tty, o.tty) &&
		s.send.Equal(o.send) && s.set.Equal(o.set) && algebraic.EqualFirstWins(s.rcmd, o.rcmd) &&
		algebraic.EqualFirstWins(s.esc, o.esc) && algebraic.EqualFirstWins(s.st, o.st) &&
		algebraic.EqualFirstWins(s.sn, o.sn) && algebraic.EqualFirstWins(s.faa, o.faa) &&
		algebraic.EqualFirstWins(s.plc, o.plc) && algebraic.EqualFirstWins(s.lcmd, o.lcmd)
}
