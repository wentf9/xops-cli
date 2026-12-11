package security

import "cmp"

//xops:opaque
//xops:failclosed
type Verdict uint8

const (
	VerdictDeny  Verdict = 0
	VerdictAllow Verdict = 1
)

func ParseVerdict(raw string) (Verdict, error) {
	return parseEnumByName(raw, VerdictDeny, VerdictAllow, VerdictDeny, Verdict.String, ErrInvalidVerdict)
}

func (v Verdict) IsValid() bool { return v == VerdictDeny || v == VerdictAllow }

func (v Verdict) IsZero() bool { return v == VerdictDeny }

func (v Verdict) Allowed() bool { return v == VerdictAllow }

func (v Verdict) Denied() bool { return v != VerdictAllow }

func (v Verdict) Normalize() Verdict {
	if v == VerdictAllow {
		return VerdictAllow
	}
	return VerdictDeny
}

func (v Verdict) Meet(other Verdict) Verdict {
	if v == VerdictAllow && other == VerdictAllow {
		return VerdictAllow
	}
	return VerdictDeny
}

func (v Verdict) Compare(other Verdict) int { return cmp.Compare(v.Normalize(), other.Normalize()) }

func (v Verdict) String() string {
	return enumName(uint8(v), "deny(invalid)", "deny", "allow")
}

func (v Verdict) AppendText(b []byte) ([]byte, error) {
	return appendValidText(b, v.IsValid(), v.String(), ErrInvalidVerdict, uint8(v))
}

func (v Verdict) MarshalText() ([]byte, error) { return v.AppendText(nil) }

func (v *Verdict) UnmarshalText(text []byte) error {
	return unmarshalTextWithReset(v, VerdictDeny, text, ParseVerdict)
}

func FoldVerdicts(verdicts ...Verdict) Verdict {
	if len(verdicts) == 0 {
		return VerdictDeny
	}
	acc := VerdictAllow
	for _, item := range verdicts {
		if acc = acc.Meet(item); acc == VerdictDeny {
			return VerdictDeny
		}
	}
	return acc
}

func VerdictFromError(v Verdict, err error) Verdict {
	if err == nil && v == VerdictAllow {
		return VerdictAllow
	}
	return VerdictDeny
}

//xops:syncclosure
func Decide(fn func() (Verdict, error)) Verdict {
	if fn == nil {
		return VerdictDeny
	}
	return VerdictFromError(fn())
}
