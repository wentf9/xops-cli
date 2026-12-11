package xferpolicy

import "github.com/wentf9/xops-cli/core/engine"

type DefaultOverwriteMode uint8

const (
	DefaultOverwriteAsk DefaultOverwriteMode = iota
	DefaultOverwriteForce
	DefaultOverwriteNoClobber
)

func (m DefaultOverwriteMode) IsValid() bool {
	return m <= DefaultOverwriteNoClobber
}

type OverwriteInput struct {
	Force          bool
	NoClobber      bool
	Recursive      bool
	NonInteractive bool
}

type OverwriteResolution struct {
	Policy    engine.OverwritePolicy
	NoClobber bool
}

func ResolveOverwrite(in OverwriteInput) OverwriteResolution {
	if in.Force {
		return OverwriteResolution{Policy: engine.OverwriteForce, NoClobber: false}
	}
	if in.NoClobber {
		if in.Recursive {
			return OverwriteResolution{Policy: engine.OverwriteSkip, NoClobber: false}
		}
		return OverwriteResolution{Policy: engine.OverwriteNoClobber, NoClobber: true}
	}
	if in.NonInteractive {
		return OverwriteResolution{Policy: engine.OverwriteNoClobber, NoClobber: false}
	}
	return OverwriteResolution{Policy: engine.OverwriteAsk, NoClobber: false}
}
