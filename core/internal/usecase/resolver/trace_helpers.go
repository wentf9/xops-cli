package resolver

import (
	domdns "github.com/wentf9/xops-cli/core/domain/dns"
)

func AppendTraceStep(tr domdns.ResolutionTrace, spec domdns.TraceStepSpec) domdns.ResolutionTrace {
	st, err := domdns.NewTraceStep(spec)
	if err != nil {
		return tr
	}
	return tr.Append(st)
}
