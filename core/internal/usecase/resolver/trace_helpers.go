package resolver

import (
	domdns "github.com/wentf9/xops-cli/core/domain/dns"
)

// AppendTraceStep 安全构造并追加单步解析溯源记录（支持 TierManaged / TierAdHocRule / TierCustomDNS / TierSystemDNS），
// 构造校验失败时静默保持原轨迹不中断主路径。
func AppendTraceStep(tr domdns.ResolutionTrace, spec domdns.TraceStepSpec) domdns.ResolutionTrace {
	st, err := domdns.NewTraceStep(spec)
	if err != nil {
		return tr
	}
	return tr.Append(st)
}
