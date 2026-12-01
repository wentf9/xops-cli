package usecase

import "slices"

// Lookup 返回 usecase/**、mcpruntime/** 与 engine 键对应的规范英文兜底模板；未命中返回空串。
func Lookup(id string) string {
	if text := lookupUsecase(id); text != "" {
		return text
	}
	if text := lookupInvS3(id); text != "" {
		return text
	}
	if text := lookupSessionS3(id); text != "" {
		return text
	}
	if text := lookupS3T3(id); text != "" {
		return text
	}
	if text := lookupDoctor(id); text != "" {
		return text
	}
	if text := lookupP2SessionTransfer(id); text != "" {
		return text
	}
	if text := lookupP2CredInvObs(id); text != "" {
		return text
	}
	return lookupMCPEngine(id)
}

// AllKeys 返回本分片注册的全部消息键（按字典序升序排列，每次返回独立切片副本）。
func AllKeys() []string {
	uc := keysUsecase()
	invS3 := keysInvS3()
	sessS3 := keysSessionS3()
	s3t3 := keysS3T3()
	doc := keysDoctor()
	p2st := keysP2SessionTransfer()
	p2cio := keysP2CredInvObs()
	me := keysMCPEngine()
	out := make([]string, 0, len(uc)+len(invS3)+len(sessS3)+len(s3t3)+len(doc)+len(p2st)+len(p2cio)+len(me))
	out = append(out, uc...)
	out = append(out, invS3...)
	out = append(out, sessS3...)
	out = append(out, s3t3...)
	out = append(out, doc...)
	out = append(out, p2st...)
	out = append(out, p2cio...)
	out = append(out, me...)
	slices.Sort(out)
	return out
}
