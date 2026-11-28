package xformutil

import "strings"

// TemplateScanResult 记录单个旧版 Playbook 非模板源内容字段的静态 "{{" 扫描与可选展开结果。
type TemplateScanResult struct {
	HasTemplate bool
	AllStatic   bool
	Expanded    string
	Unresolved  []string
}

// ScanAndExpandTemplate 扫描文本中全部 "{{" 模板语法：
//   - 若不含 "{{"，原样返回且 HasTemplate=false；
//   - 若 expand=false，保持原文并标记 HasTemplate=true, AllStatic=false；
//   - 若 expand=true，仅当全部 "{{" 均为闭合且纯静态的 "{{ .VarName }}" 且 VarName 存在于 vars（且值不含 "{{"）时
//     执行确定性替换并置 AllStatic=true；任何管道、函数、条件、未闭合花括号或未定义变量均记入 Unresolved 并置 AllStatic=false。
func ScanAndExpandTemplate(raw string, vars map[string]string, expand bool) TemplateScanResult {
	if !strings.Contains(raw, "{{") {
		return TemplateScanResult{Expanded: raw}
	}
	if !expand {
		return TemplateScanResult{HasTemplate: true, AllStatic: false, Expanded: raw}
	}
	return expandStaticTemplateVars(raw, vars)
}

func expandStaticTemplateVars(raw string, vars map[string]string) TemplateScanResult {
	var out strings.Builder
	out.Grow(len(raw))
	var unresolved []string
	allStatic := true
	pos := 0

	for pos < len(raw) {
		openRel := strings.Index(raw[pos:], "{{")
		if openRel < 0 {
			out.WriteString(raw[pos:])
			break
		}
		openIdx := pos + openRel
		out.WriteString(raw[pos:openIdx])

		closeRel := strings.Index(raw[openIdx+2:], "}}")
		if closeRel < 0 {
			allStatic = false
			unresolved = append(unresolved, raw[openIdx:])
			out.WriteString(raw[openIdx:])
			break
		}
		closeIdx := openIdx + 2 + closeRel
		expr := raw[openIdx+2 : closeIdx]
		val, ok := lookupPureStaticVar(expr, vars)
		if !ok {
			allStatic = false
			unresolved = append(unresolved, strings.TrimSpace(expr))
			out.WriteString(raw[openIdx : closeIdx+2])
		} else {
			out.WriteString(val)
		}
		pos = closeIdx + 2
	}

	if !allStatic {
		return TemplateScanResult{
			HasTemplate: true,
			AllStatic:   false,
			Expanded:    raw,
			Unresolved:  unresolved,
		}
	}
	return TemplateScanResult{
		HasTemplate: true,
		AllStatic:   true,
		Expanded:    out.String(),
	}
}

func lookupPureStaticVar(expr string, vars map[string]string) (string, bool) {
	trimmed := strings.TrimSpace(expr)
	if !strings.HasPrefix(trimmed, ".") {
		return "", false
	}
	key := trimmed[1:]
	if !isSimpleTemplateVarName(key) {
		return "", false
	}
	val, exists := vars[key]
	if !exists || strings.Contains(val, "{{") {
		return "", false
	}
	return val, true
}

func isSimpleTemplateVarName(key string) bool {
	if key == "" {
		return false
	}
	for i := range len(key) {
		c := key[i]
		isStart := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_'
		isDigit := c >= '0' && c <= '9'
		if i == 0 && !isStart {
			return false
		}
		if i > 0 && !isStart && !isDigit {
			return false
		}
	}
	return true
}
