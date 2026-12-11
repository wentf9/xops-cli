// Package docattach 测试指令附着与错位文档注释拦截。
package docattach

//xops:opaque // want `codebudget: //xops 指令必须紧贴目标声明`
//xops:failclosed

type DetachedType struct{}

//xops:syncclosure // want `codebudget: //xops 指令必须紧贴目标声明`

func DetachedFunc() {}

func DetachedParam(
	//xops:borrowed // want `codebudget: //xops 指令必须紧贴目标声明`

	x int,
) {
	_ = x
}

func DanglingParam(
	x int,
	//xops:borrowed // want `codebudget: //xops 指令必须紧贴目标声明`
) {
	_ = x
}

type DetachedField struct {
	//xops:hash-exclude:derived // want `codebudget: //xops 指令必须紧贴目标声明`

	x int
}

//xops:opaque // want `codebudget: //xops 指令必须紧贴目标声明`
type (
	GroupedA struct{}
	GroupedB struct{}
)

// FooBar does X. // want `codebudget: 文档注释首词 "FooBar" 与目标声明 "BazQux" 不一致`
func BazQux() {}

// HTTPServer serves requests. // want `codebudget: 文档注释首词 "HTTPServer" 与目标声明 "StartListener" 不一致`
func StartListener() {}

// OldType represents state. // want `codebudget: 文档注释首词 "OldType" 与目标声明 "NewType" 不一致`
type NewType struct{}

// OldConst is a constant. // want `codebudget: 文档注释首词 "OldConst" 与目标声明 "NewConst" 不一致`
const NewConst = 1

// OldVar holds value. // want `codebudget: 文档注释首词 "OldVar" 与目标声明 "NewVar" 不一致`
var NewVar = 1

type Alpha struct{}

// Alpha does something else. // want `codebudget: 文档注释首词 "Alpha" 与目标声明 "Beta" 不一致`
func Beta() {}

// Alpha represents a struct. // want `codebudget: 文档注释首词 "Alpha" 与目标声明 "Method" 不一致`
func (a *Alpha) Method() {}

// Alpha.OtherMethod does X. // want `codebudget: 文档注释首词 "Alpha.OtherMethod" 与目标声明 "Alpha.RightMethod" 不一致`
func (a *Alpha) RightMethod() {}

// NewType.RightMethod does X. // want `codebudget: 文档注释首词 "NewType.RightMethod" 与目标声明 "RightMethod2" 不一致`
func (a *Alpha) RightMethod2() {}

// StaleName does X. // want `codebudget: 文档注释首词 "StaleName" 与目标声明 "ActualName" 不一致`
//
//xops:syncclosure
func ActualName(fn func()) { fn() }

//xops:buildvar // want `codebudget: //xops 指令必须紧贴目标声明`
