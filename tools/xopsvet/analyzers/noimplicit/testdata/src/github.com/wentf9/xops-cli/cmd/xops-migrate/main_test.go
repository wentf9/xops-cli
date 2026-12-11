package main

import "testing"

//xops:buildvar
var testMigrateBuildVar = "no" // want "禁止声明可变包级 var"

func TestCannotMutateMigrateBuildVars(t *testing.T) {
	buildVersion = "override" // want "禁止在运行期修改只读构建变量 buildVersion"
	_ = &buildTime            // want "禁止对只读构建变量 buildTime 取地址"
	_ = testMigrateBuildVar
}
