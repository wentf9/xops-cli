package main

//xops:buildvar
var buildSubMigrate = "dev" // want "禁止声明可变包级 var"

func main() {
	_ = buildSubMigrate
}
