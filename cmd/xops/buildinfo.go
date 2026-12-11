package main

import (
	"github.com/wentf9/xops-cli/internal/buildinfo"
	"github.com/wentf9/xops-cli/internal/entry/cli"
)

//xops:buildvar
var buildVersion string

//xops:buildvar
var buildCommit string

//xops:buildvar
var buildTime string

func currentBuildInfo() cli.BuildInfo {
	return buildinfo.Current(buildVersion, buildCommit, buildTime)
}
