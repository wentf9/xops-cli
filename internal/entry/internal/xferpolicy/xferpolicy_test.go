package xferpolicy_test

import (
	"errors"
	"testing"

	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/internal/xferpolicy"
	"github.com/wentf9/xops-cli/internal/i18n"
)

func TestResolveOverwrite_AllFlagCombinationsParity(t *testing.T) {
	cases := []struct {
		name      string
		in        xferpolicy.OverwriteInput
		wantPol   engine.OverwritePolicy
		wantNoClb bool
	}{
		{"default_interactive", xferpolicy.OverwriteInput{}, engine.OverwriteAsk, false},
		{"default_noninteractive", xferpolicy.OverwriteInput{NonInteractive: true}, engine.OverwriteNoClobber, false},
		{"recursive_only_interactive", xferpolicy.OverwriteInput{Recursive: true}, engine.OverwriteAsk, false},
		{"recursive_only_noninteractive", xferpolicy.OverwriteInput{Recursive: true, NonInteractive: true}, engine.OverwriteNoClobber, false},
		{"noclobber_single_interactive", xferpolicy.OverwriteInput{NoClobber: true}, engine.OverwriteNoClobber, true},
		{"noclobber_single_noninteractive", xferpolicy.OverwriteInput{NoClobber: true, NonInteractive: true}, engine.OverwriteNoClobber, true},
		{"noclobber_recursive_interactive", xferpolicy.OverwriteInput{NoClobber: true, Recursive: true}, engine.OverwriteSkip, false},
		{"noclobber_recursive_noninteractive", xferpolicy.OverwriteInput{NoClobber: true, Recursive: true, NonInteractive: true}, engine.OverwriteSkip, false},
		{"force_single_interactive", xferpolicy.OverwriteInput{Force: true}, engine.OverwriteForce, false},
		{"force_single_noninteractive", xferpolicy.OverwriteInput{Force: true, NonInteractive: true}, engine.OverwriteForce, false},
		{"force_recursive_interactive", xferpolicy.OverwriteInput{Force: true, Recursive: true}, engine.OverwriteForce, false},
		{"force_recursive_noninteractive", xferpolicy.OverwriteInput{Force: true, Recursive: true, NonInteractive: true}, engine.OverwriteForce, false},
		{"force_precedes_noclobber_single", xferpolicy.OverwriteInput{Force: true, NoClobber: true}, engine.OverwriteForce, false},
		{"force_precedes_noclobber_recursive", xferpolicy.OverwriteInput{Force: true, NoClobber: true, Recursive: true}, engine.OverwriteForce, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := xferpolicy.ResolveOverwrite(tc.in)
			if got.Policy != tc.wantPol || got.NoClobber != tc.wantNoClb {
				t.Fatalf("ResolveOverwrite(%+v) = (%v, %v), want (%v, %v)",
					tc.in, got.Policy, got.NoClobber, tc.wantPol, tc.wantNoClb)
			}
		})
	}
}

func TestAnchorLocalPath_ParentRelativeAndRecursiveDot(t *testing.T) {
	errSentinel := i18n.Sentinel(i18n.KeySFTPSyntax)
	cwd, err := pathalg.ParseLocalDirFor("/home/ops/work/sub", pathalg.LocalPathFlavorPOSIX)
	if err != nil {
		t.Fatalf("ParseLocalDirFor: %v", err)
	}
	remote, err := pathalg.ParseAbsRemotePath("/srv/app.tar.gz")
	if err != nil {
		t.Fatalf("ParseAbsRemotePath: %v", err)
	}

	root, dest, err := xferpolicy.AnchorOperatorDownloadFor(cwd, remote, "../out.tar.gz", pathalg.LocalPathFlavorPOSIX, errSentinel)
	if err != nil || root.String() != "/home/ops/work" || dest.String() != "out.tar.gz" {
		t.Fatalf("AnchorOperatorDownloadFor(../out.tar.gz) = (%q, %q, %v)", root.String(), dest.String(), err)
	}

	rootDir, destDir, err := xferpolicy.AnchorOperatorDownloadFor(cwd, remote, "../drop/", pathalg.LocalPathFlavorPOSIX, errSentinel)
	if err != nil || rootDir.String() != "/home/ops/work/drop" || destDir.String() != "app.tar.gz" {
		t.Fatalf("AnchorOperatorDownloadFor(../drop/) = (%q, %q, %v)", rootDir.String(), destDir.String(), err)
	}

	rRoot, rDest, err := xferpolicy.AnchorRecursiveSourceFor(cwd, "../sibling", pathalg.LocalPathFlavorPOSIX, errSentinel)
	if err != nil || rRoot.String() != "/home/ops/work" || rDest.String() != "sibling" {
		t.Fatalf("AnchorRecursiveSourceFor(../sibling) = (%q, %q, %v)", rRoot.String(), rDest.String(), err)
	}

	dotRoot, dotDest, err := xferpolicy.AnchorRecursiveSourceFor(cwd, ".", pathalg.LocalPathFlavorPOSIX, errSentinel)
	if err != nil || dotRoot.String() != "/home/ops/work" || dotDest.String() != "sub" {
		t.Fatalf("AnchorRecursiveSourceFor(.) = (%q, %q, %v)", dotRoot.String(), dotDest.String(), err)
	}

	relCwd, err := pathalg.ParseLocalDirFor(".", pathalg.LocalPathFlavorPOSIX)
	if err != nil {
		t.Fatalf("ParseLocalDirFor(.): %v", err)
	}
	if _, _, err := xferpolicy.AnchorRecursiveSourceFor(relCwd, ".", pathalg.LocalPathFlavorPOSIX, errSentinel); !errors.Is(err, errSentinel) {
		t.Fatalf("相对工作目录下递归上传 . 应失败关闭，实际=%v", err)
	}
}
