package engineutil_test

import (
	"crypto/sha256"
	"testing"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/engine/internal/engineutil"
	"github.com/wentf9/xops-cli/core/ports"
)

func mustTestKP(t *testing.T, raw string) inventory.KeyPathSpec {
	t.Helper()
	kp, err := inventory.ParseKeyPathSpec(raw)
	if err != nil {
		t.Fatalf("ParseKeyPathSpec(%s): %v", raw, err)
	}
	return kp
}

func mustTestCert(t *testing.T, raw string) inventory.CertPathSpec {
	t.Helper()
	cp, err := inventory.ParseCertPathSpec(raw)
	if err != nil {
		t.Fatalf("ParseCertPathSpec(%s): %v", raw, err)
	}
	return cp
}

func mustTestRef(t *testing.T, raw string) secret.Ref {
	t.Helper()
	ref, err := secret.ParseRef(raw)
	if err != nil {
		t.Fatalf("ParseRef(%s): %v", raw, err)
	}
	return ref
}

func testFP(seed string) inventory.KeyFingerprint {
	return inventory.KeyFingerprintFromSHA256(sha256.Sum256([]byte(seed)))
}

func TestMergeVerifiedAuth_MultiKeySplitAndCompositeFlatten(t *testing.T) {
	defer goleak.VerifyNone(t)

	kpA, kpB := mustTestKP(t, "~/.ssh/id_a"), mustTestKP(t, "~/.ssh/id_b")
	cert := mustTestCert(t, "~/.ssh/id_shared-cert.pub")
	refA, refB := mustTestRef(t, "vault/pass-a"), mustTestRef(t, "vault/pass-b")
	fpA, fpB := testFP("key-a"), testFP("key-b")
	metaA := ports.VerifiedConnectionMeta{AuthKind: ports.VerifiedAuthKeyPassphrase, KeyPath: kpA.String(), KeyFingerprint: fpA}
	metaB := ports.VerifiedConnectionMeta{AuthKind: ports.VerifiedAuthKeyPassphrase, KeyPath: kpB.String(), KeyFingerprint: fpB}

	assertSingleKeyInPlaceBind(t, kpB, cert, metaB, refB, fpB)
	multiPK, err := inventory.NewAuthPrivateKey(algebraic.NewNonEmpty(kpA, kpB), algebraic.None[inventory.KeyPassphraseBinding](), []inventory.CertPathSpec{cert})
	if err != nil {
		t.Fatalf("NewAuthPrivateKey(multi): %v", err)
	}
	assertTopLevelMultiKeySplit(t, multiPK, metaB, refB, fpB, kpB.String(), kpA.String())
	assertCompositeMultiKeySplitAndRebind(t, multiPK, metaA, metaB, refA, refB, fpA, fpB, kpA.String(), kpB.String())
}

func assertSingleKeyInPlaceBind(t *testing.T, kpB inventory.KeyPathSpec, cert inventory.CertPathSpec, metaB ports.VerifiedConnectionMeta, refB secret.Ref, fpB inventory.KeyFingerprint) {
	t.Helper()
	singlePK, err := inventory.NewAuthPrivateKey(algebraic.NewNonEmpty(kpB), algebraic.None[inventory.KeyPassphraseBinding](), []inventory.CertPathSpec{cert})
	if err != nil {
		t.Fatalf("NewAuthPrivateKey(single): %v", err)
	}
	mergedSingle, err := engineutil.MergeVerifiedAuth(singlePK, metaB, refB)
	if err != nil {
		t.Fatalf("MergeVerifiedAuth(single): %v", err)
	}
	gotSingle, ok := mergedSingle.(*inventory.AuthPrivateKey)
	if !ok || len(gotSingle.KeyPaths().Slice()) != 1 || len(gotSingle.CertPaths()) != 1 {
		t.Fatalf("单键应就地更新并保留 CertPaths: got=%#v", mergedSingle)
	}
	if pb, has := gotSingle.Passphrase().Get(); !has || !pb.PassphraseRef().Equal(refB) || !pb.KeyFingerprint().Equal(fpB) {
		t.Fatalf("单键 PassphraseBinding 失配: has=%v pb=%v", has, pb)
	}
}

func assertTopLevelMultiKeySplit(t *testing.T, multiPK *inventory.AuthPrivateKey, metaB ports.VerifiedConnectionMeta, refB secret.Ref, fpB inventory.KeyFingerprint, pathB, pathA string) {
	t.Helper()
	mergedMulti, err := engineutil.MergeVerifiedAuth(multiPK, metaB, refB)
	if err != nil {
		t.Fatalf("MergeVerifiedAuth(multi): %v", err)
	}
	comp, ok := mergedMulti.(*inventory.AuthComposite)
	if !ok || len(comp.Methods()) != 2 {
		t.Fatalf("多键拆分后期望含 2 项的 AuthComposite，实际=%#v", mergedMulti)
	}
	assertSplitPair(t, comp.Methods()[0], comp.Methods()[1], pathB, refB, fpB, pathA, 1)
}

func assertCompositeMultiKeySplitAndRebind(
	t *testing.T,
	multiPK *inventory.AuthPrivateKey,
	metaA, metaB ports.VerifiedConnectionMeta,
	refA, refB secret.Ref,
	fpA, fpB inventory.KeyFingerprint,
	pathA, pathB string,
) {
	t.Helper()
	agentAuth, _ := inventory.NewAuthAgent(algebraic.None[inventory.AgentSpec]())
	origComp, _ := inventory.NewAuthComposite(algebraic.NewNonEmpty[inventory.AuthMethod](multiPK, agentAuth))
	compAfterB, err := engineutil.MergeVerifiedAuth(origComp, metaB, refB)
	if err != nil {
		t.Fatalf("MergeVerifiedAuth(composite B): %v", err)
	}
	cB, ok := compAfterB.(*inventory.AuthComposite)
	if !ok || len(cB.Methods()) != 3 {
		t.Fatalf("复合多键应平铺为 3 项 AuthComposite，实际=%#v", compAfterB)
	}
	assertSplitPair(t, cB.Methods()[0], cB.Methods()[1], pathB, refB, fpB, pathA, 1)
	if _, isAgent := cB.Methods()[2].(*inventory.AuthAgent); !isAgent {
		t.Fatalf("第 3 项应保留 AuthAgent，实际=%#v", cB.Methods()[2])
	}
	compAfterA, err := engineutil.MergeVerifiedAuth(cB, metaA, refA)
	if err != nil {
		t.Fatalf("MergeVerifiedAuth(composite A): %v", err)
	}
	cA, ok := compAfterA.(*inventory.AuthComposite)
	if !ok || len(cA.Methods()) != 3 {
		t.Fatalf("续绑 keyA 后期望保持 3 项平铺 AuthComposite，实际=%#v", compAfterA)
	}
	boundA, ok := cA.Methods()[1].(*inventory.AuthPrivateKey)
	if !ok || len(boundA.KeyPaths().Slice()) != 1 {
		t.Fatalf("续绑 keyA 应就地更新单键槽位，实际=%#v", cA.Methods()[1])
	}
	if pb, has := boundA.Passphrase().Get(); !has || !pb.PassphraseRef().Equal(refA) || !pb.KeyFingerprint().Equal(fpA) {
		t.Fatalf("续绑 keyA PassphraseBinding 失配: has=%v pb=%v", has, pb)
	}
}

func assertSplitPair(
	t *testing.T,
	first, second inventory.AuthMethod,
	wantBoundPath string,
	wantRef secret.Ref,
	wantFP inventory.KeyFingerprint,
	wantRestPath string,
	wantCerts int,
) {
	t.Helper()
	bound, ok1 := first.(*inventory.AuthPrivateKey)
	rest, ok2 := second.(*inventory.AuthPrivateKey)
	if !ok1 || !ok2 {
		t.Fatalf("拆分结果必须为两项 *AuthPrivateKey: first=%#v second=%#v", first, second)
	}
	bPaths, rPaths := bound.KeyPaths().Slice(), rest.KeyPaths().Slice()
	if len(bPaths) != 1 || bPaths[0].String() != wantBoundPath || len(bound.CertPaths()) != wantCerts {
		t.Fatalf("已绑定分支失配: paths=%v certs=%d", bPaths, len(bound.CertPaths()))
	}
	if pb, has := bound.Passphrase().Get(); !has || !pb.PassphraseRef().Equal(wantRef) || !pb.KeyFingerprint().Equal(wantFP) {
		t.Fatalf("已绑定分支 PassphraseBinding 失配: has=%v pb=%v", has, pb)
	}
	if len(rPaths) != 1 || rPaths[0].String() != wantRestPath || rest.Passphrase().IsSome() || len(rest.CertPaths()) != wantCerts {
		t.Fatalf("未绑定剩余分支失配: paths=%v pass=%v certs=%d", rPaths, rest.Passphrase(), len(rest.CertPaths()))
	}
}

func TestMergeVerifiedAuth_H3_PreserveSiblingPassphraseNestedCompositeAndPrepend(t *testing.T) {
	defer goleak.VerifyNone(t)
	assertH3MultiKeySiblingPreserved(t)
	assertH3NestedCompositeRecursive(t)
	assertH3PathSpellingPrepended(t)
}

func assertH3MultiKeySiblingPreserved(t *testing.T) {
	t.Helper()
	kpA, kpB := mustTestKP(t, "~/.ssh/id_a"), mustTestKP(t, "~/.ssh/id_b")
	refA, refA2, refB := mustTestRef(t, "vault/pass-a"), mustTestRef(t, "vault/pass-a-new"), mustTestRef(t, "vault/pass-b")
	fpA, fpB := testFP("key-a"), testFP("key-b")
	pbA, _ := inventory.NewKeyPassphraseBinding(refA, fpA)
	pbB, _ := inventory.NewKeyPassphraseBinding(refB, fpB)

	multiWithB, _ := inventory.NewAuthPrivateKey(algebraic.NewNonEmpty(kpA, kpB), algebraic.Some(pbB), nil)
	metaA := ports.VerifiedConnectionMeta{AuthKind: ports.VerifiedAuthKeyPassphrase, KeyPath: kpA.String(), KeyFingerprint: fpA}
	if replaced := engineutil.FindReplacedAuthRefs(multiWithB, metaA); len(replaced) != 0 {
		t.Fatalf("HIGH #3 回归：不同指纹兄弟绑定不得纳入替换 GC: got=%v", replaced)
	}
	mergedDiffFP, err := engineutil.MergeVerifiedAuth(multiWithB, metaA, refA)
	if err != nil {
		t.Fatalf("MergeVerifiedAuth(multiWithB): %v", err)
	}
	compDiff, ok := mergedDiffFP.(*inventory.AuthComposite)
	if !ok || len(compDiff.Methods()) != 2 {
		t.Fatalf("期望 2 项拆分 AuthComposite，实际=%#v", mergedDiffFP)
	}
	restKeepB, ok := compDiff.Methods()[1].(*inventory.AuthPrivateKey)
	if !ok {
		t.Fatalf("次项应为 *AuthPrivateKey，实际=%#v", compDiff.Methods()[1])
	}
	if gotPB, has := restKeepB.Passphrase().Get(); !has || !gotPB.PassphraseRef().Equal(refB) || !gotPB.KeyFingerprint().Equal(fpB) {
		t.Fatalf("HIGH #3 回归：rest 必须保留原 pbB: has=%v got=%v", has, gotPB)
	}

	multiWithA, _ := inventory.NewAuthPrivateKey(algebraic.NewNonEmpty(kpA, kpB), algebraic.Some(pbA), nil)
	if replaced := engineutil.FindReplacedAuthRefs(multiWithA, metaA); len(replaced) != 1 || !replaced[0].Equal(refA) {
		t.Fatalf("HIGH #3 回归：同指纹多键轮换应回收 refA，实际=%v", replaced)
	}
	mergedSameFP, err := engineutil.MergeVerifiedAuth(multiWithA, metaA, refA2)
	if err != nil {
		t.Fatalf("MergeVerifiedAuth(multiWithA): %v", err)
	}
	assertSplitPair(t, mergedSameFP.(*inventory.AuthComposite).Methods()[0], mergedSameFP.(*inventory.AuthComposite).Methods()[1],
		kpA.String(), refA2, fpA, kpB.String(), 0)
}

func assertH3NestedCompositeRecursive(t *testing.T) {
	t.Helper()
	kpA := mustTestKP(t, "~/.ssh/id_a")
	refA, refA2 := mustTestRef(t, "vault/pass-a"), mustTestRef(t, "vault/pass-a-new")
	fpA := testFP("key-a")
	pbA, _ := inventory.NewKeyPassphraseBinding(refA, fpA)
	metaA := ports.VerifiedConnectionMeta{AuthKind: ports.VerifiedAuthKeyPassphrase, KeyPath: kpA.String(), KeyFingerprint: fpA}

	pwOld1, _ := inventory.NewAuthPassword(mustTestRef(t, "vault/pw-1"))
	pwOld2, _ := inventory.NewAuthPassword(mustTestRef(t, "vault/pw-2"))
	pkLeaf1, _ := inventory.NewAuthPrivateKey(algebraic.NewNonEmpty(kpA), algebraic.Some(pbA), nil)
	pkLeaf2, _ := inventory.NewAuthPrivateKey(algebraic.NewNonEmpty(kpA), algebraic.None[inventory.KeyPassphraseBinding](), nil)
	innerComp, _ := inventory.NewAuthComposite(algebraic.NewNonEmpty[inventory.AuthMethod](pwOld2, pkLeaf2))
	outerComp, _ := inventory.NewAuthComposite(algebraic.NewNonEmpty[inventory.AuthMethod](pwOld1, pkLeaf1, innerComp))

	metaPW := ports.VerifiedConnectionMeta{AuthKind: ports.VerifiedAuthPassword}
	if pwRefs := engineutil.FindReplacedAuthRefs(outerComp, metaPW); len(pwRefs) != 2 {
		t.Fatalf("HIGH #3 回归：嵌套复合认证密码替换应收集全部 2 处旧密码引用，实际=%v", pwRefs)
	}
	refPWNew := mustTestRef(t, "vault/pw-new")
	mergedPW, err := engineutil.MergeVerifiedAuth(outerComp, metaPW, refPWNew)
	if err != nil {
		t.Fatalf("MergeVerifiedAuth(nested pw): %v", err)
	}
	outerAfterPW := mergedPW.(*inventory.AuthComposite)
	innerAfterPW := outerAfterPW.Methods()[2].(*inventory.AuthComposite)
	p1, _ := outerAfterPW.Methods()[0].(*inventory.AuthPassword).PasswordRef().Get()
	p2, _ := innerAfterPW.Methods()[0].(*inventory.AuthPassword).PasswordRef().Get()
	if !p1.Equal(refPWNew) || !p2.Equal(refPWNew) {
		t.Fatalf("HIGH #3 回归：嵌套 AuthComposite 两处 AuthPassword 均须替换为新引用: p1=%s p2=%s", p1, p2)
	}

	if pkRefs := engineutil.FindReplacedAuthRefs(outerComp, metaA); len(pkRefs) != 1 || !pkRefs[0].Equal(refA) {
		t.Fatalf("HIGH #3 回归：嵌套复合认证私钥替换应收集 refA，实际=%v", pkRefs)
	}
	mergedNestedPK, err := engineutil.MergeVerifiedAuth(outerComp, metaA, refA2)
	if err != nil {
		t.Fatalf("MergeVerifiedAuth(nested pk): %v", err)
	}
	innerAfterPK := mergedNestedPK.(*inventory.AuthComposite).Methods()[2].(*inventory.AuthComposite)
	leaf2After, ok := innerAfterPK.Methods()[1].(*inventory.AuthPrivateKey)
	if !ok {
		t.Fatalf("内层叶节点应为 *AuthPrivateKey: %#v", innerAfterPK.Methods()[1])
	}
	if pb2, has := leaf2After.Passphrase().Get(); !has || !pb2.PassphraseRef().Equal(refA2) {
		t.Fatalf("HIGH #3 回归：嵌套内层匹配 AuthPrivateKey 必须同步绑定新口令: has=%v pb=%v", has, pb2)
	}
}

func assertH3PathSpellingPrepended(t *testing.T) {
	t.Helper()
	kpA, kpAbsA := mustTestKP(t, "~/.ssh/id_a"), mustTestKP(t, "/home/u/.ssh/id_a")
	refA, fpA := mustTestRef(t, "vault/pass-a"), testFP("key-a")
	unboundTilde, _ := inventory.NewAuthPrivateKey(algebraic.NewNonEmpty(kpA), algebraic.None[inventory.KeyPassphraseBinding](), nil)
	metaAbsA := ports.VerifiedConnectionMeta{AuthKind: ports.VerifiedAuthKeyPassphrase, KeyPath: kpAbsA.String(), KeyFingerprint: fpA}

	prependedLeaf, err := engineutil.MergeVerifiedAuth(unboundTilde, metaAbsA, refA)
	if err != nil {
		t.Fatalf("MergeVerifiedAuth(prepend leaf): %v", err)
	}
	firstPK, ok := prependedLeaf.(*inventory.AuthComposite).Methods()[0].(*inventory.AuthPrivateKey)
	if !ok || firstPK.KeyPaths().Slice()[0].String() != kpAbsA.String() || firstPK.Passphrase().IsNone() {
		t.Fatalf("HIGH #3 回归：单叶路径差异追加的新绑定私钥必须位于首位，实际=%#v", prependedLeaf)
	}

	agentAuth, _ := inventory.NewAuthAgent(algebraic.None[inventory.AgentSpec]())
	compUnbound, _ := inventory.NewAuthComposite(algebraic.NewNonEmpty[inventory.AuthMethod](agentAuth, unboundTilde))
	prependedComp, err := engineutil.MergeVerifiedAuth(compUnbound, metaAbsA, refA)
	if err != nil {
		t.Fatalf("MergeVerifiedAuth(prepend composite): %v", err)
	}
	firstCompPK, ok := prependedComp.(*inventory.AuthComposite).Methods()[0].(*inventory.AuthPrivateKey)
	if !ok || firstCompPK.KeyPaths().Slice()[0].String() != kpAbsA.String() || firstCompPK.Passphrase().IsNone() {
		t.Fatalf("HIGH #3 回归：复合路径差异追加的新绑定私钥必须位于首位，实际=%#v", prependedComp)
	}
}

func TestResolveOrAllocateAdHocHost_M13_RejectsSyncedAndAliasedReuse(t *testing.T) {
	defer goleak.VerifyNone(t)
	ep, _ := netaddr.ParseEndpoint("10.88.0.1:22")
	ss, _ := inventory.NewSyncSource(inventory.SyncSourceSpec{Format: "openssh", SourceKey: "ssh-cfg", ExternalID: "synced-h"})
	al, _ := inventory.ParseAlias("edge-alias")

	hSyncID, _ := inventory.ParseHostID("host-synced")
	hSync, _ := inventory.NewHost(inventory.HostSpec{ID: hSyncID, Endpoint: ep, SyncSource: algebraic.Some(ss)})
	hAliasID, _ := inventory.ParseHostID("host-aliased")
	hAlias, _ := inventory.NewHost(inventory.HostSpec{ID: hAliasID, Endpoint: ep, Aliases: []inventory.Alias{al}})
	hCleanID, _ := inventory.ParseHostID("host-clean")
	hClean, _ := inventory.NewHost(inventory.HostSpec{ID: hCleanID, Endpoint: ep})
	hosts := []inventory.Host{hSync, hAlias, hClean}

	nSync, _ := inventory.ParseNodeID("synced")
	_, gotSyncID, err := engineutil.ResolveOrAllocateAdHocHost(hosts, nSync, false, ep)
	if err != nil || gotSyncID.String() != "host-synced-2" {
		t.Fatalf("M13 回归：SyncSource Host 不得自动复用: err=%v got=%s", err, gotSyncID)
	}
	nAlias, _ := inventory.ParseNodeID("aliased")
	_, gotAliasID, err := engineutil.ResolveOrAllocateAdHocHost(hosts, nAlias, false, ep)
	if err != nil || gotAliasID.String() != "host-aliased-2" {
		t.Fatalf("M13 回归：含 Aliases 的 Host 不得自动复用: err=%v got=%s", err, gotAliasID)
	}
	nClean, _ := inventory.ParseNodeID("clean")
	_, gotCleanID, err := engineutil.ResolveOrAllocateAdHocHost(hosts, nClean, false, ep)
	if err != nil || gotCleanID.String() != "host-clean" {
		t.Fatalf("无 SyncSource 且无 Aliases 的同端点 Host 应复用: err=%v got=%s", err, gotCleanID)
	}
}
