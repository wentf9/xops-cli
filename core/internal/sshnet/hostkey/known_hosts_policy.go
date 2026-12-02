package hostkey

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/ports"
)

// HandlesVerifyHostKeyDNS 报告当前 KnownHostsDB 是否已注入 DNSResolver 并在 VerifyHostKeyWithPolicy 中执行 SSHFP 核验。
// 未初始化或未注入 DNSResolver 时返回 false，以便上层拨号器在保留全局 known_hosts 校验的同时回退自身 DNSResolver 核验 SSHFP。
func (db *KnownHostsDB) HandlesVerifyHostKeyDNS() bool {
	return db != nil && db.valid && db.dnsResolver != nil
}

// PreferredAlgorithmsWithGlobal 同时读取用户 known_hosts（受旁路锁保护）与只读全局 global_known_hosts_file
// （经 ScopedRootFS 拆解无锁读取，缺失时安全忽略），返回指定端点的去重有序偏好主机密钥算法列表。
func (db *KnownHostsDB) PreferredAlgorithmsWithGlobal(
	ctx context.Context,
	endpoint netaddr.Endpoint,
	userKnownHosts option.KnownHostsList,
	globalKnownHosts option.KnownHostsList,
) ([]string, error) {
	if err := db.checkCall(ctx, endpoint.IsValid()); err != nil {
		return nil, err
	}
	entries, err := db.loadCombinedSnapshots(ctx, endpoint, userKnownHosts, globalKnownHosts)
	if err != nil {
		return nil, err
	}
	return collectPreferredAlgorithms(entries, endpoint), nil
}

// VerifyHostKeyWithPolicy 联合读取用户与只读全局 known_hosts 快照，并按 OpenSSH VerifyHostKeyDNS 策略
// （no / yes / ask）受控触发 DNSSEC SSHFP 核验（严禁绕过 osboundary 或在只读全局目录创建旁路锁）。
func (db *KnownHostsDB) VerifyHostKeyWithPolicy(
	ctx context.Context,
	req ports.HostTrustRequest,
	globalKnownHosts option.KnownHostsList,
	verifyDNS option.VerifyHostKeyDNSMode,
) (ports.HostTrustCheck, error) {
	var zero ports.HostTrustCheck
	if err := db.checkCall(ctx, req.IsValid()); err != nil {
		return zero, err
	}
	entries, err := db.loadCombinedSnapshots(ctx, req.Endpoint(), req.KnownHosts(), globalKnownHosts)
	if err != nil {
		return zero, err
	}
	db.emitDiag(ctx, 2, req.Endpoint().String(),
		fmt.Sprintf("loaded %d known_hosts entry(s) for host key verification", len(entries)))
	spec := db.evaluateHostTrust(req, entries)
	if err := db.applySSHFPPolicy(ctx, req, verifyDNS, &spec); err != nil {
		return zero, err
	}
	chk, err := ports.NewHostTrustCheck(spec)
	if err != nil {
		return zero, err
	}
	db.emitDiag(ctx, 1, req.Endpoint().String(),
		fmt.Sprintf("verified host key %s (%s): status=%s", req.Presented().Algorithm(), req.Presented().Fingerprint(), chk.Status()))
	return chk, nil
}

// RecordHostKeyWithHash 仅向用户首个可写 known_hosts 文件原子写入新主机记录（绝不写入只读全局文件）；
// 当 db.hashHostnames 或单次策略 hashHostnames 为 true 时，按 OpenSSH HMAC-SHA1 |1|<salt>|<hash> 哈希格式落盘。
func (db *KnownHostsDB) RecordHostKeyWithHash(
	ctx context.Context,
	endpoint netaddr.Endpoint,
	key ports.PublicKeyInfo,
	knownHosts option.KnownHostsList,
	hashHostnames bool,
) error {
	if err := db.checkCall(ctx, endpoint.IsValid() && key.IsValid()); err != nil {
		return err
	}
	if isHostCertificateAlgorithm(key.Algorithm()) {
		return domi18n.EF(ports.ErrInvalidArgument, domi18n.KeyHostKeyCertTOFU, domi18n.BoundStr("key", key.Algorithm()))
	}
	targets, err := db.resolveTargets(endpoint, knownHosts)
	if err != nil || len(targets) == 0 {
		return err
	}
	target := targets[0]
	if err := db.ensureTargetDir(target.dir); err != nil {
		return err
	}
	effectiveHash := db.hashHostnames || hashHostnames
	if err := db.rootFS.WithRoot(target.dir, func(root ports.RootHandle) error {
		return db.recordInRoot(ctx, root, target.dest, endpoint, key, effectiveHash)
	}); err != nil {
		return err
	}
	db.emitDiag(ctx, 1, endpoint.String(),
		fmt.Sprintf("recorded host key %s (%s) hashed=%t", key.Algorithm(), key.Fingerprint(), effectiveHash))
	return nil
}

func (db *KnownHostsDB) hashEntropy() io.Reader {
	if db.entropy != nil {
		return db.entropy
	}
	return rand.Reader
}

func (db *KnownHostsDB) applySSHFPPolicy(
	ctx context.Context,
	req ports.HostTrustRequest,
	verifyDNS option.VerifyHostKeyDNSMode,
	spec *ports.HostTrustCheckSpec,
) error {
	if spec.Status != ports.HostTrustUnknown || isHostCertificateAlgorithm(req.Presented().Algorithm()) || db.dnsResolver == nil {
		return nil
	}
	if verifyDNS != option.VerifyHostKeyDNSYes && verifyDNS != option.VerifyHostKeyDNSAsk {
		return nil
	}
	verdict, err := db.verifyViaSSHFP(ctx, req.Endpoint().Host(), req.Presented())
	if err != nil {
		return err
	}
	switch verdict {
	case sshfpMatched:
		db.emitDiag(ctx, 2, req.Endpoint().String(), "DNSSEC-authenticated SSHFP record matched presented host key")
		if verifyDNS == option.VerifyHostKeyDNSYes {
			spec.Status = ports.HostTrustTrusted
			spec.Reason = "verified via DNSSEC-authenticated SSHFP"
		} else {
			spec.Reason = "matched DNSSEC-authenticated SSHFP (confirmation required)"
		}
	case sshfpMismatch:
		db.emitDiag(ctx, 1, req.Endpoint().String(), "DNSSEC-authenticated SSHFP record conflicted with presented host key")
		spec.Status = ports.HostTrustMismatch
		spec.Reason = "presented host key conflicts with DNSSEC-authenticated SSHFP"
	}
	return nil
}

func (db *KnownHostsDB) loadCombinedSnapshots(
	ctx context.Context,
	endpoint netaddr.Endpoint,
	userKnownHosts option.KnownHostsList,
	globalKnownHosts option.KnownHostsList,
) ([]parsedEntry, error) {
	userEntries, err := db.loadAllSnapshots(ctx, endpoint, userKnownHosts)
	if err != nil {
		return nil, err
	}
	globalEntries, err := db.loadGlobalSnapshots(ctx, endpoint, globalKnownHosts)
	if err != nil {
		return nil, err
	}
	if len(globalEntries) == 0 {
		return userEntries, nil
	}
	combined := make([]parsedEntry, 0, len(userEntries)+len(globalEntries))
	combined = append(combined, userEntries...)
	combined = append(combined, globalEntries...)
	return combined, nil
}

// loadGlobalSnapshots 以纯只读方式（不创建旁路锁、不修改目录）经 ScopedRootFS 拆解读取全局 known_hosts 文件；
// 目录或目标文件缺失时安全忽略并兜底返回空切片，软链与超限等安全违例仍严格失败关闭。
func (db *KnownHostsDB) loadGlobalSnapshots(
	ctx context.Context,
	endpoint netaddr.Endpoint,
	globalKnownHosts option.KnownHostsList,
) ([]parsedEntry, error) {
	effective := globalKnownHosts
	if effective.IsUnset() {
		effective = db.globalKnownHosts
	}
	if effective.IsUnset() || effective.IsDisabled() {
		return nil, nil
	}
	targets, err := db.resolveGlobalTargets(endpoint, effective)
	if err != nil || len(targets) == 0 {
		return nil, err
	}
	var all []parsedEntry
	for _, target := range targets {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		entries, rErr := db.loadReadOnlySingleSnapshot(target)
		if rErr != nil {
			return nil, rErr
		}
		all = append(all, entries...)
	}
	return all, nil
}

func (db *KnownHostsDB) resolveGlobalTargets(ep netaddr.Endpoint, list option.KnownHostsList) ([]knownHostsTarget, error) {
	items := list.Items()
	targets := make([]knownHostsTarget, 0, len(items))
	for _, entry := range items {
		t, skip, err := db.resolveOneTarget(ep, entry)
		if err != nil {
			return nil, err
		}
		if !skip {
			targets = append(targets, t)
		}
	}
	return targets, nil
}

func (db *KnownHostsDB) loadReadOnlySingleSnapshot(target knownHostsTarget) ([]parsedEntry, error) {
	var raw []byte
	err := db.rootFS.WithRoot(target.dir, func(root ports.RootHandle) error {
		if _, stErr := root.Lstat(target.dest); errors.Is(stErr, ports.ErrNotFound) {
			return nil
		} else if stErr != nil {
			return stErr
		}
		var rErr error
		raw, rErr = readSnapshotOrEmpty(root, target.dest, db.readLimits)
		return rErr
	})
	if errors.Is(err, ports.ErrNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return parseKnownHostsSnapshot(raw), nil
}
