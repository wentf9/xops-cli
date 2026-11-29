package keysigner

import (
	"fmt"

	"golang.org/x/crypto/ssh"

	"github.com/wentf9/xops-cli/core/domain/inventory"
)

// agentIndex 将 ssh-agent 列举条目按普通私钥与证书条目分离索引，
// 避免代理中先列出的旧/过期证书遮蔽普通代理私钥或本地私钥与新 CertificateFile/<key>-cert.pub 的配对。
type agentIndex struct {
	plainByFP map[string]AgentKeyEntry
	certsByFP map[string][]AgentKeyEntry
}

func indexAgentEntries(entries []AgentKeyEntry) agentIndex {
	idx := agentIndex{
		plainByFP: make(map[string]AgentKeyEntry, len(entries)),
		certsByFP: make(map[string][]AgentKeyEntry, len(entries)),
	}
	for _, e := range entries {
		if e.IsCert {
			if e.BaseFP.IsValid() {
				key := e.BaseFP.String()
				idx.certsByFP[key] = append(idx.certsByFP[key], e)
			}
			continue
		}
		recordPlainAgentEntry(idx.plainByFP, e.BaseFP, e)
		recordPlainAgentEntry(idx.plainByFP, e.FP, e)
	}
	return idx
}

func recordPlainAgentEntry(dst map[string]AgentKeyEntry, fp inventory.KeyFingerprint, e AgentKeyEntry) {
	if !fp.IsValid() {
		return
	}
	key := fp.String()
	if _, exists := dst[key]; !exists {
		dst[key] = e
	}
}

func (st *pubkeyPipelineState) matchingDiskCerts(baseFP inventory.KeyFingerprint) []*ssh.Certificate {
	if !baseFP.IsValid() || len(st.certs) == 0 {
		return nil
	}
	var out []*ssh.Certificate
	for _, cert := range st.certs {
		if cert != nil && cert.Key != nil && FingerprintOfSSHKey(cert.Key).Equal(baseFP) {
			out = append(out, cert)
		}
	}
	return out
}

func (st *pubkeyPipelineState) addEagerWithDiskCerts(baseSigner ssh.Signer, baseFP inventory.KeyFingerprint, source string) {
	certs := st.matchingDiskCerts(baseFP)
	if len(certs) == 0 {
		st.addEagerSigner(baseSigner, source)
		return
	}
	attached := false
	for _, cert := range certs {
		if wrapped, err := ssh.NewCertSigner(cert, baseSigner); err == nil {
			st.addEagerSigner(wrapped, source)
			attached = true
		}
	}
	if !attached {
		st.addEagerSigner(baseSigner, source)
	}
}

// emitAgentMatchedForBaseFP 尝试使用 ssh-agent 为指定底层密钥指纹产出签名器：
//   - 若代理持有普通私钥条目 plainByFP[baseFP]：优先与全部磁盘证书配对并产出（后附代理自有证书），返回 true（免触碰/免弹窗本地私钥）；
//   - 若代理仅持有证书条目 certsByFP[baseFP]：仅当无未覆盖的新磁盘证书时产出代理证书并返回 true；
//     若存在代理未覆盖的新磁盘证书（例如代理仅含过期旧证、磁盘含新 CertificateFile/-cert.pub），返回 false 让本地私钥/惰性签名器配对新证。
func (st *pubkeyPipelineState) emitAgentMatchedForBaseFP(baseFP inventory.KeyFingerprint, source string) bool {
	if !baseFP.IsValid() {
		return false
	}
	fpKey := baseFP.String()
	diskCerts := st.matchingDiskCerts(baseFP)
	agentCerts := st.agentIdx.certsByFP[fpKey]
	if plainAg, hasPlain := st.agentIdx.plainByFP[fpKey]; hasPlain {
		if len(diskCerts) > 0 {
			st.addEagerWithDiskCerts(plainAg.Signer, baseFP, source)
			for _, ac := range agentCerts {
				st.addEagerSigner(ac.Signer, source)
			}
			return true
		}
		for _, ac := range agentCerts {
			st.addEagerSigner(ac.Signer, source)
		}
		st.addEagerSigner(plainAg.Signer, source)
		return true
	}
	if len(agentCerts) == 0 {
		return false
	}
	if len(diskCerts) > 0 && !allDiskCertsInAgent(diskCerts, agentCerts) {
		return false
	}
	for _, ac := range agentCerts {
		st.addEagerSigner(ac.Signer, source)
	}
	return true
}

func allDiskCertsInAgent(diskCerts []*ssh.Certificate, agentCerts []AgentKeyEntry) bool {
	for _, dc := range diskCerts {
		dcFP := FingerprintOfSSHKey(dc)
		found := false
		for _, ac := range agentCerts {
			if ac.FP.Equal(dcFP) {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	return true
}

func (st *pubkeyPipelineState) emitAgentCertsFallback(pub ssh.PublicKey, baseFP inventory.KeyFingerprint, source string) {
	if baseFP.IsValid() {
		for _, ac := range st.agentIdx.certsByFP[baseFP.String()] {
			st.addEagerSigner(ac.Signer, source)
		}
	}
	if pubFP := FingerprintOfSSHKey(pub); pubFP.IsValid() {
		if ag, ok := st.agentIdx.plainByFP[pubFP.String()]; ok {
			st.addEagerSigner(ag.Signer, source)
		}
	}
}

func (st *pubkeyPipelineState) appendAgentSigners(filterIdentitiesOnly, emitFilterDiag bool) {
	matched := 0
	for _, ag := range st.in.AgentEntries {
		if filterIdentitiesOnly && !st.isAgentAllowed(ag) {
			continue
		}
		matched++
		st.emitSingleAgentEntry(ag, "agent")
	}
	if emitFilterDiag && st.in.IdentitiesOnly && len(st.in.AgentEntries) > 0 {
		st.emitDiag(2, fmt.Sprintf("IdentitiesOnly filtered ssh-agent keys: %d/%d allowed", matched, len(st.in.AgentEntries)))
	}
}

func (st *pubkeyPipelineState) emitSingleAgentEntry(ag AgentKeyEntry, source string) {
	if !ag.IsCert {
		st.addEagerWithDiskCerts(ag.Signer, ag.BaseFP, source)
		return
	}
	// 当代理先列出旧/过期证书且同代理亦持有普通底层私钥时，优先将新磁盘证书与普通代理私钥配对产出。
	if ag.BaseFP.IsValid() && len(st.matchingDiskCerts(ag.BaseFP)) > 0 {
		if plainAg, hasPlain := st.agentIdx.plainByFP[ag.BaseFP.String()]; hasPlain {
			st.addEagerWithDiskCerts(plainAg.Signer, ag.BaseFP, source)
		}
	}
	st.addEagerSigner(ag.Signer, source)
}

func (st *pubkeyPipelineState) isAgentAllowed(ag AgentKeyEntry) bool {
	return (ag.FP.IsValid() && st.allowedFPs[ag.FP.String()]) ||
		(ag.BaseFP.IsValid() && st.allowedFPs[ag.BaseFP.String()])
}
