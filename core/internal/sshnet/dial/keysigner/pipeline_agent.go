package keysigner

import (
	"fmt"

	"golang.org/x/crypto/ssh"

	"github.com/wentf9/xops-cli/core/domain/inventory"
)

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
	st.addEagerWithDiskCertsForPath(baseSigner, baseFP, source, "")
}

func (st *pubkeyPipelineState) addEagerWithDiskCertsForPath(baseSigner ssh.Signer, baseFP inventory.KeyFingerprint, source, keyPath string) {
	certs := st.matchingDiskCerts(baseFP)
	if len(certs) == 0 {
		st.addEagerSignerForPath(baseSigner, source, keyPath, baseFP)
		return
	}
	attached := false
	for _, cert := range certs {
		if wrapped, err := ssh.NewCertSigner(cert, baseSigner); err == nil {
			st.addEagerSignerForPath(wrapped, source, keyPath, baseFP)
			attached = true
		}
	}
	if !attached {
		st.addEagerSignerForPath(baseSigner, source, keyPath, baseFP)
	}
}

func (st *pubkeyPipelineState) emitAgentMatchedForBaseFP(baseFP inventory.KeyFingerprint, source string) bool {
	return st.emitAgentMatchedForBaseFPWithPath(baseFP, source, "")
}

func (st *pubkeyPipelineState) emitAgentMatchedForBaseFPWithPath(baseFP inventory.KeyFingerprint, source, keyPath string) bool {
	if !baseFP.IsValid() {
		return false
	}
	fpKey := baseFP.String()
	diskCerts := st.matchingDiskCerts(baseFP)
	agentCerts := st.agentIdx.certsByFP[fpKey]
	if plainAg, hasPlain := st.agentIdx.plainByFP[fpKey]; hasPlain {
		if len(diskCerts) > 0 {
			st.addEagerWithDiskCertsForPath(plainAg.Signer, baseFP, source, keyPath)
			for _, ac := range agentCerts {
				st.addEagerSignerForPath(ac.Signer, source, keyPath, baseFP)
			}
			return true
		}
		for _, ac := range agentCerts {
			st.addEagerSignerForPath(ac.Signer, source, keyPath, baseFP)
		}
		st.addEagerSignerForPath(plainAg.Signer, source, keyPath, baseFP)
		return true
	}
	if len(agentCerts) == 0 {
		return false
	}
	if len(diskCerts) > 0 && !allDiskCertsInAgent(diskCerts, agentCerts) {
		return false
	}
	for _, ac := range agentCerts {
		st.addEagerSignerForPath(ac.Signer, source, keyPath, baseFP)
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
