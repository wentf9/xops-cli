package autoplan

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"
	"io/fs"
	"maps"
	"slices"
	"strconv"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/domain/playbook"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/usecase/automation/internal/autotmpl"
	"github.com/wentf9/xops-cli/core/internal/usecase/internal/cmdbind"
	"github.com/wentf9/xops-cli/core/internal/usecase/internal/opstream"
	"github.com/wentf9/xops-cli/core/ports"
)

type TargetMeta struct {
	NodeID               inventory.NodeID
	PolicySubjects       []string
	Plan                 plan.SealedConnectionPlan
	Tags                 []inventory.Tag
	DefaultProfile       algebraic.Option[execution.LaunchProfile]
	Privilege            algebraic.Option[inventory.PrivilegePolicy]
	PrivilegePasswordRef algebraic.Option[secret.Ref]
}

func CanonicalizePolicySubjects(nodeID inventory.NodeID, raw []string) []string {
	seen := make(map[string]bool, 1+len(raw))
	out := make([]string, 0, 1+len(raw))
	if nodeID.IsValid() {
		id := nodeID.String()
		seen[id] = true
		out = append(out, id)
	}
	for _, s := range raw {
		if s == "" || seen[s] || !security.IsValidNodeID(s) {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	return out
}

func MergeStringMaps(base, extra map[string]string) map[string]string {
	if len(base) == 0 && len(extra) == 0 {
		return nil
	}
	out := make(map[string]string, len(base)+len(extra))
	maps.Copy(out, base)
	maps.Copy(out, extra)
	return out
}

func CanonicalizeTags(raw []inventory.Tag) ([]inventory.Tag, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	for i, tag := range raw {
		if !tag.IsValid() {
			return nil, domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonIndexInvalid, domi18n.Str("field", "tags"), domi18n.Int("index", i))
		}
	}
	out := slices.Clone(raw)
	slices.SortFunc(out, inventory.Tag.Compare)
	return slices.CompactFunc(out, inventory.Tag.Equal), nil
}

func CanonicalizeNodeIDs(raw []inventory.NodeID) ([]inventory.NodeID, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	for i, id := range raw {
		if !id.IsValid() {
			return nil, domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonIndexInvalid, domi18n.Str("field", "exclude_nodes"), domi18n.Int("index", i))
		}
	}
	out := slices.Clone(raw)
	slices.SortFunc(out, inventory.NodeID.Compare)
	return slices.CompactFunc(out, inventory.NodeID.Equal), nil
}

func IsNodeExcluded(id inventory.NodeID, tags []inventory.Tag, exNodes []inventory.NodeID, exTags []inventory.Tag) bool {
	if _, found := slices.BinarySearchFunc(exNodes, id, inventory.NodeID.Compare); found {
		return true
	}
	for _, tag := range tags {
		if _, found := slices.BinarySearchFunc(exTags, tag, inventory.Tag.Compare); found {
			return true
		}
	}
	return false
}

func DigestTargetPlans(targets []TargetMeta) (security.Digest, error) {
	h := sha256.New()
	writeLenPrefixed(h, BatchPlansDigestDomainTag)
	writeUint64BE(h, uint64(len(targets)))
	for _, t := range targets {
		writeLenPrefixed(h, t.NodeID.String())
		writeLenPrefixed(h, t.Plan.PlanDigest().String())
		if err := writeOptionalLaunchProfile(h, t.DefaultProfile); err != nil {
			var zero security.Digest
			return zero, err
		}
	}
	var sum [sha256.Size]byte
	h.Sum(sum[:0])
	return security.DigestFromSHA256(sum), nil
}

func writeOptionalLaunchProfile(w io.Writer, opt algebraic.Option[execution.LaunchProfile]) error {
	p, ok := opt.Get()
	if !ok {
		writeLenPrefixed(w, "none")
		return nil
	}
	var buf bytes.Buffer
	if err := p.WriteCanonical(&buf); err != nil {
		return domi18n.WrapS(ErrInvalidRequest, err, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "TargetNode.DefaultProfile"))
	}
	writeLenPrefixed(w, "some")
	writeUint64BE(w, uint64(buf.Len()))
	_, _ = w.Write(buf.Bytes())
	return nil
}

func DigestStringMap(domainTag string, m map[string]string) security.Digest {
	h := sha256.New()
	writeLenPrefixed(h, domainTag)
	keys := slices.Sorted(maps.Keys(m))
	writeUint64BE(h, uint64(len(keys)))
	for _, k := range keys {
		writeLenPrefixed(h, k)
		writeLenPrefixed(h, m[k])
	}
	var sum [sha256.Size]byte
	h.Sum(sum[:0])
	return security.DigestFromSHA256(sum)
}

func writeLenPrefixed(w io.Writer, s string) {
	writeUint64BE(w, uint64(len(s)))
	_, _ = io.WriteString(w, s)
}

func writeUint64BE(w io.Writer, v uint64) {
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], v)
	_, _ = w.Write(buf[:])
}

func ExtractNodeIDStrings(targets []TargetMeta) []string {
	out := make([]string, 0, len(targets))
	for _, t := range targets {
		if t.NodeID.IsValid() {
			out = append(out, t.NodeID.String())
		}
		for _, subj := range t.PolicySubjects {
			if subj != "" && security.IsValidNodeID(subj) {
				out = append(out, subj)
			}
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

func SingleTargetMeta(targets []TargetMeta, _ []string) (string, algebraic.Option[netaddr.Endpoint]) {
	if len(targets) != 1 {
		return "", algebraic.None[netaddr.Endpoint]()
	}
	primary := targets[0].NodeID.String()
	if hop, ok := targets[0].Plan.Target(); ok {
		return primary, algebraic.Some(hop.Endpoint())
	}
	return primary, algebraic.None[netaddr.Endpoint]()
}

func FormatLaunchProfile(p execution.LaunchProfile) string {
	d := "unset"
	if v, ok := p.DialectOption().Get(); ok {
		d = v.String()
	}
	return d + "/" + p.Interpreter().String() + "/" + p.LoginMode().String()
}

func ResolvePlaybookProfile(
	cliProf, stepProf, settingsProf, nodeProf, globalProf algebraic.Option[execution.LaunchProfile],
) execution.LaunchProfile {
	for _, cand := range [...]algebraic.Option[execution.LaunchProfile]{cliProf, stepProf, settingsProf, nodeProf, globalProf} {
		if p, ok := cand.Get(); ok && p.IsValid() {
			return p
		}
	}
	return execution.DefaultServerLaunchProfile()
}

func ResolveScriptProfile(
	cliProf, stepProf, settingsProf, nodeProf, globalProf algebraic.Option[execution.LaunchProfile],
) execution.LaunchProfile {
	return cmdbind.UpgradeServerScriptProfile(ResolvePlaybookProfile(cliProf, stepProf, settingsProf, nodeProf, globalProf))
}

func ResolvePlaybookConcurrency(reqConc int, settings algebraic.Option[playbook.PlaybookSettings], svcDefault int) int {
	if reqConc != 0 {
		return reqConc
	}
	if st, ok := settings.Get(); ok {
		if c, hasC := st.Concurrency().Get(); hasC {
			return int(c)
		}
	}
	return svcDefault
}

func ResolvePlaybookTimeout(reqTimeout algebraic.Option[algebraic.Duration], settings algebraic.Option[playbook.PlaybookSettings]) algebraic.Option[algebraic.Duration] {
	if reqTimeout.IsSome() {
		return reqTimeout
	}
	if st, ok := settings.Get(); ok {
		return st.Timeout()
	}
	return algebraic.None[algebraic.Duration]()
}

func ResolveBatchNodeCommand(
	base execution.CommandPlan, intentOpt algebraic.Option[execution.CommandIntent],
	overrideProf, nodeProf, globalProf algebraic.Option[execution.LaunchProfile], allowProbe bool,
) (cmdbind.Target, error) {
	if !intentOpt.IsSome() && base.Kind() == execution.PlanKindScript && base.PTY() {
		return algebraic.Zero[cmdbind.Target](), domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonMutuallyExclusive, domi18n.Str("first", "PlanKindScript"), domi18n.Str("second", "PTY"))
	}
	return cmdbind.ResolveCommandOrIntent(cmdbind.ResolveInput{
		Command: base, CommandIntent: intentOpt, Override: overrideProf, Node: nodeProf, Global: globalProf,
		AllowProbe: allowProbe, UpgradeScriptProf: true, InvalidErr: ErrInvalidRequest,
	})
}

func EffectiveBatchCommand(base execution.CommandPlan, overrideProf, nodeProf, globalProf algebraic.Option[execution.LaunchProfile]) (execution.CommandPlan, error) {
	tgt, err := ResolveBatchNodeCommand(base, algebraic.None[execution.CommandIntent](), overrideProf, nodeProf, globalProf, false)
	if err != nil {
		return algebraic.Zero[execution.CommandPlan](), err
	}
	eff, _ := tgt.Plan()
	return eff, nil
}

func FilterSendEnv(targetHop plan.HopSpec, env ports.EnvPort) map[string]string {
	return opstream.FilterSendEnv(targetHop, env)
}

func StepMatchesAnyTarget(st playbook.Step, targets []TargetMeta) bool {
	return slices.ContainsFunc(targets, func(t TargetMeta) bool { return st.MatchesTags(t.Tags) })
}

func SourceCacheKey(src pathalg.LocalSourcePath, policy pathalg.SymlinkPolicy) string {
	return policy.String() + "\x00" + src.String()
}

type limitedBufferWriter struct {
	buf   *bytes.Buffer
	limit int64
}

func (w *limitedBufferWriter) Write(p []byte) (int, error) {
	if int64(w.buf.Len())+int64(len(p)) > w.limit {
		return 0, domi18n.EF(ports.ErrLimitExceeded, domi18n.KeyUCAutoTemplateSizeLimit, domi18n.Int64("size", int64(w.buf.Len())+int64(len(p))), domi18n.Int64("limit", w.limit))
	}
	return w.buf.Write(p)
}

func RenderPlaybookTemplate(tmplText string, vars map[string]string, maxBytes int64) ([]byte, error) {
	var buf bytes.Buffer
	if err := autotmpl.Render("playbook", tmplText, vars, &limitedBufferWriter{buf: &buf, limit: maxBytes}, ErrTemplateRender); err != nil {
		if errors.Is(err, ports.ErrLimitExceeded) || errors.Is(err, ErrTemplateRender) {
			return nil, err
		}
		return nil, domi18n.WrapSentinel(ErrTemplateRender, err)
	}
	return buf.Bytes(), nil
}

func ResolveStepFilePerm(modeOpt algebraic.Option[playbook.FileMode]) (fs.FileMode, error) {
	m, ok := modeOpt.Get()
	if !ok {
		return DefaultRemoteFilePerm, nil
	}
	if !m.IsValid() {
		return 0, domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "file_mode"))
	}
	p := fs.FileMode(m.Bits())
	if p == 0 || p != p.Perm() {
		return 0, domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonPermInvalid, domi18n.Str("perm", "0"+strconv.FormatUint(uint64(m.Bits()), 8)))
	}
	return p, nil
}
