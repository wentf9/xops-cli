package main

import (
	"slices"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/host/pathwire"
)

type mcpKeyAllowlistInput struct {
	Graph         inventory.Graph
	GlobalOptions option.OptionLayer
	StateDir      pathalg.LocalDir
	HomeDir       pathalg.LocalDir
	Env           ports.EnvPort
	Flavor        pathalg.LocalPathFlavor
}

func collectMCPAllowedKeyFiles(in mcpKeyAllowlistInput) (engine.ScopedKeyAllowlist, []string, error) {
	flavor := in.Flavor
	if !flavor.IsValid() {
		flavor = pathalg.LocalPathFlavorWindows
	}
	c := &mcpKeyCollector{
		stateDir:  in.StateDir,
		homeDir:   in.HomeDir,
		env:       in.Env,
		flavor:    flavor,
		seenSpecs: make(map[string]bool),
		seenKeys:  make(map[string]bool),
	}
	baseTC := buildStartupTokenContext(in.Env)
	if in.Graph.IsValid() {
		if err := c.collectGraphIdentities(in.Graph); err != nil {
			return algebraic.Zero[engine.ScopedKeyAllowlist](), nil, err
		}
		c.collectGraphCertificates(in.Graph, in.GlobalOptions, baseTC)
	}
	if !in.GlobalOptions.IsUnset() {
		c.collectPathListKeys(in.GlobalOptions.IdentityFiles(), baseTC)
		c.collectPathListCerts(in.GlobalOptions.CertificateFiles(), baseTC)
	}
	var baseOpt algebraic.Option[pathalg.LocalDir]
	if in.StateDir.IsValid() && in.StateDir.IsAbs() {
		baseOpt = algebraic.Some(in.StateDir)
	}
	allowlist, err := engine.NewScopedKeyAllowlist(baseOpt, c.specs)
	if err != nil {
		return algebraic.Zero[engine.ScopedKeyAllowlist](), nil, err
	}
	slices.Sort(c.sshKeyPaths)
	return allowlist, c.sshKeyPaths, nil
}

type mcpKeyCollector struct {
	stateDir    pathalg.LocalDir
	homeDir     pathalg.LocalDir
	env         ports.EnvPort
	flavor      pathalg.LocalPathFlavor
	specs       []engine.ScopedKeyFileSpec
	sshKeyPaths []string
	seenSpecs   map[string]bool
	seenKeys    map[string]bool
}

func (c *mcpKeyCollector) collectGraphIdentities(g inventory.Graph) error {
	for _, ident := range g.Identities() {
		if err := c.collectAuthMethod(ident.Auth()); err != nil {
			return err
		}
	}
	return nil
}

func (c *mcpKeyCollector) collectAuthMethod(auth inventory.AuthMethod) error {
	if auth == nil || !auth.IsValid() {
		return nil
	}
	switch v := auth.(type) {
	case *inventory.AuthPrivateKey:
		for _, kp := range v.KeyPaths().Slice() {
			c.addKeyPath(kp.String())
		}
		for _, cp := range v.CertPaths() {
			c.addPublicOrCertPath(cp.String())
		}
		return nil
	case *inventory.AuthComposite:
		for _, sub := range v.Methods() {
			if err := c.collectAuthMethod(sub); err != nil {
				return err
			}
		}
		return nil
	case *inventory.AuthPassword, *inventory.AuthAgent, *inventory.AuthKeyboardInteractive:
		return nil
	default:
		return ports.ErrInvalidArgument
	}
}

func (c *mcpKeyCollector) collectGraphCertificates(g inventory.Graph, globalOpts option.OptionLayer, baseTC option.TokenContext) {
	identByID := make(map[inventory.IdentityID]inventory.Identity, len(g.Identities()))
	for _, ident := range g.Identities() {
		identByID[ident.ID()] = ident
	}
	for _, prof := range g.Profiles() {
		c.collectPathListCerts(prof.Options().CertificateFiles(), baseTC)
	}
	for _, node := range g.Nodes() {
		nodeTC := buildNodeStartupTokenContext(g, node, identByID, globalOpts, baseTC)
		c.collectPathListCerts(node.Options().CertificateFiles(), nodeTC)
		for _, pid := range node.Profiles() {
			if prof, ok := g.LookupProfile(pid); ok {
				c.collectPathListCerts(prof.Options().CertificateFiles(), nodeTC)
			}
		}
		if !globalOpts.IsUnset() {
			c.collectPathListCerts(globalOpts.CertificateFiles(), nodeTC)
		}
	}
}

func (c *mcpKeyCollector) collectPathListKeys(list option.PathList, tc option.TokenContext) {
	if !list.IsSet() {
		return
	}
	for _, entry := range list.Items() {
		if expanded, err := expandStartupPathEntry(entry, tc, c.env); err == nil {
			c.addKeyPath(expanded)
		}
	}
}

func (c *mcpKeyCollector) collectPathListCerts(list option.PathList, tc option.TokenContext) {
	if !list.IsSet() {
		return
	}
	for _, entry := range list.Items() {
		if expanded, err := expandStartupPathEntry(entry, tc, c.env); err == nil {
			c.addPublicOrCertPath(expanded)
		}
	}
}

func (c *mcpKeyCollector) addKeyPath(raw string) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || strings.EqualFold(trimmed, "none") {
		return
	}
	if strings.HasSuffix(trimmed, ".pub") {
		c.addPublicOrCertPath(trimmed)
	} else {
		dir, dest, err := pathwire.SplitScopedFilePathFor(trimmed, c.stateDir, c.homeDir, c.flavor)
		if err != nil {
			return
		}
		c.recordSpec(dir, dest, engine.ScopedKeyFilePrivateKey)
		full := pathwire.JoinLocalDirDestString(dir, dest)
		if !c.seenKeys[full] {
			c.seenKeys[full] = true
			c.sshKeyPaths = append(c.sshKeyPaths, full)
		}
		c.addPublicOrCertPath(trimmed + ".pub")
	}
	if sidecar := sidecarCertCandidatePath(trimmed); sidecar != "" {
		c.addPublicOrCertPath(sidecar)
	}
}

func (c *mcpKeyCollector) addPublicOrCertPath(raw string) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || strings.EqualFold(trimmed, "none") {
		return
	}
	dir, dest, err := pathwire.SplitScopedFilePathFor(trimmed, c.stateDir, c.homeDir, c.flavor)
	if err != nil {
		return
	}
	c.recordSpec(dir, dest, engine.ScopedKeyFilePublicOrCert)
}

func (c *mcpKeyCollector) recordSpec(dir pathalg.LocalDir, dest pathalg.LocalRootedDest, kind engine.ScopedKeyFileKind) {
	dedupKey := kind.String() + "|" + pathwire.JoinLocalDirDestString(dir, dest)
	if c.seenSpecs[dedupKey] {
		return
	}
	c.seenSpecs[dedupKey] = true
	c.specs = append(c.specs, engine.ScopedKeyFileSpec{
		RootDir:  dir,
		FileName: dest,
		Kind:     kind,
	})
}

func sidecarCertCandidatePath(raw string) string {
	if raw == "" || strings.HasSuffix(raw, "-cert.pub") {
		return ""
	}
	if base, ok := strings.CutSuffix(raw, ".pub"); ok {
		return base + "-cert.pub"
	}
	return raw + "-cert.pub"
}

func buildStartupTokenContext(env ports.EnvPort) option.TokenContext {
	var tc option.TokenContext
	if env != nil {
		if id, err := env.LookupLocalIdentity(); err == nil {
			tc = id.ApplyToTokenContext(tc)
		}
	}
	return tc
}

func buildNodeStartupTokenContext(
	g inventory.Graph,
	n inventory.Node,
	identByID map[inventory.IdentityID]inventory.Identity,
	globalOpts option.OptionLayer,
	baseTC option.TokenContext,
) option.TokenContext {
	tc := baseTC
	tc.OriginalHost = n.ID().String()
	if h, ok := g.LookupHost(n.HostRef().String()); ok {
		tc.TargetHost = h.Endpoint().Host().String()
		tc.Port = h.Endpoint().Port()
	}
	if effID, ok := g.EffectiveNodeIdentity(n); ok {
		if ident, okI := identByID[effID]; okI {
			tc.RemoteUser = ident.User().String()
		}
	}
	if jh := resolveNodeStartupJumpHost(g, n, globalOpts); jh != "" {
		tc.JumpHost = jh
	}
	return tc
}

func resolveNodeStartupJumpHost(g inventory.Graph, n inventory.Node, globalOpts option.OptionLayer) string {
	if h := proxyJumpLastHost(n.Options().Proxy()); h != "" {
		return h
	}
	for _, pid := range n.Profiles() {
		if prof, ok := g.LookupProfile(pid); ok {
			if h := proxyJumpLastHost(prof.Options().Proxy()); h != "" {
				return h
			}
		}
	}
	if !globalOpts.IsUnset() {
		return proxyJumpLastHost(globalOpts.Proxy())
	}
	return ""
}

func proxyJumpLastHost(route option.ProxyRoute) string {
	chain, ok := route.(*option.ProxyJumpChain)
	if !ok || chain == nil || !chain.IsValid() {
		return ""
	}
	hops := chain.Hops().Slice()
	if len(hops) == 0 {
		return ""
	}
	return hops[len(hops)-1].Host()
}

func expandStartupPathEntry(entry option.PathEntry, tc option.TokenContext, env ports.EnvPort) (string, error) {
	raw := entry.String()
	if !entry.IsTemplate() {
		return raw, nil
	}
	expanded := raw
	if strings.ContainsRune(expanded, '%') {
		out, err := option.ExpandPathTokens(expanded, tc)
		if err != nil {
			return "", err
		}
		expanded = out
	}
	if strings.Contains(expanded, "${") {
		out, err := expandStartupEnvBraces(expanded, env)
		if err != nil {
			return "", err
		}
		expanded = out
	}
	if strings.ContainsRune(expanded, '%') || strings.Contains(expanded, "${") {
		return "", pathalg.ErrInvalidLocalSource
	}
	return expanded, nil
}

func expandStartupEnvBraces(raw string, env ports.EnvPort) (string, error) {
	if env == nil {
		return "", pathalg.ErrInvalidLocalSource
	}
	var b strings.Builder
	b.Grow(len(raw))
	for i := 0; i < len(raw); {
		idx := strings.Index(raw[i:], "${")
		if idx < 0 {
			b.WriteString(raw[i:])
			break
		}
		b.WriteString(raw[i : i+idx])
		end := strings.IndexByte(raw[i+idx+2:], '}')
		if end <= 0 {
			return "", pathalg.ErrInvalidLocalSource
		}
		name := raw[i+idx+2 : i+idx+2+end]
		val, ok := env.LookupEnv(name)
		if !ok || val == "" {
			return "", pathalg.ErrInvalidLocalSource
		}
		b.WriteString(val)
		i += idx + 2 + end + 1
	}
	return b.String(), nil
}
