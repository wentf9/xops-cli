package main

import (
	"context"
	"io"
	"os"
	"strings"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/cli"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/entry/muxdaemon"
	"github.com/wentf9/xops-cli/internal/host/sys"
	"github.com/wentf9/xops-cli/internal/i18n"
)

func parseDetachedHandshakeArg(args []string) (string, bool) {
	if len(args) == 0 {
		return "", false
	}
	if args[0] == "--detached-handshake" && len(args) == 2 {
		val := strings.TrimSpace(args[1])
		return val, val != ""
	}
	if strings.HasPrefix(args[0], "--detached-handshake=") && len(args) == 1 {
		val := strings.TrimSpace(strings.TrimPrefix(args[0], "--detached-handshake="))
		return val, val != ""
	}
	return "", false
}

func buildDetachedMuxPayload(req cli.DetachedMuxSpawnRequest, vaultLocked bool) ([]byte, bool, error) {
	var sockStr string
	if sp, ok := req.SocketPath.Get(); ok {
		sockStr = sp.String()
	}
	var policyStr string
	if req.InitOptions.PolicyProfile.IsValid() {
		policyStr = req.InitOptions.PolicyProfile.String()
	}
	var locStr string
	if req.Locale.IsValid() {
		locStr = req.Locale.String()
	} else if req.InitOptions.Locale.IsValid() {
		locStr = req.InitOptions.Locale.String()
	}
	interactive := (!req.BatchMode || vaultLocked) && req.Stdin != nil

	spec := muxdaemon.HandshakeSpec{
		Version:              muxdaemon.HandshakeVersion,
		DNSServers:           append([]string(nil), req.InitOptions.DNSServers...),
		PolicyProfile:        policyStr,
		Locale:               locStr,
		TargetSpec:           req.TargetSpec,
		CLIOptions:           req.CLIOptions,
		Forwards:             req.Forwards,
		SocketPath:           sockStr,
		CommandArgs:          req.CommandArgs,
		Subsystem:            req.Subsystem,
		NoCommand:            req.NoCommand,
		MasterOnly:           req.MasterOnly,
		ExplicitForwardAgent: req.ExplicitForwardAgent,
		ExplicitForwardX11:   req.ExplicitForwardX11,
		InteractiveDetach:    interactive,
		VerboseLevel:         req.VerboseLevel,
		Quiet:                req.InitOptions.Quiet,
	}

	payload, err := muxdaemon.MarshalHandshakeSpec(spec)
	if err != nil {
		return nil, false, i18n.Wrap(err, i18n.KeyCmdDetachedMuxHandshakeFailed)
	}
	return payload, interactive, nil
}

func toDetachedMuxSpawnResult(receipt muxdaemon.HandshakeReceipt) cli.DetachedMuxSpawnResult {
	fwds := make([]cli.DetachedMuxForwardResult, 0, len(receipt.Forwards))
	for _, f := range receipt.Forwards {
		fwds = append(fwds, cli.DetachedMuxForwardResult{
			Direction:  f.Direction,
			BindAddr:   f.BindAddr,
			TargetAddr: f.TargetAddr,
		})
	}
	return cli.DetachedMuxSpawnResult{
		PID:            receipt.PID,
		SocketPath:     receipt.SocketPath,
		ReusedExisting: receipt.ReusedExisting,
		Forwards:       fwds,
	}
}

func prepareDetachedRuntimeOptions(
	ctx context.Context,
	spec muxdaemon.HandshakeSpec,
) (cli.EngineInitOptions, io.Reader, io.Writer, func(), error) {
	var profile engine.PolicyProfile
	if spec.PolicyProfile != "" {
		p, err := engine.ParsePolicyProfile(spec.PolicyProfile)
		if err != nil {
			return cli.EngineInitOptions{}, nil, nil, nil, err
		}
		profile = p
	}
	var loc domi18n.Locale
	if strings.TrimSpace(spec.Locale) != "" {
		l, err := domi18n.ParseLocale(strings.TrimSpace(spec.Locale))
		if err != nil {
			return cli.EngineInitOptions{}, nil, nil, nil, err
		}
		loc = l
	}
	initOpts := cli.EngineInitOptions{
		DNSServers:    append([]string(nil), spec.DNSServers...),
		PolicyProfile: profile,
		Locale:        loc,
		Quiet:         spec.Quiet,
	}

	var cleanup func()
	if spec.VerboseLevel > 0 {
		diag, err := clikit.NewDiagnosticWriter(ctx, clikit.DiagnosticWriterConfig{
			Writer:      os.Stderr,
			MaxLevel:    spec.VerboseLevel,
			ShowTraceID: spec.VerboseLevel >= engine.DiagnosticLevelMax,
		})
		if err != nil {
			return cli.EngineInitOptions{}, nil, nil, nil, err
		}
		cleanup = func() { _ = diag.Close() }
		initOpts.DiagnosticSink = diag
	}

	var (
		inStream  io.Reader = strings.NewReader("")
		outStream           = io.Discard
	)
	if spec.InteractiveDetach {
		inStream = os.Stdin
		outStream = os.Stdout
	}
	return initOpts, inStream, outStream, cleanup, nil
}

func connectAndReadSpec(ctx context.Context, socketPath string) (*sys.DetachedHandshakeConn, muxdaemon.HandshakeTransport, muxdaemon.HandshakeSpec, error) {
	conn, err := sys.ConnectDetachedHandshake(ctx, socketPath)
	if err != nil {
		return nil, nil, muxdaemon.HandshakeSpec{}, err
	}
	tr := muxdaemon.NewPayloadHandshakeTransport(conn)
	spec, err := tr.ReadSpec(ctx)
	if err != nil {
		_ = conn.Close()
		return nil, nil, muxdaemon.HandshakeSpec{}, err
	}
	return conn, tr, spec, nil
}
