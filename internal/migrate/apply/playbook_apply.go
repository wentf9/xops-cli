package apply

import (
	"context"
	"errors"

	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/i18n"
	"github.com/wentf9/xops-cli/internal/playbookcodec"
)

func ApplyPlaybook(ctx context.Context, req PlaybookApplyRequest) (PlaybookApplyResult, error) {
	if err := validatePlaybookApplyRequest(ctx, req); err != nil {
		return PlaybookApplyResult{}, err
	}
	encoded, err := req.Plan.EncodePlaybookYAML()
	if err != nil {
		return PlaybookApplyResult{}, i18n.WrapS(ErrApplyFailed, err, i18n.KeyMigrateApplyFailed)
	}
	outPath := joinLocalDirDestString(req.OutputDir, req.OutputFile)
	if !req.Overwrite {
		if err := assertNotExistsInDir(req.ScopedFS, req.OutputDir, req.OutputFile); err != nil {
			return PlaybookApplyResult{}, err
		}
	}
	readBack, err := writeAndReadBackPlaybook(req, outPath, encoded)
	if err != nil {
		return PlaybookApplyResult{}, err
	}
	pb, err := playbookcodec.DecodeDocument(readBack)
	if err != nil {
		return PlaybookApplyResult{}, dryLoadWrap(err)
	}
	return PlaybookApplyResult{
		OutputPath: outPath,
		PlaybookID: pb.ID().String(),
		StepCount:  pb.Steps().Len(),
		Verified:   true,
	}, nil
}

func writeAndReadBackPlaybook(req PlaybookApplyRequest, outPath string, encoded []byte) ([]byte, error) {
	if err := req.ScopedFS.EnsureRoot(req.OutputDir, 0o700); err != nil {
		return nil, i18n.WrapS(ErrPhase2Failed, err, i18n.KeyMigrateApplyPhase2Failed, i18n.BoundStr("path", outPath))
	}
	limits, err := ports.NewReadLimits(MaxPlaybookReadBytes)
	if err != nil {
		return nil, i18n.WrapS(ErrApplyFailed, err, i18n.KeyMigrateApplyFailed)
	}
	var readBack []byte
	ioErr := req.ScopedFS.WithRoot(req.OutputDir, func(root ports.RootHandle) error {
		return writeAndReadPlaybookInRoot(root, req.OutputFile, outPath, req.Overwrite, encoded, limits, &readBack)
	})
	if ioErr != nil {
		if errors.Is(ioErr, ErrTargetExists) {
			return nil, ioErr
		}
		return nil, i18n.WrapS(ErrPhase2Failed, ioErr, i18n.KeyMigrateApplyPhase2Failed, i18n.BoundStr("path", outPath))
	}
	return readBack, nil
}

func writeAndReadPlaybookInRoot(
	root ports.RootHandle,
	dest pathalg.LocalRootedDest,
	outPath string,
	overwrite bool,
	encoded []byte,
	limits ports.ReadLimits,
	readBack *[]byte,
) error {
	if err := ensureParentSubdirsInRoot(root, dest); err != nil {
		return err
	}
	if !overwrite {
		if _, sErr := root.Lstat(dest); sErr == nil {
			return i18n.EF(ErrTargetExists, i18n.KeyMigrateApplyTargetExists, i18n.BoundStr("path", outPath))
		} else if !errors.Is(sErr, ports.ErrNotFound) {
			return sErr
		}
	}
	if err := writeAtomicFileBytes(root, dest, 0o600, encoded); err != nil {
		return err
	}
	data, err := root.ReadAllBounded(dest, limits)
	if err != nil {
		return err
	}
	*readBack = data
	return nil
}

func validatePlaybookApplyRequest(ctx context.Context, req PlaybookApplyRequest) error {
	if ctx == nil {
		return ports.ErrNilContext
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if req.Plan.Report.HasBlocking() {
		return req.Plan.Report.BlockingError()
	}
	if req.ScopedFS == nil {
		return i18n.WrapS(ErrApplyFailed, i18n.EF(ports.ErrInvalidArgument, i18n.KeyMigrateSchemaNilFS), i18n.KeyMigrateApplyFailed)
	}
	if !req.OutputDir.IsValid() {
		return i18n.WrapS(ErrApplyFailed, i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostInvalidField, i18n.Str("field", "OutputDir")), i18n.KeyMigrateApplyFailed)
	}
	if !req.OutputFile.IsValid() {
		return i18n.WrapS(ErrApplyFailed, i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostInvalidField, i18n.Str("field", "OutputFile")), i18n.KeyMigrateApplyFailed)
	}
	return nil
}

func ensureParentSubdirsInRoot(root ports.RootHandle, dest pathalg.LocalRootedDest) error {
	segs := dest.Segments()
	if len(segs) <= 1 {
		return nil
	}
	parentDest, err := pathalg.LocalRootedDestFromComponents(segs[:len(segs)-1]...)
	if err != nil {
		return err
	}
	return root.MkdirAll(parentDest, 0o700)
}
