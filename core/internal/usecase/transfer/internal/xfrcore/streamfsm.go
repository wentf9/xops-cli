package xfrcore

import (
	"cmp"
	"crypto/sha256"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/fsm"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/usecase/internal/remotecanon"
	"github.com/wentf9/xops-cli/core/ports"
)

//xops:opaque
//xops:failclosed
type TextEdit struct {
	oldText, newText               string
	replaceAll, fuzzyIndent, valid bool
}

func NewTextEdit(oldText, newText string, replaceAll bool) (TextEdit, error) {
	return NewTextEditWithOptions(oldText, newText, TextEditOptions{ReplaceAll: replaceAll})
}

func NewTextEditWithOptions(oldText, newText string, opts TextEditOptions) (TextEdit, error) {
	if oldText == "" {
		return TextEdit{}, domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldEmpty, domi18n.Str("field", "TextEdit.OldText"))
	}
	return TextEdit{oldText: oldText, newText: newText, replaceAll: opts.ReplaceAll, fuzzyIndent: opts.FuzzyIndent, valid: true}, nil
}

func (e TextEdit) IsValid() bool     { return e.valid && e.oldText != "" }
func (e TextEdit) OldText() string   { return algebraic.OrZero(e.IsValid(), e.oldText) }
func (e TextEdit) NewText() string   { return algebraic.OrZero(e.IsValid(), e.newText) }
func (e TextEdit) ReplaceAll() bool  { return e.IsValid() && e.replaceAll }
func (e TextEdit) FuzzyIndent() bool { return e.IsValid() && e.fuzzyIndent }

func ApplyTextEdits(content string, edits []TextEdit) (string, int, error) {
	cur, total := content, 0
	for i, ed := range edits {
		if ed.FuzzyIndent() {
			next, reps, err := applyFuzzyIndentEdit(cur, ed, i)
			if err != nil {
				return "", 0, err
			}
			cur, total = next, total+reps
			continue
		}
		oldStr, count := ed.OldText(), strings.Count(cur, ed.OldText())
		if count == 0 || (!ed.ReplaceAll() && count > 1) {
			if count == 0 {
				return "", 0, domi18n.WrapS(ErrPatchConflict, ErrPatchNoMatch, domi18n.KeyUCTransferPatchNoHitIdx, domi18n.Int("index", i))
			}
			return "", 0, domi18n.WrapS(ErrPatchConflict, ErrPatchAmbiguous, domi18n.KeyUCTransferPatchMulti, domi18n.Int("index", i), domi18n.Int("count", count))
		}
		n, applied := 1, 1
		if ed.ReplaceAll() {
			n, applied = -1, count
		}
		cur, total = strings.Replace(cur, oldStr, ed.NewText(), n), total+applied
	}
	return cur, total, nil
}

func RemotePathsToStrings(rpaths []pathalg.RemotePath, extra []string) []string {
	out := make([]string, 0, len(rpaths)+len(extra))
	for _, p := range rpaths {
		if p.IsValid() {
			out = append(out, p.String())
		}
	}
	return append(out, slices.DeleteFunc(slices.Clone(extra), func(s string) bool { return s == "" })...)
}

func CollectDestPaths(dest fsm.TransferDest, remoteSrc algebraic.Option[pathalg.RemotePath], rpaths []pathalg.RemotePath, extra []string) ([]pathalg.RemotePath, []string) {
	if rp, ok := dest.Remote().Get(); ok {
		rpaths = append(rpaths, rp)
	}
	if rs, ok := remoteSrc.Get(); ok {
		rpaths = append(rpaths, rs)
	}
	if lp, ok := dest.Local().Get(); ok {
		extra = append(extra, lp.String())
	}
	return rpaths, extra
}

func EnrichHandleBinding(b security.OperationBinding, tid security.OperationID, dest fsm.TransferDest) (security.OperationBinding, error) {
	params := b.Parameters()
	if params == nil {
		params = map[string]string{}
	}
	params["transfer_id"], params["direction"], params["target"] = tid.String(), dest.Direction().String(), dest.String()
	return security.NewOperationBinding(security.OperationBindingSpec{
		Capability:     b.Capability(),
		Tool:           b.Tool(),
		Action:         b.Action(),
		NodeID:         b.NodeID(),
		NodeIDs:        b.NodeIDs(),
		Endpoint:       b.Endpoint(),
		CanonicalPaths: b.CanonicalPaths(),
		RecursivePaths: b.RecursivePaths(),
		CommandDigest:  b.CommandDigest(),
		PlanDigest:     b.PlanDigest(),
		Parameters:     params,
	})
}

func InitOrResumeFSM(spec fsm.TransferMetaSpec, resumedState fsm.TransferState, freshStart bool) (fsm.TransferMeta, fsm.TransferState, []fsm.TransferEffect, []fsm.TransferEvent, error) {
	if !freshStart {
		if resumedState == nil || !resumedState.IsValid() {
			return algebraic.Zero[fsm.TransferMeta](), nil, nil, nil, fsm.ErrInvalidState
		}
		return fsm.TransferMetaOf(resumedState), resumedState, nil, nil, nil
	}
	meta, e1 := fsm.NewTransferMeta(spec)
	initSt, e2 := fsm.NewTransferState(meta)
	if err := cmp.Or(e1, e2); err != nil {
		return algebraic.Zero[fsm.TransferMeta](), nil, nil, nil, err
	}
	nextSt, effs, evs, err := fsm.TransitionTransfer(initSt, fsm.TransferInputStart())
	return meta, nextSt, effs, evs, err
}

func ComputeStreamStagePaths(meta fsm.TransferMeta) (rpOpt algebraic.Option[pathalg.RemotePath], lpOpt algebraic.Option[pathalg.LocalRootedDest], err error) {
	sum := sha256.Sum256([]byte("xops.stream.transfer.v2\x00" + meta.Direction().String() + ":" + meta.TransferID().String() + ":g" + strconv.FormatUint(meta.Generation(), 10)))
	token := fmt.Sprintf("%x", sum[:12])
	if dst, ok := meta.Dest().Remote().Get(); meta.Direction() == fsm.TransferDirectionUpload && ok {
		rp, rErr := remotecanon.JoinRemoteBase(dst.Dir(), ".xops-stage-"+token+".part", ErrInvalidRequest)
		return algebraic.Some(rp), lpOpt, rErr
	}
	if dst, ok := meta.Dest().Local().Get(); meta.Direction() == fsm.TransferDirectionDownload && ok {
		lp, lErr := MakeLocalStageDest(dst, token)
		return rpOpt, algebraic.Some(lp), lErr
	}
	return rpOpt, lpOpt, domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldRequired, domi18n.Str("field", "transfer_dest"))
}

func IsDeterministicNotAppliedErr(err error) bool {
	return errors.Is(err, ports.ErrAlreadyExists) || errors.Is(err, ports.ErrRemoteAnchorMismatch) || errors.Is(err, ports.ErrRemoteIsDir) ||
		errors.Is(err, ports.ErrNotRegularFile) || errors.Is(err, ports.ErrSymlinkRejected) || errors.Is(err, ports.ErrPermissionDenied) ||
		errors.Is(err, ports.ErrInvalidArgument) || errors.Is(err, ports.ErrNotFound) || errors.Is(err, gate.ErrScopeEscalated)
}

func TransferProgressOf(st fsm.TransferState) (uint64, uint64) {
	if st == nil || !st.IsValid() {
		return 0, 0
	}
	switch v := st.(type) {
	case *fsm.TransferStreaming:
		return v.Offset(), v.ChunkCount()
	case *fsm.TransferVerifying:
		return fsm.TransferMetaOf(st).TotalBytes(), v.ChunkCount()
	case *fsm.TransferCommitting, *fsm.TransferCommitted:
		return fsm.TransferMetaOf(st).TotalBytes(), 0
	case *fsm.TransferInitialized, *fsm.TransferAborted, *fsm.TransferUncertainCommit:
		return 0, 0
	default:
		return 0, 0
	}
}

func ValidateOptionalUploadAttrs(modTime algebraic.Option[time.Time], expDig algebraic.Option[security.Digest]) error {
	if mt, okM := modTime.Get(); okM && !ValidRFC3339(mt) {
		return domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "ModTime"))
	}
	if dig, okD := expDig.Get(); okD && !dig.IsValid() {
		return domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "ExpectedDigest"))
	}
	return nil
}

func ResolveRecursiveLimits(maxFiles int, maxBytes uint64) (int, uint64, error) {
	if maxFiles < 0 || maxFiles > MaxRecursiveFilesLimit {
		return 0, 0, domi18n.EF(
			ErrInvalidRequest,
			domi18n.KeyCommonFieldRange,
			domi18n.Str("field", "MaxFiles"),
			domi18n.Int("value", maxFiles),
			domi18n.Int("min", 0),
			domi18n.Int("max", MaxRecursiveFilesLimit),
		)
	}
	if maxBytes > fsm.MaxTransferBytes {
		return 0, 0, domi18n.EF(
			fsm.ErrTransferSizeExceeded,
			domi18n.KeyCommonSizeLimit,
			domi18n.Str("kind", "MaxTotalBytes"),
			domi18n.Uint64("size", maxBytes),
			domi18n.Uint64("limit", fsm.MaxTransferBytes),
		)
	}
	return cmp.Or(maxFiles, DefaultMaxRecursiveFiles), cmp.Or(maxBytes, fsm.MaxTransferBytes), nil
}
