package xfrcore

import (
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
	"github.com/wentf9/xops-cli/core/internal/usecase/transfer/remotecanon"
	"github.com/wentf9/xops-cli/core/ports"
)

// TextEdit 表示单条不可变远端原子补丁替换规则；零值恒无效并失败关闭（父包 transfer 以同名类型别名导出）。
//
//xops:opaque
//xops:failclosed
type TextEdit struct {
	oldText, newText               string
	replaceAll, fuzzyIndent, valid bool
}

// NewTextEdit 校验旧文本非空后构造不可变 TextEdit（保持零破坏向后兼容）。
func NewTextEdit(oldText, newText string, replaceAll bool) (TextEdit, error) {
	return NewTextEditWithOptions(oldText, newText, TextEditOptions{ReplaceAll: replaceAll})
}

// NewTextEditWithOptions 校验旧文本非空并按指定选项（含 FuzzyIndent 模糊缩进对齐）构造不可变 TextEdit。
func NewTextEditWithOptions(oldText, newText string, opts TextEditOptions) (TextEdit, error) {
	if oldText == "" {
		return TextEdit{}, domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldEmpty, domi18n.Str("field", "TextEdit.OldText"))
	}
	return TextEdit{oldText: oldText, newText: newText, replaceAll: opts.ReplaceAll, fuzzyIndent: opts.FuzzyIndent, valid: true}, nil
}

// IsValid / OldText / NewText / ReplaceAll / FuzzyIndent 返回补丁合法性与只读字段（非法值恒返回零值）。
func (e TextEdit) IsValid() bool     { return e.valid && e.oldText != "" }
func (e TextEdit) OldText() string   { return PickIf(e.IsValid(), e.oldText, "") }
func (e TextEdit) NewText() string   { return PickIf(e.IsValid(), e.newText, "") }
func (e TextEdit) ReplaceAll() bool  { return e.IsValid() && e.replaceAll }
func (e TextEdit) FuzzyIndent() bool { return e.IsValid() && e.fuzzyIndent }

// ApplyTextEdits 依序应用补丁：未命中或非 ReplaceAll 多处命中即以 ErrPatchConflict 失败，返回新内容与替换总数；
// 当 FuzzyIndent 开启时，忽略行首空白匹配并按命中首行基准缩进重排，多处命中时 fail-closed 返回全部冲突 1-based 行号。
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
			return "", 0, PickIf(count == 0, domi18n.WrapS(ErrPatchConflict, ErrPatchNoMatch, domi18n.KeyUCTransferPatchNoHitIdx, domi18n.Int("index", i)), domi18n.WrapS(ErrPatchConflict, ErrPatchAmbiguous, domi18n.KeyUCTransferPatchMulti, domi18n.Int("index", i), domi18n.Int("count", count)))
		}
		cur, total = strings.Replace(cur, oldStr, ed.NewText(), PickIf(ed.ReplaceAll(), -1, 1)), total+PickIf(ed.ReplaceAll(), count, 1)
	}
	return cur, total, nil
}

// RemotePathsToStrings 将合法远端路径与非空附加路径展平为字符串列表。
func RemotePathsToStrings(rpaths []pathalg.RemotePath, extra []string) []string {
	out := make([]string, 0, len(rpaths)+len(extra))
	for _, p := range rpaths {
		if p.IsValid() {
			out = append(out, p.String())
		}
	}
	return append(out, slices.DeleteFunc(slices.Clone(extra), func(s string) bool { return s == "" })...)
}

// CollectDestPaths 将传输目标的远端/本地路径与可选远端源追加至门控路径列表。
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

// EnrichHandleBinding 将 transfer_id / direction / target 写入受管句柄绑定参数并重建 OperationBinding。
func EnrichHandleBinding(b security.OperationBinding, tid security.OperationID, dest fsm.TransferDest) (security.OperationBinding, error) {
	params := b.Parameters()
	if params == nil {
		params = map[string]string{}
	}
	params["transfer_id"], params["direction"], params["target"] = tid.String(), dest.Direction().String(), dest.String()
	return security.NewOperationBinding(security.OperationBindingSpec{Capability: b.Capability(), Tool: b.Tool(), Action: b.Action(), NodeID: b.NodeID(), NodeIDs: b.NodeIDs(), Endpoint: b.Endpoint(), CanonicalPaths: b.CanonicalPaths(), RecursivePaths: b.RecursivePaths(), CommandDigest: b.CommandDigest(), PlanDigest: b.PlanDigest(), Parameters: params})
}

// InitOrResumeFSM 恢复路径直接复用既有状态；全新启动路径按 spec 构造元信息并推进 Start 迁移。
func InitOrResumeFSM(spec fsm.TransferMetaSpec, resumedState fsm.TransferState, freshStart bool) (fsm.TransferMeta, fsm.TransferState, []fsm.TransferEffect, []fsm.TransferEvent, error) {
	if !freshStart {
		if resumedState == nil || !resumedState.IsValid() {
			return ZeroVal[fsm.TransferMeta](), nil, nil, nil, fsm.ErrInvalidState
		}
		return fsm.TransferMetaOf(resumedState), resumedState, nil, nil, nil
	}
	meta, e1 := fsm.NewTransferMeta(spec)
	initSt, e2 := fsm.NewTransferState(meta)
	if err := FirstErr(e1, e2); err != nil {
		return ZeroVal[fsm.TransferMeta](), nil, nil, nil, err
	}
	nextSt, effs, evs, err := fsm.TransitionTransfer(initSt, fsm.TransferInputStart())
	return meta, nextSt, effs, evs, err
}

// ComputeStreamStagePaths 按方向/TransferID/世代确定性派生流式传输的远端或本地暂存路径。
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

// IsDeterministicNotAppliedErr 判定提交错误是否确定未落地（可安全判 NotApplied 而非 OutcomeUnknown）。
func IsDeterministicNotAppliedErr(err error) bool {
	return errors.Is(err, ports.ErrAlreadyExists) || errors.Is(err, ports.ErrRemoteAnchorMismatch) || errors.Is(err, ports.ErrRemoteIsDir) ||
		errors.Is(err, ports.ErrNotRegularFile) || errors.Is(err, ports.ErrSymlinkRejected) || errors.Is(err, ports.ErrPermissionDenied) ||
		errors.Is(err, ports.ErrInvalidArgument) || errors.Is(err, ports.ErrNotFound) || errors.Is(err, gate.ErrScopeEscalated)
}

// TransferProgressOf 自 TransferFSM 状态提取已确认偏移与分片计数。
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

// ValidateOptionalUploadAttrs 校验可选 ModTime 落在 RFC 3339 区间且可选期望摘要合法。
func ValidateOptionalUploadAttrs(modTime algebraic.Option[time.Time], expDig algebraic.Option[security.Digest]) error {
	mt, okM := modTime.Get()
	dig, okD := expDig.Get()
	return FirstErr(PickIf[error](okM && !ValidRFC3339(mt), domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "ModTime")), nil), PickIf[error](okD && !dig.IsValid(), domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "ExpectedDigest")), nil))
}

// ResolveRecursiveLimits 校验并归一化递归传输的最大条目数与总字节上限（0 取默认值）。
func ResolveRecursiveLimits(maxFiles int, maxBytes uint64) (int, uint64, error) {
	if maxFiles < 0 || maxFiles > MaxRecursiveFilesLimit {
		return 0, 0, domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldRange, domi18n.Str("field", "MaxFiles"), domi18n.Int("value", maxFiles), domi18n.Int("min", 0), domi18n.Int("max", MaxRecursiveFilesLimit))
	}
	if maxBytes > fsm.MaxTransferBytes {
		return 0, 0, domi18n.EF(fsm.ErrTransferSizeExceeded, domi18n.KeyCommonSizeLimit, domi18n.Str("kind", "MaxTotalBytes"), domi18n.Uint64("size", maxBytes), domi18n.Uint64("limit", fsm.MaxTransferBytes))
	}
	return PickIf(maxFiles == 0, DefaultMaxRecursiveFiles, maxFiles), PickIf(maxBytes == 0, fsm.MaxTransferBytes, maxBytes), nil
}
