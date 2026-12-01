package tools

import (
	"context"
	"encoding/base64"
	"encoding/json/jsontext"
	"strings"
	"unicode/utf8"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime/protocol"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime/tools/internal/toolutil"
	uctrans "github.com/wentf9/xops-cli/core/internal/usecase/transfer"
	"github.com/wentf9/xops-cli/core/ports"
)

type fileEditArg struct {
	OldText     string `json:"old_text"`
	NewText     string `json:"new_text"`
	ReplaceAll  bool   `json:"replace_all,omitzero"`
	FuzzyIndent bool   `json:"fuzzy_indent,omitzero"`
}

type fileArgs struct {
	Action         string                                           `json:"action"`
	Target         string                                           `json:"target"`
	Path           string                                           `json:"path,omitzero"`
	OldPath        string                                           `json:"old_path,omitzero"`
	NewPath        string                                           `json:"new_path,omitzero"`
	Content        algebraic.Option[string]                         `json:"content,omitzero"`
	ContentB64     algebraic.Option[string]                         `json:"content_b64,omitzero"`
	Edits          []fileEditArg                                    `json:"edits,omitzero"`
	Perm           algebraic.Option[uint32]                         `json:"perm,omitzero"`
	NoClobber      bool                                             `json:"no_clobber,omitzero"`
	CreateParents  bool                                             `json:"create_parents,omitzero"`
	FollowSymlinks bool                                             `json:"follow_symlinks,omitzero"`
	MaxBytes       int64                                            `json:"max_bytes,omitzero"`
	StartLine      algebraic.Option[int]                            `json:"start_line,omitzero"`
	EndLine        algebraic.Option[int]                            `json:"end_line,omitzero"`
	LineNumbers    bool                                             `json:"line_numbers,omitzero"`
	TreeDepth      algebraic.Option[int]                            `json:"tree_depth,omitzero"`
	MaxEntries     algebraic.Option[int]                            `json:"max_entries,omitzero"`
	IgnorePatterns algebraic.Option[[]string]                       `json:"ignore_patterns,omitzero"`
	ExpectedAnchor algebraic.Option[ports.RemoteFileAnchor]         `json:"expected_anchor,omitzero"`
	ExpectedDigest string                                           `json:"expected_digest,omitzero"`
	Risk           algebraic.Option[security.RiskLevel]             `json:"risk,omitzero"`
	Approval       algebraic.Option[protocol.ApprovalSubmissionDTO] `json:"approval,omitzero"`
}

func (r *Registry) callFile(ctx context.Context, rawArgs jsontext.Value) (protocol.CallToolResult, error) {
	if r.transfer == nil {
		return protocol.CallToolResult{}, domi18n.EF(ErrServiceUnavailable, domi18n.KeyCommonMissingDep, domi18n.Str("component", "TransferService"))
	}
	args, err := toolutil.DecodeToolArgs[fileArgs](rawArgs)
	if err != nil {
		return protocol.CallToolResult{}, err
	}
	base, err := r.buildTransferCallBase(ctx, args.Target, args.Risk, args.Approval)
	if err != nil {
		return protocol.CallToolResult{}, err
	}
	switch args.Action {
	case "read":
		return r.fileRead(ctx, base, args)
	case "write":
		return r.fileWrite(ctx, base, args)
	case "patch":
		return r.filePatch(ctx, base, args)
	case "stat":
		return r.fileStat(ctx, base, args)
	case "rename":
		return r.fileRename(ctx, base, args)
	case "list", "mkdir", "remove", "removedir":
		return r.fileWorkspaceOp(ctx, base, args)
	default:
		return protocol.CallToolResult{}, domi18n.EF(protocol.ErrInvalidParams, domi18n.KeyMCPUnknownToolAction, domi18n.Str("tool", protocol.ToolNameFile), domi18n.BoundStr("action", args.Action))
	}
}

func (r *Registry) fileRead(ctx context.Context, base uctrans.CallBase, args fileArgs) (protocol.CallToolResult, error) {
	rp, err := toolutil.ParseRemotePathParam("path", args.Path)
	if err != nil {
		return protocol.CallToolResult{}, err
	}
	startLine, endLine, hasRange, err := toolutil.ValidateFileReadLines(args.StartLine, args.EndLine)
	if err != nil {
		return protocol.CallToolResult{}, err
	}
	res, err := r.transfer.ReadFile(ctx, uctrans.ReadFileRequest{
		CallBase: base,
		Path:     rp,
		MaxBytes: args.MaxBytes,
	})
	if err != nil {
		return protocol.CallToolResult{}, err
	}
	isUTF8 := utf8.Valid(res.Content)
	utf8Content := ""
	rawForB64 := res.Content
	var sliceRes toolutil.FileLineSliceResult
	if isUTF8 {
		sliceRes = toolutil.SliceUTF8Lines(string(res.Content), startLine, endLine, hasRange, args.LineNumbers)
		utf8Content = sliceRes.Content
		if hasRange || args.LineNumbers {
			rawForB64 = []byte(utf8Content)
		}
	}
	return protocol.NewToolSuccessResult(struct {
		Stat              ports.RemoteFileStat `json:"stat"`
		Digest            security.Digest      `json:"digest"`
		Content           string               `json:"content,omitzero"`
		ContentB64        string               `json:"content_b64"`
		IsUTF8            bool                 `json:"is_utf8"`
		TotalLines        int                  `json:"total_lines,omitzero"`
		ReturnedStartLine int                  `json:"returned_start_line,omitzero"`
		ReturnedEndLine   int                  `json:"returned_end_line,omitzero"`
		Truncated         bool                 `json:"truncated,omitzero"`
	}{
		Stat:              res.Stat,
		Digest:            res.Digest,
		Content:           utf8Content,
		ContentB64:        base64.StdEncoding.EncodeToString(rawForB64),
		IsUTF8:            isUTF8,
		TotalLines:        sliceRes.TotalLines,
		ReturnedStartLine: sliceRes.ReturnedStartLine,
		ReturnedEndLine:   sliceRes.ReturnedEndLine,
		Truncated:         sliceRes.Truncated,
	})
}

func (r *Registry) fileWrite(ctx context.Context, base uctrans.CallBase, args fileArgs) (protocol.CallToolResult, error) {
	rp, err := toolutil.ParseRemotePathParam("path", args.Path)
	if err != nil {
		return protocol.CallToolResult{}, err
	}
	data, err := toolutil.DecodeTextOrBase64(args.Content, args.ContentB64)
	if err != nil {
		return protocol.CallToolResult{}, err
	}
	permOpt, err := toolutil.ParseOptionalPerm(args.Perm)
	if err != nil {
		return protocol.CallToolResult{}, err
	}
	res, err := r.transfer.WriteFile(ctx, uctrans.WriteFileRequest{
		CallBase:       base,
		Path:           rp,
		Content:        data,
		Perm:           permOpt,
		NoClobber:      args.NoClobber,
		CreateParents:  args.CreateParents,
		ExpectedAnchor: args.ExpectedAnchor,
	})
	if err != nil {
		return protocol.CallToolResult{}, err
	}
	return protocol.NewToolSuccessResult(struct {
		Stat         ports.RemoteFileStat `json:"stat"`
		BytesWritten int64                `json:"bytes_written"`
		Digest       security.Digest      `json:"digest"`
	}{res.Stat, res.BytesWritten, res.Digest})
}

func (r *Registry) filePatch(ctx context.Context, base uctrans.CallBase, args fileArgs) (protocol.CallToolResult, error) {
	rp, err := toolutil.ParseRemotePathParam("path", args.Path)
	if err != nil {
		return protocol.CallToolResult{}, err
	}
	if len(args.Edits) == 0 {
		return protocol.CallToolResult{}, domi18n.EF(protocol.ErrInvalidParams, domi18n.KeyCommonFieldEmpty, domi18n.Str("field", "edits"))
	}
	edits := make([]uctrans.TextEdit, 0, len(args.Edits))
	for i, e := range args.Edits {
		te, eErr := uctrans.NewTextEditWithOptions(e.OldText, e.NewText, uctrans.TextEditOptions{
			ReplaceAll:  e.ReplaceAll,
			FuzzyIndent: e.FuzzyIndent,
		})
		if eErr != nil {
			return protocol.CallToolResult{}, domi18n.WrapS(protocol.ErrInvalidParams, eErr, domi18n.KeyCommonIndexInvalid, domi18n.Str("field", "edits"), domi18n.Int("index", i))
		}
		edits = append(edits, te)
	}
	expDigest, err := toolutil.ParseOptionalDigest(args.ExpectedDigest)
	if err != nil {
		return protocol.CallToolResult{}, err
	}
	res, err := r.transfer.PatchFile(ctx, uctrans.PatchFileRequest{
		CallBase:       base,
		Path:           rp,
		Edits:          edits,
		ExpectedAnchor: args.ExpectedAnchor,
		ExpectedDigest: expDigest,
		MaxBytes:       args.MaxBytes,
	})
	if err != nil {
		return protocol.CallToolResult{}, err
	}
	var lintWarning string
	if strings.HasSuffix(strings.ToLower(rp.String()), ".json") {
		lintWarning = toolutil.LintJSONBytes(res.PatchedContent)
	}
	return protocol.NewToolSuccessResult(struct {
		BeforeStat   ports.RemoteFileStat `json:"before_stat"`
		AfterStat    ports.RemoteFileStat `json:"after_stat"`
		BeforeDigest security.Digest      `json:"before_digest"`
		AfterDigest  security.Digest      `json:"after_digest"`
		Replacements int                  `json:"replacements"`
		BytesWritten int64                `json:"bytes_written"`
		LintWarning  string               `json:"lint_warning,omitzero"`
	}{
		res.BeforeStat, res.AfterStat, res.BeforeDigest, res.AfterDigest, res.Replacements, res.BytesWritten, lintWarning,
	})
}

func (r *Registry) fileStat(ctx context.Context, base uctrans.CallBase, args fileArgs) (protocol.CallToolResult, error) {
	rp, err := toolutil.ParseRemotePathParam("path", args.Path)
	if err != nil {
		return protocol.CallToolResult{}, err
	}
	depth, maxEntries, ignorePatterns, err := toolutil.ValidateStatTreeArgs(args.TreeDepth, args.MaxEntries, args.IgnorePatterns)
	if err != nil {
		return protocol.CallToolResult{}, err
	}
	if depth == 0 {
		st, err := r.transfer.Stat(ctx, uctrans.StatRequest{
			CallBase:       base,
			Path:           rp,
			FollowSymlinks: args.FollowSymlinks,
		})
		if err != nil {
			return protocol.CallToolResult{}, err
		}
		return protocol.NewToolSuccessResult(struct {
			Stat ports.RemoteFileStat `json:"stat"`
		}{st})
	}
	treeRes, err := r.transfer.StatTree(ctx, uctrans.StatTreeRequest{
		CallBase:       base,
		Path:           rp,
		FollowSymlinks: args.FollowSymlinks,
		TreeDepth:      depth,
		MaxEntries:     maxEntries,
		IgnorePatterns: ignorePatterns,
	})
	if err != nil {
		return protocol.CallToolResult{}, err
	}
	return toolutil.EncodeStatTreeResult(treeRes, depth)
}

func (r *Registry) fileRename(ctx context.Context, base uctrans.CallBase, args fileArgs) (protocol.CallToolResult, error) {
	oldP, err := toolutil.ParseRemotePathParam("old_path", args.OldPath)
	if err != nil {
		return protocol.CallToolResult{}, err
	}
	newP, err := toolutil.ParseRemotePathParam("new_path", args.NewPath)
	if err != nil {
		return protocol.CallToolResult{}, err
	}
	if err := r.transfer.RenameFile(ctx, uctrans.RenameFileRequest{
		CallBase:       base,
		OldPath:        oldP,
		NewPath:        newP,
		NoClobber:      args.NoClobber,
		ExpectedAnchor: args.ExpectedAnchor,
	}); err != nil {
		return protocol.CallToolResult{}, err
	}
	return protocol.NewToolSuccessResult(struct {
		Renamed bool               `json:"renamed"`
		OldPath pathalg.RemotePath `json:"old_path"`
		NewPath pathalg.RemotePath `json:"new_path"`
	}{true, oldP, newP})
}

func (r *Registry) fileWorkspaceOp(ctx context.Context, base uctrans.CallBase, args fileArgs) (protocol.CallToolResult, error) {
	rp, err := toolutil.ParseRemotePathParam("path", args.Path)
	if err != nil {
		return protocol.CallToolResult{}, err
	}
	switch args.Action {
	case "list":
		res, err := r.transfer.ListDir(ctx, uctrans.ListDirRequest{CallBase: base, Path: rp})
		if err != nil {
			return protocol.CallToolResult{}, err
		}
		return protocol.NewToolSuccessResult(struct {
			Path    pathalg.RemotePath     `json:"path"`
			Entries []ports.RemoteDirEntry `json:"entries"`
		}{res.Path, res.Entries})
	case "mkdir":
		permOpt, err := toolutil.ParseOptionalPerm(args.Perm)
		if err != nil {
			return protocol.CallToolResult{}, err
		}
		if err := r.transfer.MkdirAll(ctx, uctrans.MkdirAllRequest{CallBase: base, Path: rp, Perm: permOpt}); err != nil {
			return protocol.CallToolResult{}, err
		}
		return protocol.NewToolSuccessResult(struct {
			Created bool               `json:"created"`
			Path    pathalg.RemotePath `json:"path"`
		}{true, rp})
	case "remove":
		if err := r.transfer.Remove(ctx, uctrans.RemoveRequest{CallBase: base, Path: rp}); err != nil {
			return protocol.CallToolResult{}, err
		}
		return protocol.NewToolSuccessResult(struct {
			Removed bool               `json:"removed"`
			Path    pathalg.RemotePath `json:"path"`
		}{true, rp})
	default: // removedir
		if err := r.transfer.RemoveDir(ctx, uctrans.RemoveDirRequest{CallBase: base, Path: rp}); err != nil {
			return protocol.CallToolResult{}, err
		}
		return protocol.NewToolSuccessResult(struct {
			RemovedDir bool               `json:"removed_dir"`
			Path       pathalg.RemotePath `json:"path"`
		}{true, rp})
	}
}
