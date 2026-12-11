package tools

import (
	"context"
	"encoding/json/jsontext"
	"fmt"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime/protocol"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime/tools/internal/toolutil"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime/tools/internal/wirecodec"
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
	Action         string                                   `json:"action"`
	Target         string                                   `json:"target"`
	Path           string                                   `json:"path,omitzero"`
	OldPath        string                                   `json:"old_path,omitzero"`
	NewPath        string                                   `json:"new_path,omitzero"`
	Content        algebraic.Option[string]                 `json:"content,omitzero"`
	ContentB64     algebraic.Option[string]                 `json:"content_b64,omitzero"`
	Edits          []fileEditArg                            `json:"edits,omitzero"`
	Perm           algebraic.Option[uint32]                 `json:"perm,omitzero"`
	PermOctal      algebraic.Option[string]                 `json:"perm_octal,omitzero"`
	Overwrite      bool                                     `json:"overwrite,omitzero"`
	NoClobber      bool                                     `json:"no_clobber,omitzero"`
	CreateParents  bool                                     `json:"create_parents,omitzero"`
	FollowSymlinks bool                                     `json:"follow_symlinks,omitzero"`
	MaxBytes       int64                                    `json:"max_bytes,omitzero"`
	StartLine      algebraic.Option[int]                    `json:"start_line,omitzero"`
	EndLine        algebraic.Option[int]                    `json:"end_line,omitzero"`
	LineNumbers    bool                                     `json:"line_numbers,omitzero"`
	IncludeB64     bool                                     `json:"include_b64,omitzero"`
	TreeDepth      algebraic.Option[int]                    `json:"tree_depth,omitzero"`
	MaxEntries     algebraic.Option[int]                    `json:"max_entries,omitzero"`
	IgnorePatterns algebraic.Option[[]string]               `json:"ignore_patterns,omitzero"`
	ExpectedAnchor algebraic.Option[ports.RemoteFileAnchor] `json:"expected_anchor,omitzero"`
	ExpectedDigest string                                   `json:"expected_digest,omitzero"`
	Risk           algebraic.Option[security.RiskLevel]     `json:"risk,omitzero"`
}

func (r *Registry) callFile(ctx context.Context, rawArgs jsontext.Value, approver ports.ApprovalPort) (protocol.CallToolResult, error) {
	args, err := toolutil.DecodeToolArgs[fileArgs](rawArgs)
	if err != nil {
		return protocol.CallToolResult{}, err
	}
	if r.transfer == nil {
		return protocol.CallToolResult{}, fmt.Errorf("%w: TransferService is required", ErrServiceUnavailable)
	}
	base, err := r.buildTransferCallBase(ctx, args.Target, args.Risk, approver)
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
		return protocol.CallToolResult{}, fmt.Errorf("%w: unknown action %s for MCP tool %s", protocol.ErrInvalidParams, args.Action, protocol.ToolNameFile)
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
	return wirecodec.EncodeFileReadResult(res.Stat, res.Digest, res.Content, startLine, endLine, hasRange, args.LineNumbers, args.IncludeB64)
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
	permOpt, err := wirecodec.ParsePermOrOctal(args.Perm, args.PermOctal)
	if err != nil {
		return protocol.CallToolResult{}, err
	}
	ovPol, effNoClobber, err := toolutil.ResolveMCPOverwritePolicy(args.Overwrite, args.NoClobber, args.ExpectedAnchor.IsSome())
	if err != nil {
		return protocol.CallToolResult{}, err
	}
	res, err := r.transfer.WriteFile(ctx, uctrans.WriteFileRequest{
		CallBase:        base,
		Path:            rp,
		Content:         data,
		Perm:            permOpt,
		NoClobber:       effNoClobber,
		OverwritePolicy: ovPol,
		CreateParents:   args.CreateParents,
		ExpectedAnchor:  args.ExpectedAnchor,
	})
	if err != nil {
		return protocol.CallToolResult{}, err
	}
	return wirecodec.EncodeFileWriteResult(res.Stat, res.BytesWritten, res.Digest)
}

func (r *Registry) filePatch(ctx context.Context, base uctrans.CallBase, args fileArgs) (protocol.CallToolResult, error) {
	rp, err := toolutil.ParseRemotePathParam("path", args.Path)
	if err != nil {
		return protocol.CallToolResult{}, err
	}
	if len(args.Edits) == 0 {
		return protocol.CallToolResult{}, fmt.Errorf("%w: edits must not be empty", protocol.ErrInvalidParams)
	}
	edits := make([]uctrans.TextEdit, 0, len(args.Edits))
	for i, e := range args.Edits {
		te, eErr := uctrans.NewTextEditWithOptions(e.OldText, e.NewText, uctrans.TextEditOptions{
			ReplaceAll:  e.ReplaceAll,
			FuzzyIndent: e.FuzzyIndent,
		})
		if eErr != nil {
			return protocol.CallToolResult{}, fmt.Errorf("%w: edits[%d] is invalid: %w", protocol.ErrInvalidParams, i, eErr)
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
	return wirecodec.EncodeFilePatchResult(
		res.BeforeStat, res.AfterStat, res.BeforeDigest, res.AfterDigest,
		res.Replacements, res.BytesWritten, lintWarning,
	)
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
		return wirecodec.EncodeFileStatResult(st)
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
	ovPol, effNoClobber, err := toolutil.ResolveMCPOverwritePolicy(args.Overwrite, args.NoClobber, args.ExpectedAnchor.IsSome())
	if err != nil {
		return protocol.CallToolResult{}, err
	}
	if err := r.transfer.RenameFile(ctx, uctrans.RenameFileRequest{
		CallBase:        base,
		OldPath:         oldP,
		NewPath:         newP,
		NoClobber:       effNoClobber,
		OverwritePolicy: ovPol,
		ExpectedAnchor:  args.ExpectedAnchor,
	}); err != nil {
		return protocol.CallToolResult{}, err
	}
	return wirecodec.EncodeFileRenameResult(oldP, newP)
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
		return wirecodec.EncodeFileListResult(res.Path, res.Entries)
	case "mkdir":
		permOpt, err := wirecodec.ParsePermOrOctal(args.Perm, args.PermOctal)
		if err != nil {
			return protocol.CallToolResult{}, err
		}
		if err := r.transfer.MkdirAll(ctx, uctrans.MkdirAllRequest{CallBase: base, Path: rp, Perm: permOpt}); err != nil {
			return protocol.CallToolResult{}, err
		}
		return wirecodec.EncodeFileMkdirResult(rp)
	case "remove":
		if err := r.transfer.Remove(ctx, uctrans.RemoveRequest{CallBase: base, Path: rp}); err != nil {
			return protocol.CallToolResult{}, err
		}
		return wirecodec.EncodeFileRemoveResult(rp)
	case "removedir":
		if err := r.transfer.RemoveDir(ctx, uctrans.RemoveDirRequest{CallBase: base, Path: rp}); err != nil {
			return protocol.CallToolResult{}, err
		}
		return wirecodec.EncodeFileRemoveDirResult(rp)
	default:
		return protocol.CallToolResult{}, fmt.Errorf("%w: unknown action %s for MCP tool %s", protocol.ErrInvalidParams, args.Action, protocol.ToolNameFile)
	}
}
