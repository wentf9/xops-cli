package toolutil

import (
	"bytes"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"time"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime/protocol"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime/tools/internal/wirecodec"
	uctrans "github.com/wentf9/xops-cli/core/internal/usecase/transfer"
	"github.com/wentf9/xops-cli/core/ports"
)

const (
	MaxFileStatTreeDepth      = 2
	DefaultFileStatMaxEntries = 100
	MaxFileStatEntries        = 500
)

func DefaultStatTreeIgnorePatterns() []string {
	return []string{".git", "node_modules", "__pycache__", ".venv", "dist", "target"}
}

type FileLineSliceResult = wirecodec.FileLineSliceResult

func ValidateFileReadLines(startOpt, endOpt algebraic.Option[int]) (startLine, endLine int, hasRange bool, err error) {
	return wirecodec.ValidateFileReadLines(startOpt, endOpt)
}

func SliceUTF8Lines(content string, startLine, endLine int, hasRange, lineNumbers bool) FileLineSliceResult {
	return wirecodec.SliceUTF8Lines(content, startLine, endLine, hasRange, lineNumbers)
}

func ValidateStatTreeArgs(
	depthOpt, maxEntriesOpt algebraic.Option[int],
	ignoreOpt algebraic.Option[[]string],
) (depth, maxEntries int, ignorePatterns []string, err error) {
	depth = depthOpt.OrElse(0)
	if depth < 0 || depth > MaxFileStatTreeDepth {
		return 0, 0, nil, fmt.Errorf("%w: tree_depth value %d is out of range [%d, %d]", protocol.ErrInvalidParams, depth, 0, MaxFileStatTreeDepth)
	}
	maxEntries = DefaultFileStatMaxEntries
	if v, ok := maxEntriesOpt.Get(); ok {
		if v < 1 || v > MaxFileStatEntries {
			return 0, 0, nil, fmt.Errorf("%w: max_entries value %d is out of range [%d, %d]", protocol.ErrInvalidParams, v, 1, MaxFileStatEntries)
		}
		maxEntries = v
	}
	if pats, ok := ignoreOpt.Get(); ok {
		ignorePatterns = pats
	} else {
		ignorePatterns = DefaultStatTreeIgnorePatterns()
	}
	return depth, maxEntries, ignorePatterns, nil
}

func EncodeStatTreeResult(res uctrans.StatTreeResult, depth int) (protocol.CallToolResult, error) {
	type entryDTO struct {
		Path      pathalg.RemotePath   `json:"path"`
		RelPath   string               `json:"rel_path"`
		Name      string               `json:"name"`
		FileType  ports.RemoteFileType `json:"file_type"`
		Size      int64                `json:"size"`
		Mode      fs.FileMode          `json:"mode"`
		ModeOctal string               `json:"mode_octal"`
		ModeStr   string               `json:"mode_str"`
		ModTime   time.Time            `json:"mod_time,omitzero"`
		Depth     int                  `json:"depth"`
	}
	entries := make([]entryDTO, 0, len(res.Entries))
	for _, e := range res.Entries {
		octal, human := wirecodec.FormatFileMode(e.Mode)
		entries = append(entries, entryDTO{
			Path: e.Path, RelPath: e.RelPath, Name: e.Name, FileType: e.FileType,
			Size: e.Size, Mode: e.Mode, ModeOctal: octal, ModeStr: human, ModTime: e.ModTime, Depth: e.Depth,
		})
	}
	return protocol.NewToolSuccessResult(struct {
		Stat      wirecodec.FileStatDTO `json:"stat"`
		Entries   []entryDTO            `json:"entries"`
		Truncated bool                  `json:"truncated"`
		TreeDepth int                   `json:"tree_depth"`
	}{
		Stat: wirecodec.ProjectFileStat(res.Root), Entries: entries, Truncated: res.Truncated, TreeDepth: depth,
	})
}

func LintJSONBytes(data []byte) string {
	dec := jsontext.NewDecoder(bytes.NewReader(data))
	if _, err := dec.ReadValue(); err != nil {
		return security.SanitizePromptText(err.Error())
	}
	tok, err := dec.ReadToken()
	if errors.Is(err, io.EOF) {
		return ""
	}
	if err != nil {
		return security.SanitizePromptText(err.Error())
	}
	return security.SanitizePromptText("unexpected trailing JSON token: " + tok.Kind().String())
}
