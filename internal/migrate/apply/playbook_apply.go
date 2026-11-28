package apply

import (
	"bytes"
	"context"
	jsonv2 "encoding/json/v2"
	"errors"

	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/playbook"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/i18n"
	"go.yaml.in/yaml/v3"
)

// ApplyPlaybook 将转换且零阻断的 v2 Playbook 经 ScopedRootFS 原子写入目标路径（默认拒覆写），
// 并立即从磁盘回读使用与 cmdops.DecodePlaybookDocument 同源的严格 YAML->JSON->playbook.Playbook
// 判别式管线复验 AST 合法性与 VersionV2 不变量。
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
	pb, err := decodeVerifiedPlaybookYAML(readBack)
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

// decodeVerifiedPlaybookYAML 严格镜像 cmdops.DecodePlaybookDocument（YAML AST -> 无别名无重键映射 ->
// Deterministic JSON/v2 -> playbook.Playbook 判别式解码），校验 IsValid() && Version() == VersionV2。
func decodeVerifiedPlaybookYAML(raw []byte) (playbook.Playbook, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return zeroVal[playbook.Playbook](), i18n.E(i18n.KeyCLIPlaybookEmpty)
	}
	var doc yaml.Node
	if err := yaml.Unmarshal(trimmed, &doc); err != nil {
		return zeroVal[playbook.Playbook](), i18n.Wrap(err, i18n.KeyCLIPlaybookYAMLFailed)
	}
	val, err := yamlNodeToJSONValue(&doc)
	if err != nil {
		return zeroVal[playbook.Playbook](), err
	}
	jsonBytes, err := jsonv2.Marshal(val, jsonv2.Deterministic(true))
	if err != nil {
		return zeroVal[playbook.Playbook](), i18n.Wrap(err, i18n.KeyCLIPlaybookYAMLFailed)
	}
	var pb playbook.Playbook
	if err := jsonv2.Unmarshal(jsonBytes, &pb); err != nil {
		return zeroVal[playbook.Playbook](), err
	}
	if !pb.IsValid() || pb.Version() != playbook.VersionV2 {
		return zeroVal[playbook.Playbook](), i18n.E(i18n.KeyHostYAMLInvalidVersion, i18n.Int("version", int(pb.Version())))
	}
	return pb, nil
}

func yamlNodeToJSONValue(n *yaml.Node) (any, error) {
	if n == nil {
		return nil, i18n.E(i18n.KeyCLIPlaybookYAMLFailed)
	}
	switch n.Kind {
	case yaml.DocumentNode:
		if len(n.Content) != 1 {
			return nil, i18n.E(i18n.KeyCLIPlaybookYAMLFailed)
		}
		return yamlNodeToJSONValue(n.Content[0])
	case yaml.AliasNode:
		return nil, i18n.E(i18n.KeyCLIPlaybookYAMLNoAlias)
	case yaml.MappingNode:
		return yamlMappingToMap(n)
	case yaml.SequenceNode:
		return yamlSeqToSlice(n)
	case yaml.ScalarNode:
		if n.Tag == "!!timestamp" {
			return n.Value, nil
		}
		var v any
		if err := n.Decode(&v); err != nil {
			return nil, i18n.Wrap(err, i18n.KeyCLIPlaybookYAMLFailed)
		}
		return v, nil
	default:
		return nil, i18n.E(i18n.KeyCLIPlaybookYAMLFailed)
	}
}

func yamlSeqToSlice(n *yaml.Node) ([]any, error) {
	out := make([]any, 0, len(n.Content))
	for _, item := range n.Content {
		v, err := yamlNodeToJSONValue(item)
		if err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, nil
}

func yamlMappingToMap(n *yaml.Node) (map[string]any, error) {
	if len(n.Content)%2 != 0 {
		return nil, i18n.E(i18n.KeyCLIPlaybookYAMLFailed)
	}
	out := make(map[string]any, len(n.Content)/2)
	for i := 0; i < len(n.Content); i += 2 {
		kNode, vNode := n.Content[i], n.Content[i+1]
		if kNode.Kind != yaml.ScalarNode {
			return nil, i18n.E(i18n.KeyCLIPlaybookYAMLFailed)
		}
		key := kNode.Value
		if _, dup := out[key]; dup {
			return nil, i18n.E(i18n.KeyCLIPlaybookYAMLDupKey, i18n.BoundStr("key", key))
		}
		val, err := yamlNodeToJSONValue(vNode)
		if err != nil {
			return nil, err
		}
		out[key] = val
	}
	return out, nil
}
