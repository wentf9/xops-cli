package wizard

import (
	"github.com/wentf9/xops-cli/core/domain/playbook"
	"github.com/wentf9/xops-cli/internal/migrate/transform"
	"github.com/wentf9/xops-cli/internal/playbookcodec"
)

func EncodeAndVerifyPlaybookYAML(plan transform.PlaybookMigrationPlan) ([]byte, playbook.Playbook, error) {
	var zero playbook.Playbook
	if plan.Report.HasBlocking() {
		return nil, zero, plan.Report.BlockingError()
	}
	encoded, err := plan.EncodePlaybookYAML()
	if err != nil {
		return nil, zero, err
	}
	pb, err := VerifyPlaybookV2YAML(encoded)
	if err != nil {
		return nil, zero, err
	}
	return encoded, pb, nil
}

func VerifyPlaybookV2YAML(raw []byte) (playbook.Playbook, error) {
	return playbookcodec.DecodeDocument(raw)
}
