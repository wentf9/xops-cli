package xferfmt

import (
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"

	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
)

type SFTPStatJSONView struct {
	Stat  engine.RemoteFileStat
	Trace clikit.OperationTrace
}

func (v SFTPStatJSONView) MarshalJSONTo(e *jsontext.Encoder) error {
	raw, err := jsonv2.Marshal(v.Stat)
	if err != nil {
		return err
	}
	if !v.Trace.IsValid() {
		return e.WriteValue(raw)
	}
	var fields map[string]jsontext.Value
	if err := jsonv2.Unmarshal(raw, &fields); err != nil {
		return err
	}
	opRaw, err := jsonv2.Marshal(v.Trace.OperationID)
	if err != nil {
		return err
	}
	trRaw, err := jsonv2.Marshal(v.Trace.TraceID)
	if err != nil {
		return err
	}
	fields["operation_id"] = jsontext.Value(opRaw)
	fields["trace_id"] = jsontext.Value(trRaw)
	return jsonv2.MarshalEncode(e, fields, jsonv2.Deterministic(true))
}
