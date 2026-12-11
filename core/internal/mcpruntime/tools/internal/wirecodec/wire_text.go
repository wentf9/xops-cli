package wirecodec

import "github.com/wentf9/xops-cli/core/internal/foundation/textcodec"

const EncodingGB18030 = textcodec.EncodingGB18030

type WireTextResult = textcodec.WireTextResult

func DecodeWireText(raw []byte) WireTextResult { return textcodec.DecodeWireText(raw) }

func DecodeWirePrefix(raw []byte) WireTextResult { return textcodec.DecodeWirePrefix(raw) }

func DecodeWireSuffix(raw []byte) WireTextResult { return textcodec.DecodeWireSuffix(raw) }
