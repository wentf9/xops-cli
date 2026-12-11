package tui

import (
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/internal/i18n"
)

//xops:opaque
//xops:failclosed
type ViewKind uint8

const (
	ViewInvalid ViewKind = iota
	ViewHosts
	ViewMetrics
	ViewLogs
	ViewOperations
	ViewHelp
)

func (v ViewKind) IsValid() bool { return v >= ViewHosts && v <= ViewHelp }

func (v ViewKind) IsZero() bool { return v == ViewInvalid }

func (v ViewKind) String() string {
	switch v {
	case ViewHosts:
		return "Hosts"
	case ViewMetrics:
		return "Metrics"
	case ViewLogs:
		return "Logs"
	case ViewOperations:
		return "Operations"
	case ViewHelp:
		return "Help"
	default:
		return "Invalid"
	}
}

func (v ViewKind) LabelKey() domi18n.MessageID {
	switch v {
	case ViewHosts:
		return i18n.KeyTUIViewHosts
	case ViewMetrics:
		return i18n.KeyTUIViewMetrics
	case ViewLogs:
		return i18n.KeyTUIViewLogs
	case ViewOperations:
		return i18n.KeyTUIViewOperations
	case ViewHelp:
		return i18n.KeyTUIViewHelp
	default:
		return i18n.KeyTUIViewInvalid
	}
}

func (v ViewKind) Next() ViewKind {
	if !v.IsValid() || v == ViewHelp {
		return ViewHosts
	}
	return v + 1
}

func (v ViewKind) Prev() ViewKind {
	if !v.IsValid() || v == ViewHosts {
		return ViewHelp
	}
	return v - 1
}

//xops:opaque
//xops:failclosed
type StreamKind uint8

const (
	StreamKindInvalid StreamKind = iota
	StreamKindMetrics
	StreamKindLogs
)

func (k StreamKind) IsValid() bool { return k == StreamKindMetrics || k == StreamKindLogs }

func (k StreamKind) IsZero() bool { return k == StreamKindInvalid }

func (k StreamKind) String() string {
	switch k {
	case StreamKindMetrics:
		return "metrics"
	case StreamKindLogs:
		return "logs"
	default:
		return "invalid"
	}
}

func (k StreamKind) LabelKey() domi18n.MessageID {
	switch k {
	case StreamKindMetrics:
		return i18n.KeyTUIStreamKindMetrics
	case StreamKindLogs:
		return i18n.KeyTUIStreamKindLogs
	default:
		return domi18n.MessageIDInvalid
	}
}
