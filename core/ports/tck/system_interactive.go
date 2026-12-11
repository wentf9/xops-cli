package tck

import (
	"testing"

	"github.com/wentf9/xops-cli/core/ports/tck/internal/tckinteract"
)

type TerminalFixture = tckinteract.TerminalFixture

type InteractionFixture = tckinteract.InteractionFixture

func RunTerminalSuite(t *testing.T, fx TerminalFixture) {
	t.Helper()
	tckinteract.RunTerminalSuite(t, fx)
}

func RunInteractionSuite(t *testing.T, fx InteractionFixture) {
	t.Helper()
	tckinteract.RunInteractionSuite(t, fx)
}
