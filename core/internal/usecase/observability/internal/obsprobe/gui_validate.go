package obsprobe

import (
	"cmp"
	"fmt"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/execution"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
)

type GUIActionSpec struct {
	Action                  GUIActionKind
	Display, WaylandDisplay string
	X, Y, StartX, StartY    int
	EndX, EndY, Clicks      int
	Direction               ScrollDirection
	Text, Key               string
	IncludeShot             bool
}

func isAlnumASCII(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9')
}

func isASCIIDigits(s string, minLen, maxLen int) bool {
	if len(s) < minLen || len(s) > maxLen {
		return false
	}
	for i := range len(s) {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func isGUIKeyChar(b byte) bool { return isAlnumASCII(b) || b == '_' }

func ValidateX11Display(raw string) error {
	if len(raw) >= 2 && raw[0] == ':' {
		if disp, screen, hasDot := strings.Cut(raw[1:], "."); isASCIIDigits(disp, 1, 4) && (!hasDot || isASCIIDigits(screen, 1, 3)) {
			return nil
		}
	}
	return domi18n.EF(ErrInvalidGUIInput, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "DISPLAY"), domi18n.BoundStr("value", raw))
}

func ValidateWaylandDisplay(raw string) error {
	if num, ok := strings.CutPrefix(raw, "wayland-"); ok && isASCIIDigits(num, 1, 4) {
		return nil
	}
	return domi18n.EF(ErrInvalidGUIInput, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "WAYLAND_DISPLAY"), domi18n.BoundStr("value", raw))
}

func ValidateGUIKeySpec(raw string) error {
	parts := strings.Split(raw, "+")
	if raw == "" || len(raw) > 64 || len(parts) > 5 {
		return domi18n.EF(ErrInvalidGUIInput, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "key"), domi18n.BoundStr("value", raw))
	}
	for _, p := range parts {
		if len(p) == 0 || len(p) > 24 {
			return domi18n.EF(ErrInvalidGUIInput, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "key"), domi18n.BoundStr("value", raw))
		}
		for i := range len(p) {
			if !isGUIKeyChar(p[i]) {
				return domi18n.EF(ErrInvalidGUIInput, domi18n.KeyCommonFieldInvalid, domi18n.Str("field", "key"), domi18n.BoundStr("value", raw))
			}
		}
	}
	return nil
}

func ValidateGUIAction(spec GUIActionSpec) error {
	if !spec.Action.IsValid() {
		return domi18n.EF(ErrInvalidGUIInput, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "action"))
	}
	if spec.Display != "" {
		if err := ValidateX11Display(spec.Display); err != nil {
			return err
		}
	}
	if spec.WaylandDisplay != "" {
		if err := ValidateWaylandDisplay(spec.WaylandDisplay); err != nil {
			return err
		}
	}
	return validateGUIActionArgs(spec)
}

func validateGUIActionArgs(spec GUIActionSpec) error {
	switch spec.Action {
	case GUIActionScreenshot:
		return nil
	case GUIActionClick, GUIActionDoubleClick, GUIActionRightClick, GUIActionMove:
		return validateNormCoord(spec.X, spec.Y)
	case GUIActionDrag:
		return cmp.Or(validateNormCoord(spec.StartX, spec.StartY), validateNormCoord(spec.EndX, spec.EndY))
	case GUIActionScroll:
		if err := validateNormCoord(spec.X, spec.Y); err != nil {
			return err
		}
		if clicks := cmp.Or(spec.Clicks, 3); !spec.Direction.IsValid() || clicks < 1 || clicks > maxGUIClicks {
			return domi18n.EF(ErrInvalidGUIInput, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "scroll"))
		}
		return nil
	case GUIActionType:
		if spec.Text == "" || len(spec.Text) > maxGUITypeTextBytes || strings.ContainsRune(spec.Text, 0) {
			return domi18n.EF(ErrInvalidGUIInput, domi18n.KeyCommonInvalidTextChars, domi18n.Str("field", "text"))
		}
		if _, err := execution.QuotePOSIX(spec.Text); err != nil {
			return domi18n.WrapS(ErrInvalidGUIInput, err, domi18n.KeyCommonInvalidTextChars, domi18n.Str("field", "text"))
		}
		return nil
	case GUIActionKey:
		return ValidateGUIKeySpec(spec.Key)
	default:
		return ErrInvalidGUIInput
	}
}

func validateNormCoord(x, y int) error {
	if x < 0 || x > 1000 || y < 0 || y > 1000 {
		return domi18n.EF(ErrInvalidGUIInput, domi18n.KeyUCObsCoordsRange, domi18n.Int("x", x), domi18n.Int("y", y))
	}
	return nil
}

func BuildGUIScript(spec GUIActionSpec) (string, error) {
	if err := ValidateGUIAction(spec); err != nil {
		return "", err
	}
	var b strings.Builder
	b.WriteString("set -eu\nXOPS_TMP=$(mktemp -d)\nchmod 700 \"$XOPS_TMP\"\ntrap 'rm -rf \"$XOPS_TMP\"' EXIT\n")
	if err := writeGUIDisplayEnv(&b, spec); err != nil {
		return "", err
	}
	if guiActionNeedsGeometry(spec.Action) {
		writeGUIGeometryHelpers(&b)
	}
	if err := writeGUIActionBody(&b, spec); err != nil {
		return "", err
	}
	if spec.Action == GUIActionScreenshot || spec.IncludeShot {
		if err := writeGUIScreenshotSnippet(&b); err != nil {
			return "", err
		}
	}
	return b.String(), nil
}

func guiActionNeedsGeometry(act GUIActionKind) bool {
	return act >= GUIActionClick && act <= GUIActionScroll
}

func writeGUIDisplayEnv(b *strings.Builder, spec GUIActionSpec) error {
	if spec.Display != "" {
		q, err := execution.QuotePOSIX(spec.Display)
		if err != nil {
			return err
		}
		fmt.Fprintf(b, "export DISPLAY=%s\n", q)
	} else {
		b.WriteString("export DISPLAY=\"${DISPLAY:-:0}\"\n")
	}
	if spec.WaylandDisplay != "" {
		q, err := execution.QuotePOSIX(spec.WaylandDisplay)
		if err != nil {
			return err
		}
		fmt.Fprintf(b, "export WAYLAND_DISPLAY=%s\n", q)
	}
	return nil
}
