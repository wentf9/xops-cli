package obsprobe

import (
	"cmp"
	"fmt"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/execution"
)

const guiGeomHelpers = `xops_wh() { W=$(printf '%s' "$1" | awk -F"$2" 'NF>=2&&$1+0>0&&$2+0>0{print int($1);exit}'); H=$(printf '%s' "$1" | awk -F"$2" 'NF>=2&&$1+0>0&&$2+0>0{print int($2);exit}'); }
xops_geom() {
  W=''; H=''
  if [ -n "${WAYLAND_DISPLAY:-}" ] && command -v wlr-randr >/dev/null 2>&1; then xops_wh "$(wlr-randr 2>/dev/null | awk '/current/{print $1;exit}')" x; fi
  [ -z "$W" ] || [ -z "$H" ] && xops_wh "$(xdotool getdisplaygeometry 2>/dev/null || true)" ' '
  if [ -z "$W" ] || [ -z "$H" ]; then D=$(xdpyinfo 2>/dev/null | awk '/dimensions:/{print $2;exit}'); [ -z "$D" ] && D=$(xrandr --current 2>/dev/null | awk '/\*/{print $1;exit}'); xops_wh "$D" x; fi
  RES_W=${W:-1920}; RES_H=${H:-1080}
}
xops_px() { V=$(( $1 * $2 / 1000 )); [ "$V" -ge "$2" ] && V=$(( $2 - 1 )); [ "$V" -lt 0 ] && V=0; printf '%d' "$V"; }
xops_geom
`

func writeGUIGeometryHelpers(b *strings.Builder) { b.WriteString(guiGeomHelpers) }

func writeGUIInputDispatch(b *strings.Builder, waylandCmd, x11Cmd string) {
	fmt.Fprintf(
		b,
		"if [ -n \"${WAYLAND_DISPLAY:-}\" ] && command -v ydotool >/dev/null 2>&1; then\n"+
			"  %s\n"+
			"elif command -v xdotool >/dev/null 2>&1; then\n"+
			"  %s\n"+
			"else\n"+
			"  echo 'no gui input tool available' >&2; exit 127\n"+
			"fi\n",
		waylandCmd, x11Cmd,
	)
}

func writeGUIActionBody(b *strings.Builder, spec GUIActionSpec) error {
	switch spec.Action {
	case GUIActionScreenshot:
		return nil
	case GUIActionClick, GUIActionDoubleClick, GUIActionRightClick, GUIActionMove:
		fmt.Fprintf(b, "PX=$(xops_px %d \"$RES_W\"); PY=$(xops_px %d \"$RES_H\")\n", spec.X, spec.Y)
		wl, x11 := pointerActionCmds(spec.Action)
		writeGUIInputDispatch(b, wl, x11)
		return nil
	case GUIActionDrag:
		fmt.Fprintf(b, "SX=$(xops_px %d \"$RES_W\"); SY=$(xops_px %d \"$RES_H\"); EX=$(xops_px %d \"$RES_W\"); EY=$(xops_px %d \"$RES_H\")\n", spec.StartX, spec.StartY, spec.EndX, spec.EndY)
		writeGUIInputDispatch(b,
			`ydotool mousemove -a -x "$SX" -y "$SY" && ydotool click 0x40 && ydotool mousemove -a -x "$EX" -y "$EY" && ydotool click 0x80`,
			`xdotool mousemove --sync "$SX" "$SY" mousedown 1 mousemove --sync "$EX" "$EY" mouseup 1`)
		return nil
	case GUIActionScroll:
		clicks := cmp.Or(spec.Clicks, 3)
		dx, dy, btn := scrollActionArgs(spec.Direction, clicks)
		fmt.Fprintf(b, "PX=$(xops_px %d \"$RES_W\"); PY=$(xops_px %d \"$RES_H\")\n", spec.X, spec.Y)
		writeGUIInputDispatch(b,
			fmt.Sprintf(`ydotool mousemove -a -x "$PX" -y "$PY" && ydotool mousemove -w -x %d -y %d`, dx, dy),
			fmt.Sprintf(`xdotool mousemove --sync "$PX" "$PY" click --repeat %d %d`, clicks, btn))
		return nil
	case GUIActionType:
		q, err := execution.QuotePOSIX(spec.Text)
		if err != nil {
			return err
		}
		writeGUIInputDispatch(b, "ydotool type -- "+q, "xdotool type --clearmodifiers -- "+q)
		return nil
	case GUIActionKey:
		q, err := execution.QuotePOSIX(spec.Key)
		if err != nil {
			return err
		}
		writeGUIInputDispatch(b, "ydotool key -- "+q, "xdotool key --clearmodifiers -- "+q)
		return nil
	default:
		return ErrInvalidGUIInput
	}
}

func pointerActionCmds(act GUIActionKind) (wl, x11 string) {
	switch act {
	case GUIActionClick:
		return `ydotool mousemove -a -x "$PX" -y "$PY" && ydotool click 0xC0`, `xdotool mousemove --sync "$PX" "$PY" click 1`
	case GUIActionDoubleClick:
		return `ydotool mousemove -a -x "$PX" -y "$PY" && ydotool click --repeat 2 0xC0`, `xdotool mousemove --sync "$PX" "$PY" click --repeat 2 1`
	case GUIActionRightClick:
		return `ydotool mousemove -a -x "$PX" -y "$PY" && ydotool click 0xC1`, `xdotool mousemove --sync "$PX" "$PY" click 3`
	default:
		return `ydotool mousemove -a -x "$PX" -y "$PY"`, `xdotool mousemove --sync "$PX" "$PY"`
	}
}

func scrollActionArgs(dir ScrollDirection, clicks int) (dx, dy, btn int) {
	switch dir {
	case ScrollUp:
		return 0, clicks, 4
	case ScrollDown:
		return 0, -clicks, 5
	case ScrollLeft:
		return -clicks, 0, 6
	default:
		return clicks, 0, 7
	}
}
func writeGUIScreenshotSnippet(b *strings.Builder) error {
	qStart, e1 := execution.QuotePOSIX(screenshotStartMarker)
	qEnd, e2 := execution.QuotePOSIX(screenshotEndMarker)
	if err := cmp.Or(e1, e2); err != nil {
		return err
	}
	b.WriteString(
		"SHOT=\"$XOPS_TMP/shot.png\"\n" +
			"if [ -n \"${WAYLAND_DISPLAY:-}\" ] && command -v grim >/dev/null 2>&1; then grim \"$SHOT\"\n" +
			"elif command -v maim >/dev/null 2>&1; then maim \"$SHOT\"\n" +
			"elif command -v scrot >/dev/null 2>&1; then scrot -o \"$SHOT\"\n" +
			"elif command -v import >/dev/null 2>&1; then import -window root \"$SHOT\"\n" +
			"else echo 'no screenshot tool available' >&2; exit 127; fi\n",
	)
	fmt.Fprintf(b, "printf '%%s\\n' %s\nbase64 < \"$SHOT\" | tr -d '\\r\\n'\nprintf '\\n%%s\\n' %s\n", qStart, qEnd)
	return nil
}
