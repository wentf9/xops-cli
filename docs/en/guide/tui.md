# Terminal Workbench (TUI)

XOps v2 includes a full-featured interactive terminal workbench (`xops tui`) built purely on **Bubble Tea v2** and **Lipgloss v2** (zero `bubbles`/`huh` dependencies, with adaptive light/dark theme detection via `tea.BackgroundColorMsg`). It combines 3-entity node CRUD, multi-select batch tagging, pure `[]byte` Vault unlock/lock, color metrics progress bars, manual/Docker container log streaming, live operation/pool projections, and supervised interactive SSH terminal takeover in one event-driven interface.

## 1. Launching the Workbench

```bash
# Start with defaults (AltScreen enabled)
xops tui

# Focus a specific node, customize metrics refresh interval, or disable AltScreen
xops tui --node web-01 --refresh 2s
xops tui --no-alt-screen

# Pair with a strict security policy or explicit initial language
xops tui --policy strict --lang zh
```

| Flag | Description |
| --- | --- |
| `--node <id>` | Initial focused target node ID |
| `--refresh <duration>` | Metrics streaming refresh interval (e.g. `2s`, `5s`) |
| `--no-alt-screen` | Disable the alternate screen buffer |
| `--policy <profile>` | Policy profile: `direct_operator` \| `strict` \| `strict_agent` |
| `--lang <en\|zh>` | Initial display language on startup (otherwise auto-detected; toggle live with uppercase `L`) |

> `xops tui` is strictly interactive and rejects `--json`.

## 2. Five Workbench Views

The header displays all 5 view tabs alongside live event counters (`events`, `dropped`, `streams`):

1. **`1:Hosts`**: Displays all loaded managed hosts/nodes (ID, endpoint, user, `origin`, bound `profiles`, read-only `sync_source`, and effective `[tags]`), the current inventory revision (`rev`), and active `default_identity`, supporting single-CAS 3-entity node creation and lossless-merge editing (`n`/`e`, with comma-separated `Profiles` binding, optional blank SSH user to omit a direct identity and statically inherit from `Profiles` or `default_identity`, read-only display and lossless preservation of `sync_source` across edits/batch-tagging, plus inline `Ctrl+T` async `ProbeShell` and `Ctrl+S`/`Enter` save), confirmed deletion (`d`), multi-select and batch tagging (`Space`/`a`/`v`/`g`), live filtering, and `Enter` interactive SSH takeover.
2. **`2:Metrics`**: Displays color progress bars for live CPU, memory, and disk utilization alongside 1/5/15m load averages and top processes, supporting `p`/`Space` pause/resume, `s` CPU/Mem/PID sort cycling, and `o` asc/desc order toggling.
3. **`3:Logs`**: Streams remote log lines (default `/var/log/syslog`), opens a manual log path modal via `l` (when in Logs view), and provides a `CapInspect`-gated Docker container picker via `c` (`ListDockerContainers`; **automatic `/var/log/*.log` scanning is permanently excluded**), plus `/` search, `f` filter-only toggle, `h` highlight toggle, `n`/`N` match navigation, and explicit `[truncated]` indicators on oversized lines.
4. **`4:Operations`**: Aggregates live operation states (`RUNNING`, `OK`, `FAILED`, `UNKNOWN`), connection pool lease activity, and system diagnostics.
5. **`?:Help`**: Displays the built-in keybinding cheat sheet at any time.

## 3. Complete Keybindings

| Key | Scope | Action |
| --- | --- | --- |
| `1` / `2` / `3` / `4` / `?` | Global | Jump directly to Hosts / Metrics / Logs / Operations / Help |
| `Tab` / `Shift+Tab` | Global | Cycle forward / backward through views |
| `j` / `k` or `Down` / `Up`, `PgUp` / `PgDn` | Hosts / Logs | Move host selection cursor or scroll logs |
| `Home` / `G` / `End` (plus `g` in Logs) | Hosts / Logs | Jump to top / bottom of current list or log buffer |
| `/` | Global | Enter live search/filter mode (`Enter` apply, `Esc` clear, `Backspace` edit) |
| `r` | Global | Refresh atomic inventory snapshot from the Engine |
| `Ctrl+U` / `Ctrl+L` | Global | Open Vault unlock modal (pure `[]byte` masked passphrase input; `Tab` switches passphrase/`key_file`, zeroized via `clear(buf)` on submit/cancel/`Esc`) / lock Vault |
| `m` | Global | Switch to Metrics view and start live metrics streaming for the selected host |
| `l` (lowercase) | Global / Logs | Start log stream for selected host from other views; open manual log path modal when already in Logs view |
| `x` | Global | Stop all active metrics and log streams |
| `L` (uppercase) | Global | **Live language toggle** (English / Simplified Chinese): immediately re-renders all 5 views and modals, and syncs `Enter` SSH takeover prompts |
| `n` / `e` / `d` / `Ctrl+T` | Hosts | Create managed node / lossless-merge edit managed node (`Ctrl+S`/`Enter` save, `Ctrl+T` probe inside modal) / confirm delete / probe selected host shell |
| `Space` / `a` / `v` / `g` / `Esc` | Hosts | Toggle current node selection / select or deselect all visible / invert visible selection / open batch tag modal / clear selection |
| `Enter` | Hosts | **Supervised SSH takeover**: cleanly drains TUI -> releases terminal to interactive SSH -> automatically restores TUI on exit |
| `p` / `Space` / `s` / `o` | Metrics | Pause or resume sampling / cycle top-process sort (`CPU` / `Mem` / `PID`) / toggle ascending or descending order |
| `c` / `f` / `h` / `n` / `N` | Logs | Open Docker container picker / toggle matching-lines-only filter / toggle keyword highlight / jump to next or previous search match |
| `q` / `Ctrl+C` | Global | Quit cleanly, zeroize modal buffers, and deterministically restore terminal state |

### Live Language Toggle (`L`) Behavior

- **Case-Sensitive Distinction**: Uppercase **`L`** toggles display language between English and Simplified Chinese; lowercase **`l`** starts live remote log streaming.
- **Filter-Mode Safe**: While editing a filter after pressing `/`, typing uppercase `L` appends `L` to the filter query instead of switching language. Once you exit filter editing (`Enter` or `Esc`), `L` resumes toggling language.
- **Synced with Interactive SSH Takeover**: Toggling with `L` immediately notifies the host interaction adapter (`OnLocaleChange`), so subsequent `Enter` SSH takeover prompts (such as host-key verification and passphrase prompts) automatically render in the newly selected language, and the selected language persists when returning to the workbench.
- **Session-Scoped & Zero Disk Writes**: The switch applies in-memory for the current TUI session only and does not modify `~/.xops/config.yaml`.

## 4. Real-Time Safety Banners

Two high-visibility safety banners appear automatically above the view body when triggered:

- **Red Circuit-Break Banner (`SECURITY GATE HALTED`)**: Shown immediately if the Engine enters the irreversible `Halted` state (e.g. an audit post-write failure under `strict_agent`), surfacing the exact halt reason.
- **Amber Warning Banner (`WARNING: OutcomeUnknown detected — DO NOT auto-retry`)**: Shown whenever an operation stream records an `OutcomeUnknown` outcome so operators inspect remote state rather than replaying mutations.
