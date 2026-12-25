# Terminal Workbench (TUI)

`xops tui` is XOps's built-in interactive terminal workbench with automatic light/dark theme detection. It combines host inventory management, batch tagging, Vault lock/unlock, live host metrics, remote file and Docker container log streaming, operation tracking, and interactive SSH session takeover in one interface.

## 1. Launching the Workbench

```bash
# Start with defaults (alternate screen buffer enabled)
xops tui

# Focus a specific node, customize metrics refresh interval, or disable AltScreen
xops tui --node web-01 --refresh 2s
xops tui --no-alt-screen

# Set policy profile, initial language, or monochrome theme
xops tui --policy strict_operator --lang en
xops tui --color never
```

| Flag | Description |
| --- | --- |
| `--node <id>` | Initial focused node ID on startup |
| `--refresh <duration>` | Metrics streaming refresh interval (e.g. `2s`, `5s`) |
| `--no-alt-screen` | Disable the alternate screen buffer |
| `--policy <profile>` | Policy profile: `direct_operator` (default) \| `strict_operator` (alias `strict`) \| `strict_agent` |
| `--dns-server <spec,...>` | Override custom DNS servers |
| `--lang <en\|zh>` | Initial display language (auto-detected if omitted; toggle live with uppercase `L`) |
| `--color <auto\|always\|never>` | Controls the terminal color profile (also honors `XOPS_COLOR`, `NO_COLOR`, `FORCE_COLOR`, and terminal capability detection), driving Bubble Tea v2 downsampling (TrueColor / 256 / 16-color). When resolved to colorless (e.g. `--color never` or `NO_COLOR=1`), switches to the accessible monochrome theme (preserving bold, reverse, and border contrast) and skips the `OSC 11` background light/dark probe |

> `xops tui` is strictly interactive and rejects `--json`.

### Typical Operator Workflow

1. Launch `xops tui` (press `Ctrl+U` if you need to unlock an offline vault).
2. In **`1:Hosts`**, press `/` to filter nodes and hit `Enter` to jump into an interactive SSH session (exiting SSH returns you cleanly to the workbench).
3. Press `m` on any node for live CPU/memory/disk and top-process metrics, or press `l` / `c` to tail remote log files or Docker container logs.

## 2. Five Workbench Views

The header displays all 5 view tabs alongside live event counters (`events`, `dropped`, `streams`):

1. **`1:Hosts`** (Inventory Management):
   - Lists all managed nodes and standalone hosts with ID, aliases (`alias=` / `别名=`, merging node and host aliases into an aligned column whenever any visible row has aliases, compacting overflow to `+N` based on terminal width and prioritizing `/` filter matches), endpoint, user, `origin`, bound `profiles`, read-only `sync_source`, effective `[tags]`, current config revision `rev`, and `default_identity`; Metrics, Logs, Log Source picker, and single-target delete confirmation also surface alias hints alongside the canonical target.
   - Press `n`/`e` to create or edit nodes: choose among 5 auth modes (`agent` | `private_key` | `password` | `password_ref` | `password_prompt`) — `password` enrolls directly into the vault using a masked `[]byte` buffer that is wiped on cancel/submit/save-failure/mode-switch (never stored in a `LineBuf` or plain `string`; credential input is read-only for `agent`/`password_prompt`; `password_ref` preserves its ref on unrelated edits). If the vault is locked when saving a `password` node, non-secret fields stay intact with a hint to press `Esc` then `Ctrl+U` to unlock or switch auth to `password_prompt`. Leave SSH user blank to inherit from `Profiles` or `default_identity`, preview and pick existing options directly via the interactive picker on `Tags`, `Group`, `Profiles`, `SSH User`, `password_ref` (`Space` or `Ctrl+O`), and `private_key` (`Ctrl+O`) alongside custom text entry, view `Host Aliases (read-only)` when editing or binding hosts with host-level aliases without polluting node aliases, preserve `sync_source` losslessly, clean up replaced unreferenced Vault secrets on save, and press `Ctrl+T` inside the form to probe the remote shell.
   - Press `d` for confirmed deletion: when no rows are checked, deletes the focused managed node or standalone host; **when 1 or more managed nodes are checked, `d` always targets the checked set (never an unchecked cursor row)**, deleting multiple nodes in a single atomic transaction while pruning exclusively owned orphan hosts/identities and unused secrets (co-deleting a jump host together with its dependent nodes succeeds atomically). **Standalone `Host` rows (`origin=host`)** can be deleted directly with `d` when no nodes are checked, or bound into a full Node with `e` (pre-filling endpoint and description while keeping existing aliases and tags).
   - Supports multi-select batch operations (`Space` toggle / `a` select or deselect all visible / `v` invert / `Esc` clear; when a `/` filter hides checked rows, the header warns how many are hidden and the footer displays batch action shortcuts): batch delete (`d`), batch tagging (`g`, with an inline selectable list of existing inventory tags to add and target-node direct tags to remove via `Up`/`Down` + `Space`, plus live filtering and custom tag input), batch profile attach/detach (uppercase `P`, with an inline selectable list of available/attached profiles showing user, proxy, tag, and coverage summaries via `Up`/`Down` + `Space` or live filtering, Attach/Detach toggle, optional `clear_identity` in Attach mode, and status-bar shadowing warnings), concurrent batch shell probing (`Ctrl+T`, preserving selection afterward), live filtering (`/`), and `Enter` interactive SSH takeover.
2. **`2:Metrics`** (Live Host Metrics): Displays color progress bars and IEC byte units (`KiB`, `MiB`, `GiB`) for CPU, memory, and disk usage alongside 1/5/15m load averages and top processes. Supports `p`/`Space` pause/resume, `s` CPU/Mem/PID sort cycling, and `o` ascending/descending toggling.
3. **`3:Logs`** (File and Docker Container Logs): Streams remote logs (default `/var/log/syslog`). Press `l` in Logs view to open the manual remote path modal, or `c` to open the Docker container picker (**automatic `/var/log/*.log` scanning is never performed**). Supports `/` search, `f` matching-lines-only toggle, `h` highlight toggle, `n`/`N` match navigation, and `[truncated]` markers on oversized lines.
4. **`4:Operations`** (Operations and Connection Pool): Aggregates live operation statuses (`RUNNING`, `OK`, `FAILED`, `UNKNOWN`), connection pool lease activity, and system diagnostics.
5. **`?:Help`** (Keybinding Reference): Toggle on or off with `?` (or close with `Esc`), wrapping cleanly at 100 columns.

## 3. Complete Keybindings

### Main Workbench Keys

| Key | Scope | Action |
| --- | --- | --- |
| `1` / `2` / `3` / `4` / `?` | Global | Jump to Hosts / Metrics / Logs / Operations; `?` toggles Help on/off (`Esc` also closes Help) |
| `Tab` / `Shift+Tab` | Global | Cycle forward / backward through views |
| `j` / `k` or `Down` / `Up`, `PgUp` / `PgDn` | Hosts / Logs | Move selection cursor or scroll logs |
| `Home` / `G` / `End` (plus `g` in Logs) | Hosts / Logs | Jump to top or bottom |
| `/` | Global | Enter search/filter mode (`Enter` apply, `Esc` clear, `Backspace` delete) |
| `r` | Global | Refresh latest inventory snapshot |
| `Ctrl+U` / `Ctrl+L` | Global | Open Vault unlock modal (`Tab` switches passphrase/`key_file`, clears buffer on close) / lock Vault |
| `m` | Global | Switch to Metrics view and start live metrics for the selected host |
| `l` (lowercase) | Global / Logs | Start log stream from other views; open manual log-path modal when already in Logs view |
| `x` | Global | Stop all active metrics and log streams |
| `s` | Global | Cycle top-process sort field (`CPU` / `Mem` / `PID`) |
| `L` (uppercase) | Global | **Live language toggle** (English / Simplified Chinese): immediately re-renders all views/modals and syncs subsequent `Enter` SSH takeover prompts |
| `n` / `e` / `d` / `Ctrl+T` | Hosts | Create node / edit node (or bind standalone `Host` as Node) / delete node or standalone `Host` (deletes all checked nodes atomically when selected) / probe host shell (probes all checked nodes concurrently when selected) |
| `Space` / `a` / `v` / `g` / `P` / `Esc` | Hosts | Toggle selection / select or deselect all visible / invert selection / open batch tag modal / open batch attach or detach profile modal (uppercase `P`) / clear selection |
| `Enter` | Hosts | **Interactive SSH takeover**: suspends TUI, hands terminal to SSH, and restores TUI automatically on exit |
| `p` / `Space` / `o` | Metrics | Pause or resume sampling / toggle ascending or descending order (`s` is global) |
| `c` / `f` / `h` / `n` / `N` | Logs | Open Docker container picker / filter matching lines only / toggle keyword highlight / next or previous match |
| `q` / `Ctrl+C` | Global | Quit cleanly and restore terminal state |

### Modals & Text Input Controls

| Modal / Input | Shortcuts | Notes |
| --- | --- | --- |
| **Plain-text inputs** (Node form plain-text fields, BatchTag, BatchProfile, Log path, Filter bar) | `Left`/`Right`/`Home`/`End`/`Ctrl+A`/`Ctrl+E`, `Backspace`/`Delete`/`Ctrl+U`/`Ctrl+K`/`Ctrl+W`, native clipboard paste | Real hardware cursor, full mid-line editing, horizontal viewport scrolling, and clipboard paste (excl. masked `password` & read-only credential row) |
| **Node Create / Edit Form (`n` / `e`)** | `Tab`/`Down` & `Shift+Tab`/`Up` move fields; `Left`/`Right`/`Space` cycles Auth & Privilege enums; `Space` or `Ctrl+O` opens the existing-option picker on `Tags`, `Group`, `Profiles`, `SSH User`, and `password_ref` (`Ctrl+O` on `private_key`); inside the picker type to filter, `Up`/`Down` move, `Space` toggle, `Enter` confirm, `Esc` return; `Ctrl+T` probe; `Ctrl+S`/`Enter` save; `Esc` cancel | Labels align cleanly across English and Chinese; pick existing options while preserving custom entries; masked `password` buffer wipes immediately and locked vault keeps form open with `Esc` + `Ctrl+U` hint |
| **Batch Update Tags Modal (`g`)** | `Tab`/`Shift+Tab` switches between Add and Remove fields; `Up`/`Down` (or `Ctrl+P`/`Ctrl+N`) moves in the inline existing-tag list and `Space` toggles; type freely to add new tags or filter existing options; `Enter`/`Ctrl+S` applies; `Esc` cancels | Add lists all existing inventory tags with target coverage counts; Remove lists only removable direct tags currently on target node(s), sorted by coverage |
| **Batch Attach / Detach Profiles Modal (uppercase `P`)** | `Tab`/`Shift+Tab` cycles between profile input, "Clear direct identity" toggle, and Action mode (`Attach` / `Detach`); on the profile field `Up`/`Down` + `Space` selects/unselects from the inline profile list in order (typing filters by ID, user, proxy, tags, or description); on toggle rows `Space`/`Left`/`Right` toggles; `Enter`/`Ctrl+S` applies atomically; `Esc` cancels | Targets checked nodes (or cursor managed node) and previews targets and profile summaries; supports up to 8 profiles; Detach mode lists only profiles attached to targets and disables clear-identity, while Attach mode warns in status bar if nodes keep direct identities |
| **Vault Unlock Modal (`Ctrl+U`)** | `Tab` toggles passphrase/`key_file`; supports `Left`/`Right`/`Home`/`End`/`Ctrl+A`/`Ctrl+E`/`Backspace`/`Delete`/`Ctrl+U`/`Ctrl+K` (masked input intentionally omits `Ctrl+W`); `Enter` submit, `Esc` cancel | Masked input that clears sensitive bytes immediately |
| **Log Source / Docker Picker (`l` / `c`)** | `Tab`/`Shift+Tab` switches between `[Remote File]` and `[Docker Container]`; `j`/`k` selects container, `r` reloads Docker list, `Enter` starts stream, `Esc` cancels | Manual path or container selection |
| **Delete Confirmation (`d`)** | `y` / `Enter` confirm; `n` / `Esc` cancel | Displays exact target node(s) (with count and preview list for batch delete) to prevent accidental deletion |

### Live Language Toggle (`L`) Behavior

- **Case-sensitive**: Uppercase **`L`** switches between English and Simplified Chinese; lowercase **`l`** opens/starts log streaming.
- **Filter-safe**: While typing a `/` filter, uppercase `L` appends to the search query rather than toggling language.
- **Session-only**: Changes apply in-memory for the current TUI session (including `Enter` SSH takeover prompts) and never modify `~/.xops/config.yaml`.

## 4. Real-Time Safety Banners

Two status banners appear above the active view when high-priority safety events occur:

- **Red Circuit-Break Banner (`SECURITY GATE HALTED`)**: Appears immediately if the engine halts irreversibly (e.g. an audit write failure under `strict_agent`), surfacing the exact reason so you can check local audit storage and permissions.
- **Amber Warning Banner (`WARNING: OutcomeUnknown detected — DO NOT auto-retry`)**: Stays visible whenever an operation records an uncertain outcome so you verify remote state before retrying.

## Related Documentation

- [Hosts, Profiles, and Offline Sync](./hosts)
- [Credential Routing and Vault](./credentials)
- [SSH, Tunnels, and Multiplexing](./ssh)
- [Playbooks, Guardrails, and Audit](./automation)
