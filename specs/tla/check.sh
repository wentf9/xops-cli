#!/usr/bin/env bash
# Run TLC model checker across XOps v2 TLA+ formal specifications.
#
# Usage:
#   TLA2TOOLS_JAR=/path/to/tla2tools.jar ./specs/tla/check.sh
#   TLA2TOOLS_JAR=/path/to/tla2tools.jar ./specs/tla/check.sh --with-hazards
#   TLA2TOOLS_JAR=/path/to/tla2tools.jar ./specs/tla/check.sh --with-hazards --module MCPElicitation
#   TLA2TOOLS_JAR=/path/to/tla2tools.jar ./specs/tla/check.sh --no-coverage
#   TLA2TOOLS_JAR=/path/to/tla2tools.jar ./specs/tla/check.sh --no-per-config-coverage
#   TLA2TOOLS_JAR=/path/to/tla2tools.jar ./specs/tla/check.sh --allow-zero-line ConnectionPool:1008-1009
#
# Config lists are loaded dynamically from specs/tla/manifest.json via audit_spec.py
# (zero duplicated bash arrays). Unless --skip-audit is passed, static semantic audit
# (`audit_spec.py`: manifest/disk sync, hazard presence, SF_*, TypeOK counter shadow,
# budget floors, complexity limits, README parity) runs before invoking TLC.
#
# Default mode verifies all current-implementation (nominal/hardened) configs
# with TLC `-coverage 1` enabled (no `-nowarning`, and any TLC `^Warning:` fails hard)
# and checks coverage across the FINAL coverage block of each nominal config (excluding <Init ...>):
#   - fails if any action has 0 total hits across a module's nominal configs;
#   - fails if any sub-expression has 0 hits across a module's nominal configs
#     unless every line of its span is explicitly allowed via inline `\* cov:hazard-only`
#     (or `\* cov:hazard-only-start` .. `\* cov:hazard-only-end`, which must be closed
#     before EOF), `\* cov:defensive-unreachable`, or `--allow-zero-line SPEC:LINE`;
#   - for multi-config modules, fails if any single nominal config has unexpected
#     0-hit actions/sub-expressions or non-terminal pure-stutter actions masked by
#     cross-config module aggregation (honoring `\* cov:profile-<val>-only`,
#     `\* cov:transport-<val>-only`, `\* cov:cfg-<name>-only` and `--allow-zero-line SPEC@CFG:LINE`);
#   - fails if any non-terminal action has distinct=0 with a pure-stutter body
#     (`UNCHANGED vars` or `UNCHANGED <<...>>` with no primed variable update),
#     and flags any other non-terminal action whose `distinct` count is 0 across
#     a module's nominal configs (excluding explicit terminal stutter actions
#     Terminated, Quiescent, QuiescentClosed); pass --strict-distinct to fail on
#     convergent distinct=0 actions as well;
#   - fails if any `cov:*` coverage tag is unrecognized, nested, stray, or unclosed,
#     or if any non-empty line inside TLC's coverage statistics block does not match
#     a known TLC coverage format (guarding against TLC formatting drift).
# --module NAME (repeatable) restricts TLC execution to specific manifest module(s).
# --skip-audit skips the upfront `audit_spec.py` static semantic audit.
# --coverage explicitly enables coverage checking (default).
# --no-coverage disables TLC `-coverage 1` verification for faster runs.
# --per-config-coverage fails on per-config unexpected 0-hit gaps on multi-config
#   modules (default).
# --no-per-config-coverage downgrades per-config unexpected 0-hit failures to warnings.
# --allow-zero-line SPEC[:LINE] (SPEC:L1-L2 or SPEC@CFG:L1-L2, repeatable) exempts
#   known hazard-only or config-specific lines from the 0-hit sub-expression gate.
# --strict-distinct turns non-stuttering distinct=0 warnings into hard failures.
# --with-hazards additionally runs all registered historical pre-fix hazard regression
#   configs, asserts TLC reproduces each expected violation with zero warnings, and
#   verifies every `cov:hazard-only` 0-hit nominal span is exercised in hazard runs.

set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
TLA2TOOLS_JAR="${TLA2TOOLS_JAR:-}"
if [[ -z "$TLA2TOOLS_JAR" && -f "${HOME:-}/.cache/tlaplus/tla2tools.jar" ]]; then
  TLA2TOOLS_JAR="${HOME}/.cache/tlaplus/tla2tools.jar"
fi
WITH_HAZARDS=false
CHECK_COVERAGE=true
RUN_AUDIT=true
STRICT_DISTINCT=0
STRICT_PER_CONFIG=1
ALLOW_ZERO_LINES=()
ONLY_MODULES=()

while [[ $# -gt 0 ]]; do
  case "$1" in
    --with-hazards) WITH_HAZARDS=true; shift ;;
    --coverage) CHECK_COVERAGE=true; shift ;;
    --no-coverage) CHECK_COVERAGE=false; shift ;;
    --skip-audit) RUN_AUDIT=false; shift ;;
    --strict-distinct) STRICT_DISTINCT=1; shift ;;
    --per-config-coverage) STRICT_PER_CONFIG=1; shift ;;
    --no-per-config-coverage) STRICT_PER_CONFIG=0; shift ;;
    --module)
      if [[ $# -lt 2 ]]; then
        echo "ERROR: --module requires a module name (e.g. MCPElicitation)." >&2
        exit 2
      fi
      ONLY_MODULES+=("$2")
      shift 2
      ;;
    --module=*)
      ONLY_MODULES+=("${1#*=}")
      shift
      ;;
    --allow-zero-line)
      if [[ $# -lt 2 ]]; then
        echo "ERROR: --allow-zero-line requires a SPEC:LINE or SPEC@CFG:LINE argument (e.g. ConnectionPool:1008-1009)." >&2
        exit 2
      fi
      ALLOW_ZERO_LINES+=("$2")
      shift 2
      ;;
    --allow-zero-line=*)
      ALLOW_ZERO_LINES+=("${1#*=}")
      shift
      ;;
    -h|--help)
      awk 'NR==1 { next } /^#/ { print; next } { exit }' "$0"
      exit 0
      ;;
    *)
      echo "Unknown argument: $1" >&2
      exit 2
      ;;
  esac
done

if [[ -z "$TLA2TOOLS_JAR" || ! -f "$TLA2TOOLS_JAR" ]]; then
  echo "ERROR: set TLA2TOOLS_JAR to a valid tla2tools.jar path (e.g. TLA+ v1.8.0)." >&2
  exit 2
fi

if ! command -v python3 >/dev/null 2>&1; then
  echo "ERROR: python3 is required to read specs/tla/manifest.json and verify coverage." >&2
  exit 2
fi

if [[ "$RUN_AUDIT" == true ]]; then
  echo "=== Running TLA+ static semantic & manifest audit (audit_spec.py) ==="
  python3 "$SCRIPT_DIR/audit_spec.py"
fi

BASE_TMP="${TMPDIR:-}"
if [[ -z "$BASE_TMP" ]]; then
  BASE_TMP="$(python3 - <<'PY'
import os, shutil
tmp = "/tmp"
var_tmp = "/var/tmp"
try:
    if os.path.isdir(var_tmp) and os.access(var_tmp, os.W_OK):
        t_free = shutil.disk_usage(tmp).free
        v_free = shutil.disk_usage(var_tmp).free
        if t_free < 4 * 1024**3 and v_free >= 8 * 1024**3:
            print(var_tmp)
            raise SystemExit(0)
except OSError:
    pass
print(tmp)
PY
)"
fi
TMP_META="$(mktemp -d "${BASE_TMP}/xops-tlc-XXXXXX")"
trap 'rm -rf "$TMP_META"' EXIT

run_tlc() {
  local spec="$1"
  local cfg="$2"
  local use_cov="$3"
  local meta="$TMP_META/$(basename "$cfg" .cfg)"
  mkdir -p "$meta"
  local -a extra_args=()
  if [[ "$use_cov" == true ]]; then
    extra_args+=(-coverage 1)
  fi
  local rc=0
  java -XX:+UseParallelGC -Djava.io.tmpdir="$TMP_META" -cp "$TLA2TOOLS_JAR" tlc2.TLC \
    -workers auto -cleanup -noGenerateSpecTE -lncheck final \
    ${extra_args[@]+"${extra_args[@]}"} \
    -metadir "$meta" \
    -config "$SCRIPT_DIR/$cfg" \
    "$SCRIPT_DIR/$spec" || rc=$?
  rm -rf "$meta"
  return "$rc"
}

MODULE_ARGS=()
for mod_filter in ${ONLY_MODULES[@]+"${ONLY_MODULES[@]}"}; do
  MODULE_ARGS+=(--module "$mod_filter")
done

VERIFIED_MODELS=()
HAZARD_MODELS=()
check_lists_out="$(python3 "$SCRIPT_DIR/audit_spec.py" --print-check-lists ${MODULE_ARGS[@]+"${MODULE_ARGS[@]}"})"
while IFS=$'\t' read -r kind spec cfg want_prop _prop_kind; do
  if [[ "$kind" == "NOMINAL" ]]; then
    VERIFIED_MODELS+=("${spec}:${cfg}")
  elif [[ "$kind" == "HAZARD" ]]; then
    HAZARD_MODELS+=("${spec}:${cfg}:${want_prop}")
  fi
done <<< "$check_lists_out"

if [[ ${#VERIFIED_MODELS[@]} -eq 0 ]]; then
  echo "ERROR: no nominal configs resolved from specs/tla/manifest.json!" >&2
  exit 2
fi

COV_LOG_DIR="$TMP_META/coverage_logs"
mkdir -p "$COV_LOG_DIR"
COV_MANIFEST="$TMP_META/coverage_manifest.txt"
HAZARD_COV_MANIFEST="$TMP_META/hazard_coverage_manifest.txt"
: > "$COV_MANIFEST"
: > "$HAZARD_COV_MANIFEST"

echo "=== Verifying ${#VERIFIED_MODELS[@]} nominal/hardened TLA+ models (coverage=$CHECK_COVERAGE) ==="
for entry in "${VERIFIED_MODELS[@]}"; do
  IFS=':' read -r spec cfg <<< "$entry"
  echo "--- [PASS expected] $spec ($cfg) ---"
  log_file="$COV_LOG_DIR/${cfg%.cfg}.log"
  set +e
  run_tlc "$spec" "$cfg" "$CHECK_COVERAGE" >"$log_file" 2>&1
  rc=$?
  set -e
  if [[ $rc -ne 0 ]]; then
    echo "FAIL: $spec ($cfg) exited with $rc!" >&2
    cat "$log_file" >&2
    exit 1
  fi
  if grep -qE "^Warning:" "$log_file"; then
    echo "FAIL [tlc-warning] $spec ($cfg) emitted TLC Warning(s):" >&2
    grep -E "^Warning:" "$log_file" >&2
    exit 1
  fi
  grep -E "Model checking completed|states generated|Finished in" "$log_file" || true
  if [[ "$CHECK_COVERAGE" == true ]]; then
    printf '%s\t%s\t%s\n' "${spec%.tla}" "$cfg" "$log_file" >> "$COV_MANIFEST"
  fi
done

if [[ "$WITH_HAZARDS" == true ]]; then
  echo ""
  echo "=== Verifying ${#HAZARD_MODELS[@]} historical pre-fix hazard regression reproductions ==="
  for entry in "${HAZARD_MODELS[@]}"; do
    IFS=':' read -r spec cfg want_inv <<< "$entry"
    echo "--- [COUNTEREXAMPLE expected: $want_inv] $spec ($cfg) ---"
    haz_log="$COV_LOG_DIR/hazard_${cfg%.cfg}.log"
    set +e
    run_tlc "$spec" "$cfg" "$CHECK_COVERAGE" >"$haz_log" 2>&1
    rc=$?
    set -e
    if [[ $rc -eq 0 ]]; then
      echo "FAIL: expected violation ($want_inv) for $cfg, but TLC passed!" >&2
      exit 1
    fi
    if grep -qE "^Warning:" "$haz_log"; then
      echo "FAIL [tlc-warning] $spec ($cfg) emitted TLC Warning(s):" >&2
      grep -E "^Warning:" "$haz_log" >&2
      exit 1
    fi
    if grep -qE "Invariant ${want_inv} is violated by the initial state" "$haz_log"; then
      echo "FAIL: $cfg violated $want_inv on the initial state without any transition:" >&2
      cat "$haz_log" >&2
      exit 1
    fi
    if ! grep -qE "(Invariant|Action property|Temporal property) ${want_inv} (is|was) violated" "$haz_log"; then
      echo "FAIL: $cfg failed with unexpected error instead of $want_inv:" >&2
      cat "$haz_log" >&2
      exit 1
    fi
    echo "Confirmed counterexample: $want_inv violated (exit $rc)."
    if [[ "$CHECK_COVERAGE" == true ]]; then
      printf '%s\t%s\t%s\n' "${spec%.tla}" "$cfg" "$haz_log" >> "$HAZARD_COV_MANIFEST"
    fi
  done
fi

if [[ "$CHECK_COVERAGE" == true ]]; then
  echo ""
  echo "=== Verifying TLC action & sub-expression coverage across nominal configs ==="
  python3 - "$SCRIPT_DIR" "$COV_MANIFEST" "$HAZARD_COV_MANIFEST" "$STRICT_DISTINCT" "$STRICT_PER_CONFIG" ${ALLOW_ZERO_LINES[@]+"${ALLOW_ZERO_LINES[@]}"} <<'PY'
import collections
import os
import re
import sys

script_dir = sys.argv[1]
manifest_path = sys.argv[2]
hazard_manifest_path = sys.argv[3]
strict_distinct = sys.argv[4] == "1"
strict_per_config = sys.argv[5] == "1"
cli_allow_specs = sys.argv[6:]

# Explicit terminal stutter actions whose distinct count is legitimately 0 (UNCHANGED vars)
TERMINAL_STUTTER_ACTIONS = {"Terminated", "Quiescent", "QuiescentClosed"}

# Action header: <Name line L1, col C1 to line L2, col C2 of module Mod (subloc)>: distinct:total
action_re = re.compile(
    r"^<([A-Za-z0-9_]+)\s+line\s+(\d+),\s+col\s+\d+\s+to\s+line\s+\d+,\s+col\s+\d+\s+of\s+module\s+([A-Za-z0-9_]+)(?:\s*\(([^)]+)\))?>:\s+(\d+):(\d+)\s*$"
)
# Invariant header: <InvName line L1, col C1 to line L2, col C2 of module Mod>
inv_re = re.compile(
    r"^<([A-Za-z0-9_]+)\s+line\s+(\d+),\s+col\s+\d+\s+to\s+line\s+\d+,\s+col\s+\d+\s+of\s+module\s+([A-Za-z0-9_]+)(?:\s*\(([^)]+)\))?>\s*$"
)
# Variable domain header: <var line ... of module Mod>: N
var_re = re.compile(
    r"^<([A-Za-z0-9_]+)\s+line\s+(\d+),\s+col\s+\d+\s+to\s+line\s+\d+,\s+col\s+\d+\s+of\s+module\s+([A-Za-z0-9_]+)>:\s+(\d+)\s*$"
)
# Indented sub-expression coverage line (with optional TLC tree pipes '|' and optional ':cost' suffix):
#   line L1, col C1 to line L2, col C2 of module Mod: hits[:cost]
#   ||line L1, col C1 to line L2, col C2 of module Mod: hits[:cost]
subexpr_re = re.compile(
    r"^\s+\|*line\s+(\d+),\s+col\s+(\d+)\s+to\s+line\s+(\d+),\s+col\s+(\d+)\s+of\s+module\s+([A-Za-z0-9_]+):\s+(\d+)(?::(\d+))?\s*$"
)


def normalize_mode(val):
    return val.strip().strip('"').lower().replace("-", "_")


def transport_matches(cfg_val, tag_val):
    c = normalize_mode(cfg_val)
    t = normalize_mode(tag_val)
    if c == t:
        return True
    if t == "http" and c in ("http", "http_sse"):
        return True
    return False


# Parse CLI --allow-zero-line Module:Line[-End] or Module@Config:Line[-End]
cli_allowed_mod = collections.defaultdict(set)
cli_allowed_cfg = collections.defaultdict(set)
allow_spec_re = re.compile(r"^([A-Za-z0-9_]+)(?:\.tla)?(?:@([A-Za-z0-9_.-]+))?:(\d+)(?:-(\d+))?$")
for spec_arg in cli_allow_specs:
    m = allow_spec_re.match(spec_arg.strip())
    if not m:
        print(
            f"ERROR: invalid --allow-zero-line format `{spec_arg}` "
            f"(expected Module:Line, Module:L1-L2, or Module@Config:L1-L2)",
            file=sys.stderr,
        )
        sys.exit(2)
    m_mod = m.group(1)
    m_cfg = m.group(2)
    l1 = int(m.group(3))
    l2 = int(m.group(4)) if m.group(4) else l1
    if l2 < l1:
        l1, l2 = l2, l1
    if m_cfg:
        cfg_base = m_cfg[:-4] if m_cfg.lower().endswith(".cfg") else m_cfg
        cfg_key = (m_mod, normalize_mode(cfg_base))
        for ln in range(l1, l2 + 1):
            cli_allowed_cfg[cfg_key].add(ln)
    else:
        for ln in range(l1, l2 + 1):
            cli_allowed_mod[m_mod].add(ln)

cov_token_re = re.compile(r"(?<!`)\bcov:([A-Za-z0-9_-]+)\b")
profile_tag_re = re.compile(r"^profile-([A-Za-z0-9_-]+)-only$")
transport_tag_re = re.compile(r"^transport-([A-Za-z0-9_-]+)-only$")
cfg_tag_re = re.compile(r"^cfg-([A-Za-z0-9_-]+)-only$")
vars_start_re = re.compile(r"^\s*vars\s*==\s*<<")
cfg_section_re = re.compile(
    r"^\s*(SPECIFICATION|INIT|NEXT|CONSTANTS|CONSTANT|INVARIANTS|INVARIANT|PROPERTIES|PROPERTY|SYMMETRY|CONSTRAINT|ACTION_CONSTRAINT|VIEW|ALIAS|POSTCONDITION|CHECK_DEADLOCK)\b(.*)$"
)
cfg_assign_re = re.compile(r"^\s*([A-Za-z][A-Za-z0-9_]*)\s*(?:=|<-)\s*(.+?)\s*$")


def parse_cov_tag(raw_token):
    """Parse `cov:<raw_token>` into (base_tag, kind, tag_spec) or None if unrecognized."""
    kind = "inline"
    base_tag = raw_token
    if raw_token.endswith("-start"):
        kind = "start"
        base_tag = raw_token[:-6]
    elif raw_token.endswith("-begin"):
        kind = "start"
        base_tag = raw_token[:-6]
    elif raw_token.endswith("-end"):
        kind = "end"
        base_tag = raw_token[:-4]

    if base_tag == "hazard-only":
        return base_tag, kind, ("hazard", None)
    if base_tag == "defensive-unreachable":
        return base_tag, kind, ("defensive", None)
    m_prof = profile_tag_re.match(base_tag)
    if m_prof:
        return base_tag, kind, ("profile", normalize_mode(m_prof.group(1)))
    m_trans = transport_tag_re.match(base_tag)
    if m_trans:
        return base_tag, kind, ("transport", normalize_mode(m_trans.group(1)))
    m_cfg = cfg_tag_re.match(base_tag)
    if m_cfg:
        return base_tag, kind, ("cfg", normalize_mode(m_cfg.group(1)))
    return None


def scan_tla_line(text, block_depth):
    """Split a single TLA+ source line into (code_text, comment_text, end_block_depth).

    Handles nested/multi-line (* ... *) block comments, \\* line comments, and "..." string
    literals. Replaces comments in code_text with spaces so adjacent tokens never fuse.
    """
    code_chars = []
    comment_chars = []
    i = 0
    n = len(text)
    in_str = False
    while i < n:
        if block_depth > 0:
            if text[i:i + 2] == "(*":
                block_depth += 1
                comment_chars.append("(*")
                i += 2
            elif text[i:i + 2] == "*)":
                block_depth -= 1
                comment_chars.append("*) ")
                code_chars.append(" ")
                i += 2
            else:
                comment_chars.append(text[i])
                i += 1
        elif in_str:
            ch = text[i]
            code_chars.append(ch)
            if ch == "\\" and i + 1 < n:
                code_chars.append(text[i + 1])
                i += 2
            elif ch == '"':
                in_str = False
                i += 1
            else:
                i += 1
        else:
            if text[i] == '"':
                in_str = True
                code_chars.append('"')
                i += 1
            elif text[i:i + 2] == "\\*":
                comment_chars.append(text[i:])
                break
            elif text[i:i + 2] == "(*":
                block_depth += 1
                comment_chars.append("(*")
                code_chars.append(" ")
                i += 2
            else:
                code_chars.append(text[i])
                i += 1
    return "".join(code_chars), "".join(comment_chars), block_depth


def parse_cfg_constants(cfg_name):
    cfg_path = os.path.join(script_dir, cfg_name)
    consts = {}
    if not os.path.isfile(cfg_path):
        return consts
    in_constants = False
    block_depth = 0
    with open(cfg_path, "r", encoding="utf-8", errors="replace") as f:
        for raw in f:
            text = raw.rstrip("\r\n")
            code_text, _comment_text, block_depth = scan_tla_line(text, block_depth)
            stripped = code_text.strip()
            if not stripped:
                continue
            m_sec = cfg_section_re.match(stripped)
            if m_sec:
                sec_kw = m_sec.group(1)
                rest = m_sec.group(2).strip()
                in_constants = sec_kw in ("CONSTANT", "CONSTANTS")
                if in_constants and rest:
                    m_assign = cfg_assign_re.match(rest)
                    if m_assign:
                        val = m_assign.group(2).strip()
                        if len(val) >= 2 and val[0] == '"' and val[-1] == '"':
                            val = val[1:-1]
                        consts[m_assign.group(1)] = val
                continue
            if in_constants:
                m_assign = cfg_assign_re.match(stripped)
                if m_assign:
                    val = m_assign.group(2).strip()
                    if len(val) >= 2 and val[0] == '"' and val[-1] == '"':
                        val = val[1:-1]
                    consts[m_assign.group(1)] = val
    return consts


def load_module_source_and_allowed(mod_name):
    tla_path = os.path.join(script_dir, f"{mod_name}.tla")
    src_lines = {}
    code_lines = {}
    module_allowed_lines = set(cli_allowed_mod.get(mod_name, set()))
    line_tags = collections.defaultdict(set)
    vars_tuple_lines = set()
    tag_errors = []
    if not os.path.isfile(tla_path):
        return src_lines, code_lines, module_allowed_lines, line_tags, vars_tuple_lines, tag_errors
    open_blocks = {}  # base_tag -> (start_line, tag_spec)
    in_vars_tuple = False
    block_depth = 0
    with open(tla_path, "r", encoding="utf-8", errors="replace") as f:
        for idx, raw in enumerate(f, start=1):
            text = raw.rstrip("\r\n")
            src_lines[idx] = text
            code_text, comment_text, block_depth = scan_tla_line(text, block_depth)
            code_lines[idx] = code_text
            if vars_start_re.match(code_text):
                in_vars_tuple = True
            if in_vars_tuple:
                vars_tuple_lines.add(idx)
                if ">>" in code_text:
                    in_vars_tuple = False

            # Strip backtick-quoted prose (e.g. `\* cov:hazard-only`) before scanning coverage directives
            directive_comment = re.sub(r"`[^`]*`", " ", comment_text)
            tokens = cov_token_re.findall(directive_comment)
            ended_on_line = []
            for tok in tokens:
                parsed = parse_cov_tag(tok)
                if parsed is None:
                    tag_errors.append(
                        f"{mod_name}.tla:{idx}: unrecognized coverage tag `cov:{tok}`"
                    )
                    continue
                base_tag, kind, tag_spec = parsed
                if kind == "start":
                    if base_tag in open_blocks:
                        prev_ln, _prev_spec = open_blocks[base_tag]
                        tag_errors.append(
                            f"{mod_name}.tla:{idx}: nested `cov:{base_tag}-start` (previous opened at line {prev_ln})"
                        )
                    open_blocks[base_tag] = (idx, tag_spec)
                    line_tags[idx].add(tag_spec)
                elif kind == "end":
                    if base_tag not in open_blocks:
                        tag_errors.append(
                            f"{mod_name}.tla:{idx}: stray `cov:{base_tag}-end` without matching `cov:{base_tag}-start`"
                        )
                    line_tags[idx].add(tag_spec)
                    ended_on_line.append(base_tag)
                else:
                    line_tags[idx].add(tag_spec)
                    # Comment-only tag line (no TLA+ code on the same line, closed comment) also applies to idx + 1
                    if code_text.strip() == "" and block_depth == 0:
                        line_tags[idx + 1].add(tag_spec)

            for _base_tag, (_start_ln, tag_spec) in open_blocks.items():
                line_tags[idx].add(tag_spec)
            for base_tag in ended_on_line:
                open_blocks.pop(base_tag, None)

            if ("hazard", None) in line_tags.get(idx, ()) or ("defensive", None) in line_tags.get(idx, ()):
                module_allowed_lines.add(idx)

    # Include any idx + 1 propagated hazard-only / defensive-unreachable tags
    for ln, tags in line_tags.items():
        if ("hazard", None) in tags or ("defensive", None) in tags:
            module_allowed_lines.add(ln)

    for base_tag, (start_ln, _tag_spec) in sorted(open_blocks.items(), key=lambda kv: kv[1][0]):
        tag_errors.append(
            f"{mod_name}.tla:{start_ln}: unclosed `cov:{base_tag}-start` block at EOF"
        )
    return src_lines, code_lines, module_allowed_lines, line_tags, vars_tuple_lines, tag_errors


def line_exempt_for_cfg(line_no, mod_name, cfg_name, cfg_consts, module_allowed_lines, line_tags):
    """Return (is_exempt, reason) for a source line under a specific nominal config.

    reason is one of: None, "hazard-only", "defensive-unreachable", "mode-gated".
    """
    tags = line_tags.get(line_no) or ()
    if ("hazard", None) in tags:
        return True, "hazard-only"
    if ("defensive", None) in tags:
        return True, "defensive-unreachable"
    if line_no in module_allowed_lines:
        return True, "hazard-only"
    cfg_base = os.path.splitext(cfg_name)[0]
    cfg_norm = normalize_mode(cfg_base)
    if line_no in cli_allowed_cfg.get((mod_name, cfg_norm), ()):
        return True, "mode-gated"
    if not tags:
        return False, None
    by_kind = collections.defaultdict(set)
    for kind, val in tags:
        by_kind[kind].add(val)
    for kind, vals in by_kind.items():
        if kind == "profile":
            cfg_val = cfg_consts.get("Profile")
            if cfg_val is not None and normalize_mode(cfg_val) not in vals:
                return True, "mode-gated"
        elif kind == "transport":
            cfg_val = cfg_consts.get("Transport")
            if cfg_val is not None and not any(transport_matches(cfg_val, v) for v in vals):
                return True, "mode-gated"
        elif kind == "cfg":
            if cfg_norm not in vals:
                return True, "mode-gated"
    return False, None


def span_exempt_for_cfg(span, mod_name, cfg_name, cfg_consts, module_allowed_lines, line_tags):
    s_line, _s_col, e_line, _e_col = span
    reasons = set()
    for ln in range(s_line, e_line + 1):
        ok, reason = line_exempt_for_cfg(ln, mod_name, cfg_name, cfg_consts, module_allowed_lines, line_tags)
        if not ok:
            return False, None
        reasons.add(reason)
    if reasons == {"hazard-only"}:
        return True, "hazard-only"
    if reasons == {"defensive-unreachable"}:
        return True, "defensive-unreachable"
    return True, "mode-gated"


top_def_re = re.compile(r"^(?:LOCAL\s+)?([A-Za-z][A-Za-z0-9_]*)(?:\s*\(([^)]*)\))?\s*==")
top_section_re = re.compile(
    r"^(?:====|THEOREM\b|LEMMA\b|PROPOSITION\b|COROLLARY\b|AXIOM\b|ASSUME\b|CONSTANTS?\b|VARIABLES?\b|EXTENDS\b|INSTANCE\b|LOCAL\s+INSTANCE\b)"
)
string_lit_re = re.compile(r'"(?:\\.|[^"\\])*"')
unchanged_kw_re = re.compile(r"\bUNCHANGED\b")
primed_ident_re = re.compile(r"[A-Za-z0-9_]+'")
ident_re = re.compile(r"(?<![.\\])\b([A-Za-z][A-Za-z0-9_]*)\b")


def index_module_operators(code_lines):
    """Index all top-level TLA+ operator definitions in a module as name -> (stripped_body, formal_params)."""
    if not code_lines:
        return {}
    op_bodies = {}
    cur_name = None
    cur_params = set()
    cur_parts = []
    for ln in sorted(code_lines):
        code = code_lines[ln]
        m = top_def_re.match(code)
        if m:
            if cur_name is not None:
                op_bodies[cur_name] = ("\n".join(cur_parts), cur_params)
            cur_name = m.group(1)
            raw_params = m.group(2) or ""
            cur_params = set(re.findall(r"[A-Za-z][A-Za-z0-9_]*", raw_params))
            cur_parts = [string_lit_re.sub('""', code[m.end():])]
        elif cur_name is not None:
            if top_section_re.match(code):
                op_bodies[cur_name] = ("\n".join(cur_parts), cur_params)
                cur_name = None
                cur_params = set()
                cur_parts = []
            else:
                cur_parts.append(string_lit_re.sub('""', code))
    if cur_name is not None:
        op_bodies[cur_name] = ("\n".join(cur_parts), cur_params)
    return op_bodies


def action_is_pure_stutter(code_lines, start_line, op_bodies=None):
    """Return True if the top-level action starting at start_line is a pure stutter.

    Walks the comment-stripped and string-stripped action body and transitively any called
    same-module helper operators (DFS with visited set). Returns False immediately if ANY
    primed variable (`ident'`) appears anywhere in the action body or its transitive callees;
    returns True only when no primed variable exists anywhere in the transitive closure and
    `UNCHANGED` (e.g. `UNCHANGED vars` or `UNCHANGED <<...>>`) appears.
    """
    if not code_lines or start_line not in code_lines:
        return False
    if op_bodies is None:
        op_bodies = index_module_operators(code_lines)
    first_code = code_lines.get(start_line, "")
    m_first = top_def_re.match(first_code)
    start_name = m_first.group(1) if m_first else None
    if start_name is not None and start_name in op_bodies:
        start_body, start_params = op_bodies[start_name]
    else:
        max_line = max(code_lines)
        body_parts = []
        start_params = set()
        for ln in range(start_line, max_line + 1):
            code = code_lines.get(ln, "")
            if ln > start_line and (top_def_re.match(code) or top_section_re.match(code)):
                break
            body_parts.append(string_lit_re.sub('""', code))
        start_body = "\n".join(body_parts)
    visited = set()
    if start_name is not None:
        visited.add(start_name)
    stack = [(start_body, start_params)]
    has_unchanged = False
    while stack:
        body, params = stack.pop()
        if primed_ident_re.search(body):
            return False
        if unchanged_kw_re.search(body):
            has_unchanged = True
        for tok in ident_re.findall(body):
            if tok not in params and tok not in visited and tok in op_bodies:
                visited.add(tok)
                stack.append(op_bodies[tok])
    return has_unchanged


module_meta = {}


def get_module_meta(mod_name):
    if mod_name not in module_meta:
        module_meta[mod_name] = load_module_source_and_allowed(mod_name)
    return module_meta[mod_name]


# Per-module aggregated coverage across the FINAL coverage block of each nominal config:
# module_actions[mod][(act_name, line_no, subloc)] = [distinct_sum, total_sum]
# module_subexprs[mod][(s_line, s_col, e_line, e_col)] = total_hits_sum
# module_subexpr_ctx[mod][span] = set of enclosing action/invariant names
module_actions = collections.defaultdict(dict)
module_subexprs = collections.defaultdict(dict)
module_subexpr_ctx = collections.defaultdict(lambda: collections.defaultdict(set))
module_configs = collections.defaultdict(list)
config_runs = collections.defaultdict(list)
module_parser_failed = set()
errors = []
warnings = []
per_config_warnings = []

with open(manifest_path, "r", encoding="utf-8") as mf:
    entries = [line.rstrip("\n").split("\t") for line in mf if line.strip()]

for mod, cfg, log_path in entries:
    module_configs[mod].append(cfg)
    _src_lines, _code_lines, module_allowed_lines, line_tags, vars_tuple_lines, _tag_errors = get_module_meta(mod)
    cfg_consts = parse_cfg_constants(cfg)
    in_stats = False
    found_stats = False
    saw_end_of_stats = False
    cur_section = ""
    cur_is_action_prop = False
    cur_actions = {}
    cur_subexprs = {}
    cur_subexpr_ctx = collections.defaultdict(set)
    cur_unknown = []
    final_actions = {}
    final_subexprs = {}
    final_subexpr_ctx = collections.defaultdict(set)
    final_unknown = []

    with open(log_path, "r", encoding="utf-8", errors="replace") as lf:
        for log_ln, raw in enumerate(lf, start=1):
            line = raw.rstrip("\r\n")
            if line.startswith("The coverage statistics at "):
                in_stats = True
                found_stats = True
                saw_end_of_stats = False
                cur_section = ""
                cur_is_action_prop = False
                cur_actions = {}
                cur_subexprs = {}
                cur_subexpr_ctx = collections.defaultdict(set)
                cur_unknown = []
                continue
            if in_stats and line.startswith("End of statistics"):
                in_stats = False
                saw_end_of_stats = True
                final_actions = cur_actions
                final_subexprs = cur_subexprs
                final_subexpr_ctx = cur_subexpr_ctx
                final_unknown = cur_unknown
                continue
            if not in_stats or not line.strip():
                continue

            m_act = action_re.match(line)
            if m_act:
                act_name = m_act.group(1)
                line_no = int(m_act.group(2))
                act_mod = m_act.group(3)
                subloc = m_act.group(4) or ""
                distinct = int(m_act.group(5))
                total = int(m_act.group(6))
                cur_section = f"{act_name} ({subloc})" if subloc else act_name
                cur_is_action_prop = False
                # Exclude <Init ...> from action totals so action counts are not inflated by +1
                if act_mod == mod and act_name != "Init":
                    key = (act_name, line_no, subloc)
                    prev_d, prev_t = cur_actions.get(key, (0, 0))
                    cur_actions[key] = (prev_d + distinct, prev_t + total)
                continue

            m_inv = inv_re.match(line)
            if m_inv:
                inv_name = m_inv.group(1)
                subloc = m_inv.group(4) or ""
                cur_is_action_prop = (inv_name == "Action")
                cur_section = f"{inv_name} ({subloc})" if subloc else f"{inv_name} [invariant/property]"
                continue

            if var_re.match(line):
                cur_section = ""
                cur_is_action_prop = False
                continue

            m_sub = subexpr_re.match(line)
            if m_sub:
                s_line = int(m_sub.group(1))
                s_col = int(m_sub.group(2))
                e_line = int(m_sub.group(3))
                e_col = int(m_sub.group(4))
                se_mod = m_sub.group(5)
                hits = int(m_sub.group(6))
                if se_mod == mod:
                    # Inside [][P]_vars action properties (<Action ...>), TLC reports 0 hits for
                    # the short-circuited `_vars` stutter subscript tokens whenever P holds; skip
                    # only tokens inside `vars == << ... >>` while still checking P itself!
                    if cur_is_action_prop and all(ln in vars_tuple_lines for ln in range(s_line, e_line + 1)):
                        continue
                    span = (s_line, s_col, e_line, e_col)
                    cur_subexprs[span] = cur_subexprs.get(span, 0) + hits
                    if cur_section:
                        cur_subexpr_ctx[span].add(cur_section)
                continue

            cur_unknown.append((log_ln, line))

    # Fallback if a coverage block was started without an explicit "End of statistics" footer
    if not saw_end_of_stats and (cur_actions or cur_subexprs or cur_unknown):
        final_actions = cur_actions
        final_subexprs = cur_subexprs
        final_subexpr_ctx = cur_subexpr_ctx
        final_unknown = cur_unknown

    cfg_actions = len(final_actions)
    cfg_act_hit = sum(1 for (_d, t) in final_actions.values() if t > 0)
    cfg_subexprs = len(final_subexprs)
    cfg_sub_hit = sum(1 for h in final_subexprs.values() if h > 0)

    for key, (d, t) in final_actions.items():
        prev_d, prev_t = module_actions[mod].get(key, (0, 0))
        module_actions[mod][key] = (prev_d + d, prev_t + t)
    for span, h in final_subexprs.items():
        module_subexprs[mod][span] = module_subexprs[mod].get(span, 0) + h
    for span, ctxs in final_subexpr_ctx.items():
        module_subexpr_ctx[mod][span].update(ctxs)

    cfg_parser_failed = False
    if final_unknown:
        cfg_parser_failed = True
        module_parser_failed.add(mod)
        print(
            f"FAIL [parser] {mod} ({cfg}): {len(final_unknown)} unrecognized line(s) inside TLC coverage statistics block:",
            file=sys.stderr,
        )
        for u_ln, u_text in final_unknown[:10]:
            print(f"  - log:{u_ln}: {u_text}", file=sys.stderr)
        if len(final_unknown) > 10:
            print(f"  - ... and {len(final_unknown) - 10} more", file=sys.stderr)
        errors.append(f"{mod} ({cfg}): {len(final_unknown)} unrecognized coverage line(s)")

    if not found_stats or cfg_actions == 0:
        cfg_parser_failed = True
        module_parser_failed.add(mod)
        msg = (
            "TLC output missing coverage statistics block!"
            if not found_stats
            else "TLC output missing action coverage statistics!"
        )
        print(f"FAIL [parser] {mod} ({cfg}): {msg}", file=sys.stderr)
        errors.append(f"{mod} ({cfg}): {msg}")
    elif cfg_subexprs == 0:
        cfg_parser_failed = True
        module_parser_failed.add(mod)
        msg = "TLC output missing sub-expression coverage statistics!"
        print(f"FAIL [parser] {mod} ({cfg}): {msg}", file=sys.stderr)
        errors.append(f"{mod} ({cfg}): {msg}")
    else:
        cfg_unexp_subs = 0
        cfg_haz_subs = 0
        cfg_def_subs = 0
        cfg_mode_subs = 0
        for span, h in final_subexprs.items():
            if h == 0:
                ok, reason = span_exempt_for_cfg(span, mod, cfg, cfg_consts, module_allowed_lines, line_tags)
                if not ok:
                    cfg_unexp_subs += 1
                elif reason == "hazard-only":
                    cfg_haz_subs += 1
                elif reason == "defensive-unreachable":
                    cfg_def_subs += 1
                else:
                    cfg_mode_subs += 1
        detail_parts = []
        if cfg_unexp_subs:
            detail_parts.append(f"{cfg_unexp_subs} unexpected 0-hit")
        if cfg_haz_subs:
            detail_parts.append(f"{cfg_haz_subs} hazard-only")
        if cfg_def_subs:
            detail_parts.append(f"{cfg_def_subs} defensive-unreachable")
        if cfg_mode_subs:
            detail_parts.append(f"{cfg_mode_subs} mode-gated")
        detail_suffix = f" ({', '.join(detail_parts)})" if detail_parts else ""
        print(
            f"  [{cfg}] {cfg_act_hit}/{cfg_actions} actions hit (excl. Init), "
            f"{cfg_sub_hit}/{cfg_subexprs} sub-expressions hit{detail_suffix}"
        )

    config_runs[mod].append((cfg, cfg_consts, final_actions, final_subexprs, final_subexpr_ctx, cfg_parser_failed))

module_hazard_runs = collections.defaultdict(list)
hazard_modules_seen = set()
if hazard_manifest_path and os.path.isfile(hazard_manifest_path):
    with open(hazard_manifest_path, "r", encoding="utf-8") as hmf:
        haz_entries = [line.rstrip("\n").split("\t") for line in hmf if line.strip()]
    for h_mod, _h_cfg, h_log_path in haz_entries:
        hazard_modules_seen.add(h_mod)
        h_in_stats = False
        h_saw_end = False
        h_cur_sub = {}
        h_fin_sub = {}
        with open(h_log_path, "r", encoding="utf-8", errors="replace") as hlf:
            for raw in hlf:
                line = raw.rstrip("\r\n")
                if line.startswith("The coverage statistics at "):
                    h_in_stats = True
                    h_saw_end = False
                    h_cur_sub = {}
                    continue
                if h_in_stats and line.startswith("End of statistics"):
                    h_in_stats = False
                    h_saw_end = True
                    h_fin_sub = h_cur_sub
                    continue
                if not h_in_stats or not line.strip():
                    continue
                m_sub = subexpr_re.match(line)
                if m_sub and m_sub.group(5) == h_mod:
                    span = (int(m_sub.group(1)), int(m_sub.group(2)), int(m_sub.group(3)), int(m_sub.group(4)))
                    h_cur_sub[span] = h_cur_sub.get(span, 0) + int(m_sub.group(6))
        if not h_saw_end and h_cur_sub:
            h_fin_sub = h_cur_sub
        module_hazard_runs[h_mod].append(h_fin_sub)

print("")
for mod in module_configs:
    acts = module_actions.get(mod, {})
    subs = module_subexprs.get(mod, {})
    src_lines, code_lines, module_allowed_lines, line_tags, _vars_tuple_lines, tag_errors = get_module_meta(mod)
    cfgs_label = ", ".join(module_configs[mod])

    total_act = len(acts)
    dead_acts = sorted(
        [(line_no, subloc, name) for (name, line_no, subloc), (_d, t) in acts.items() if t == 0]
    )
    dead_act_keys = {(name, line_no, subloc) for (line_no, subloc, name) in dead_acts}
    zero_distinct_acts = sorted(
        [
            (line_no, subloc, name, t)
            for (name, line_no, subloc), (d, t) in acts.items()
            if t > 0 and d == 0 and name not in TERMINAL_STUTTER_ACTIONS
        ]
    )

    total_sub = len(subs)
    allowed_hazard_subs = []
    allowed_defensive_subs = []
    allowed_cli_subs = []
    unexpected_zero_subs = []
    for span, hits in sorted(subs.items()):
        if hits == 0:
            s_line, s_col, e_line, e_col = span
            if all(ln in module_allowed_lines for ln in range(s_line, e_line + 1)):
                if all(("hazard", None) in line_tags.get(ln, ()) for ln in range(s_line, e_line + 1)):
                    allowed_hazard_subs.append(span)
                elif all(("defensive", None) in line_tags.get(ln, ()) for ln in range(s_line, e_line + 1)):
                    allowed_defensive_subs.append(span)
                elif any(("hazard", None) in line_tags.get(ln, ()) for ln in range(s_line, e_line + 1)):
                    # Mixed hazard + defensive/CLI span must still be verified in hazard runs.
                    allowed_hazard_subs.append(span)
                else:
                    allowed_cli_subs.append(span)
            else:
                unexpected_zero_subs.append(span)
    allowed_zero_subs = allowed_hazard_subs + allowed_defensive_subs + allowed_cli_subs
    unexpected_zero_sub_set = set(unexpected_zero_subs)

    act_hit = total_act - len(dead_acts)
    sub_hit = total_sub - len(allowed_zero_subs) - len(unexpected_zero_subs)

    mod_failed = mod in module_parser_failed
    if tag_errors:
        mod_failed = True
        print(
            f"FAIL [coverage-tag] {mod} ({cfgs_label}): {len(tag_errors)} invalid cov:* tag(s):",
            file=sys.stderr,
        )
        for te in tag_errors:
            print(f"  - {te}", file=sys.stderr)
        errors.extend(tag_errors)

    if dead_acts:
        mod_failed = True
        print(
            f"FAIL [coverage] {mod} ({cfgs_label}): {act_hit}/{total_act} actions hit — {len(dead_acts)} dead action(s):",
            file=sys.stderr,
        )
        for line_no, subloc, name in dead_acts:
            loc_suffix = f" ({subloc})" if subloc else ""
            print(
                f"  - {mod}.tla:{line_no} action `{name}`{loc_suffix} had 0 total hits across [{cfgs_label}]",
                file=sys.stderr,
            )
        errors.append(f"{mod}: {len(dead_acts)} dead action(s)")

    if unexpected_zero_subs:
        mod_failed = True
        print(
            f"FAIL [coverage] {mod} ({cfgs_label}): {sub_hit}/{total_sub} sub-expressions hit — {len(unexpected_zero_subs)} unexpected 0-hit sub-expression(s):",
            file=sys.stderr,
        )
        for span in unexpected_zero_subs:
            s_line, s_col, e_line, e_col = span
            ctxs = ", ".join(sorted(module_subexpr_ctx[mod].get(span, set())))
            ctx_label = f" in {ctxs}" if ctxs else ""
            snippet = src_lines.get(s_line, "").strip()
            loc = f"{mod}.tla:{s_line}:{s_col}-{e_line}:{e_col}" if s_line != e_line else f"{mod}.tla:{s_line}:{s_col}-{e_col}"
            print(f"  - {loc}{ctx_label}: 0 hits | {snippet}", file=sys.stderr)
        errors.append(f"{mod}: {len(unexpected_zero_subs)} unexpected 0-hit sub-expression(s)")

    if zero_distinct_acts:
        op_bodies = index_module_operators(code_lines)
        stutter_acts = []
        convergent_acts = []
        for a in zero_distinct_acts:
            if action_is_pure_stutter(code_lines, a[0], op_bodies):
                stutter_acts.append(a)
            else:
                convergent_acts.append(a)

        if stutter_acts:
            mod_failed = True
            errors.append(f"{mod}: {len(stutter_acts)} non-terminal pure-stuttering action(s) with distinct=0")
            print(
                f"FAIL [stutter] {mod} ({cfgs_label}): {len(stutter_acts)} non-terminal pure-stuttering action(s) had distinct=0:",
                file=sys.stderr,
            )
            for line_no, subloc, name, total_hits in stutter_acts:
                loc_suffix = f" ({subloc})" if subloc else ""
                print(
                    f"  - {mod}.tla:{line_no} action `{name}`{loc_suffix} had distinct=0 (total={total_hits}, pure stutter)",
                    file=sys.stderr,
                )

        if convergent_acts:
            prefix = "FAIL" if strict_distinct else "WARN"
            stream = sys.stderr if strict_distinct else sys.stdout
            if strict_distinct:
                mod_failed = True
                errors.append(f"{mod}: {len(convergent_acts)} non-stuttering action(s) with distinct=0")
            else:
                warnings.append(f"{mod}: {len(convergent_acts)} non-stuttering action(s) with distinct=0")
            print(
                f"{prefix} [distinct=0] {mod} ({cfgs_label}): {len(convergent_acts)} convergent non-stuttering action(s) had distinct=0 across [{cfgs_label}]:",
                file=stream,
            )
            for line_no, subloc, name, total_hits in convergent_acts:
                loc_suffix = f" ({subloc})" if subloc else ""
                print(
                    f"  - {mod}.tla:{line_no} action `{name}`{loc_suffix} had distinct=0 (total={total_hits})",
                    file=stream,
                )

    if allowed_hazard_subs and mod in hazard_modules_seen:
        haz_run_info = []
        for h_subs in module_hazard_runs.get(mod, []):
            h_hit_spans = [
                h_sp
                for h_sp, h_hits in h_subs.items()
                if h_hits > 0
                and all(("hazard", None) in line_tags.get(ln, ()) for ln in range(h_sp[0], h_sp[2] + 1))
            ]
            haz_run_info.append((h_subs, h_hit_spans))

        def _hazard_span_exercised(sp):
            s_line, s_col, e_line, e_col = sp
            for h_subs, h_hit_spans in haz_run_info:
                if h_subs.get(sp, 0) > 0:
                    return True
                if sp in h_subs and h_subs[sp] == 0:
                    continue
                if any(
                    (h_sl, h_sc) <= (s_line, s_col) and (e_line, e_col) <= (h_el, h_ec)
                    for (h_sl, h_sc, h_el, h_ec) in h_hit_spans
                ):
                    return True
            return False

        unexercised_haz_subs = [sp for sp in allowed_hazard_subs if not _hazard_span_exercised(sp)]
        if unexercised_haz_subs:
            mod_failed = True
            print(
                f"FAIL [hazard-coverage] {mod}: {len(unexercised_haz_subs)}/{len(allowed_hazard_subs)} `cov:hazard-only` sub-expression(s) had 0 hits across all hazard configs:",
                file=sys.stderr,
            )
            for span in unexercised_haz_subs:
                s_line, s_col, e_line, e_col = span
                snippet = src_lines.get(s_line, "").strip()
                loc = f"{mod}.tla:{s_line}:{s_col}-{e_line}:{e_col}" if s_line != e_line else f"{mod}.tla:{s_line}:{s_col}-{e_col}"
                print(f"  - {loc}: 0 hits in hazard configs | {snippet}", file=sys.stderr)
            errors.append(f"{mod}: {len(unexercised_haz_subs)} unexercised cov:hazard-only sub-expression(s)")

    # Per-config coverage inspection for multi-config modules so cross-config aggregation
    # never silently masks dead actions, unexpected 0-hit sub-expressions, or pure-stutter actions in a single cfg.
    per_cfg_mode_gated_total = 0
    per_cfg_masked_issues = 0
    if len(module_configs[mod]) > 1:
        op_bodies_cfg = index_module_operators(code_lines)
        for cfg, cfg_consts, cfg_acts, cfg_subs, cfg_sub_ctx, cfg_parser_failed in config_runs[mod]:
            if cfg_parser_failed:
                continue
            masked_dead_acts = []
            masked_stutter_acts = []
            for key, (d, t) in sorted(cfg_acts.items(), key=lambda kv: (kv[0][1], kv[0][2], kv[0][0])):
                name, line_no, subloc = key
                if t == 0 and key not in dead_act_keys:
                    ok, _reason = line_exempt_for_cfg(
                        line_no, mod, cfg, cfg_consts, module_allowed_lines, line_tags
                    )
                    if not ok:
                        masked_dead_acts.append((line_no, subloc, name))
                    else:
                        per_cfg_mode_gated_total += 1
                elif t > 0 and d == 0 and name not in TERMINAL_STUTTER_ACTIONS:
                    if action_is_pure_stutter(code_lines, line_no, op_bodies_cfg):
                        masked_stutter_acts.append((line_no, subloc, name, t))

            masked_zero_subs = []
            for span, h in sorted(cfg_subs.items()):
                if h == 0 and span not in unexpected_zero_sub_set:
                    ok, reason = span_exempt_for_cfg(
                        span, mod, cfg, cfg_consts, module_allowed_lines, line_tags
                    )
                    if not ok:
                        masked_zero_subs.append(span)
                    elif reason == "mode-gated":
                        per_cfg_mode_gated_total += 1

            if masked_stutter_acts:
                mod_failed = True
                errors.append(f"{mod} ({cfg}): {len(masked_stutter_acts)} per-config pure-stutter action(s)")
                print(
                    f"FAIL [per-config-stutter] {mod} ({cfg}): {len(masked_stutter_acts)} non-terminal pure-stuttering action(s) had distinct=0:",
                    file=sys.stderr,
                )
                for line_no, subloc, name, total_hits in masked_stutter_acts:
                    loc_suffix = f" ({subloc})" if subloc else ""
                    print(
                        f"  - {mod}.tla:{line_no} action `{name}`{loc_suffix} had distinct=0 in {cfg} (total={total_hits})",
                        file=sys.stderr,
                    )

            if masked_dead_acts or masked_zero_subs:
                per_cfg_masked_issues += len(masked_dead_acts) + len(masked_zero_subs)
                prefix = "FAIL" if strict_per_config else "WARN"
                stream = sys.stderr if strict_per_config else sys.stdout
                summary_bits = []
                if masked_dead_acts:
                    summary_bits.append(f"{len(masked_dead_acts)} dead action(s)")
                if masked_zero_subs:
                    summary_bits.append(f"{len(masked_zero_subs)} unexpected 0-hit sub-expression(s)")
                summary_text = " and ".join(summary_bits)
                if strict_per_config:
                    mod_failed = True
                    errors.append(f"{mod} ({cfg}): {summary_text} masked by cross-config aggregation")
                else:
                    per_config_warnings.append(f"{mod} ({cfg}): {summary_text}")
                print(
                    f"{prefix} [per-config-coverage] {mod} ({cfg}): {summary_text} masked by cross-config module aggregation:",
                    file=stream,
                )
                for line_no, subloc, name in masked_dead_acts:
                    loc_suffix = f" ({subloc})" if subloc else ""
                    print(
                        f"  - {mod}.tla:{line_no} action `{name}`{loc_suffix} had 0 hits in {cfg}",
                        file=stream,
                    )
                for span in masked_zero_subs:
                    s_line, s_col, e_line, e_col = span
                    ctxs = ", ".join(sorted(cfg_sub_ctx.get(span, set())))
                    ctx_label = f" in {ctxs}" if ctxs else ""
                    snippet = src_lines.get(s_line, "").strip()
                    loc = f"{mod}.tla:{s_line}:{s_col}-{e_line}:{e_col}" if s_line != e_line else f"{mod}.tla:{s_line}:{s_col}-{e_col}"
                    print(f"  - {loc}{ctx_label}: 0 hits in {cfg} | {snippet}", file=stream)

    if not mod_failed:
        notes = []
        if allowed_hazard_subs:
            haz_suffix = " verified in hazards" if mod in hazard_modules_seen else ""
            notes.append(f"{len(allowed_hazard_subs)} hazard-only allowed{haz_suffix}")
        if allowed_defensive_subs:
            notes.append(f"{len(allowed_defensive_subs)} defensive-unreachable allowed")
        if allowed_cli_subs:
            notes.append(f"{len(allowed_cli_subs)} cli-allowed")
        if len(module_configs[mod]) > 1:
            if per_cfg_masked_issues == 0:
                if per_cfg_mode_gated_total:
                    notes.append(f"0 per-config masked, {per_cfg_mode_gated_total} mode-gated")
                else:
                    notes.append("0 per-config masked")
        allow_note = f", {', '.join(notes)}" if notes else ""
        print(
            f"OK [coverage] {mod} ({cfgs_label}): {act_hit}/{total_act} actions hit (0 dead), "
            f"{sub_hit}/{total_sub} sub-expressions hit (0 unexpected dead{allow_note})"
        )

if warnings:
    print(
        f"\nNOTE: {len(warnings)} module(s) had non-stuttering distinct=0 action warnings "
        f"(convergent transitions into already-visited BFS states; pass --strict-distinct to fail)."
    )

if per_config_warnings:
    print(
        f"\nNOTE: {len(per_config_warnings)} config(s) had unexpected 0-hit actions/sub-expressions masked by "
        f"cross-config module aggregation (annotate mode-specific branches with `\\* cov:profile-<val>-only`, "
        f"`\\* cov:transport-<val>-only`, or `\\* cov:cfg-<name>-only`, or pass --per-config-coverage to fail)."
    )

if errors:
    sys.exit(1)
PY
fi

echo ""
echo "ALL TLA+ CHECKS PASSED."
