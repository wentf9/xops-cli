#!/usr/bin/env python3
"""Static semantic auditor, manifest validator, and diff-aware preflight gate for XOps v2 TLA+ specs.

Enforces machine-verifiable anti-review-loop invariants without requiring TLC execution:
  TLA-01  manifest-disk-sync         Every *.tla and *.cfg in specs/tla/ must match manifest.json (and legacy_overrides keys must be valid).
  TLA-02  module-has-hazard          Every module must have >=1 hazard cfg whose fault_constant is FALSE in nominal & TRUE in hazard.
  TLA-03  go-source-exists           Every contract_sources, assumption_sources, go_fix_refs, and delegated_to_go[].refs entry must exist on disk.
  TLA-04  cfg-symbol-integrity       Every CONSTANT/INVARIANT/PROPERTY/SPECIFICATION/INIT/NEXT in .cfg must exist in .tla;
                                     CHECK_DEADLOCK FALSE requires `audit:allow-no-deadlock`.
  TLA-05  no-strong-fairness         Forbids unexempted SF_* (requires `audit:allow-sf`).
  TLA-06  no-typeok-counter-shadow   Flags 0..1 TypeOK bounds on counters checked by <= 1 safety invariants (unless `audit:allow-typeok-01`).
  TLA-07  budget-floors-and-relations Enforces budget_floors, set_size_floors, expected_constants, and relations from manifest.json.
  TLA-08  readme-manifest-parity     Verifies specs/tla/README.md lists every nominal & hazard .cfg and accurate counts.
  TLA-09  cov-tag-hygiene            Validates all `cov:*` directives across all .tla files (no unknown/nested/stray/unclosed tags).
  TLA-10  complexity-budget          Emits WARN (non-blocking, avoiding Goodhart incentives to merge lock windows)
                                     when line, variable, or Next-action counts exceed complexity_limits.target or
                                     per-module legacy_overrides ratchet baselines.
  TLA-11  preflight-budget-guard     In --preflight / --diff-base mode, maps changed Go/TLA+ files to tiered module
                                     impacts (tooling/spec/contract/assumption) and fails if any nominal .cfg integer
                                     constant or set size shrank relative to diff-base.
  TLA-12  exemption-ledger-and-limits Scans all .tla/.cfg comments for `audit:allow-*` and `cov:defensive-unreachable`,
                                     requires a parenthetical reason, enforces per-kind ceilings in manifest.json, and
                                     prints the full exemption ledger on every run.
  TLA-13  hazard-go-test-anchor      Every hazard config must bind >=1 real Go test (`path_test.go::TestFunc`) in
                                     manifest.json whose file and `func TestFunc(` exist on disk.
  TLA-14  no-go-line-numbers         Forbids hardcoded `.go:<line>` references in specs/tla/*.tla, *.cfg, and README.md prose;
                                     cite `file.go (Symbol)` or a contract concept instead.
  TLA-15  source-layer-hygiene       Enforces clean contract_sources/assumption_sources (no *_test.go or *.md, no duplicates,
                                     no parent-child or cross-tier overlap) plus required refinement_contract and delegated_to_go.
"""

from __future__ import annotations

import argparse
import collections
from dataclasses import dataclass, field
import json
import os
from pathlib import Path, PurePosixPath
import re
import subprocess
import sys
from typing import Any


CFG_SECTION_RE = re.compile(
    r"^\s*(SPECIFICATION|INIT|NEXT|CONSTANTS|CONSTANT|INVARIANTS|INVARIANT|"
    r"PROPERTIES|PROPERTY|SYMMETRY|CONSTRAINT|ACTION_CONSTRAINT|VIEW|ALIAS|"
    r"POSTCONDITION|CHECK_DEADLOCK)\b(.*)$"
)
CFG_ASSIGN_RE = re.compile(r"^\s*([A-Za-z][A-Za-z0-9_]*)\s*(?:=|<-)\s*(.+?)\s*$")
TOP_DEF_RE = re.compile(r"^(?:LOCAL\s+)?([A-Za-z][A-Za-z0-9_]*)(?:\s*\(([^)]*)\))?\s*==")
TOP_SECTION_RE = re.compile(
    r"^(?:====|THEOREM\b|LEMMA\b|PROPOSITION\b|COROLLARY\b|AXIOM\b|ASSUME\b|"
    r"CONSTANTS?\b|VARIABLES?\b|EXTENDS\b|INSTANCE\b|LOCAL\s+INSTANCE\b)"
)
DECL_KW_RE = re.compile(r"^\s*(CONSTANTS?|VARIABLES?)\b(.*)$")
IDENT_RE = re.compile(r"\b([A-Za-z][A-Za-z0-9_]*)\b")
STRING_LIT_RE = re.compile(r'"(?:\\.|[^"\\])*"')
COV_TOKEN_RE = re.compile(r"(?<!`)\bcov:([A-Za-z0-9_-]+)\b")
PROFILE_TAG_RE = re.compile(r"^profile-([A-Za-z0-9_-]+)-only$")
TRANSPORT_TAG_RE = re.compile(r"^transport-([A-Za-z0-9_-]+)-only$")
CFG_TAG_RE = re.compile(r"^cfg-([A-Za-z0-9_-]+)-only$")
SF_RE = re.compile(r"\bSF_(?:[A-Za-z0-9_]+|<<)")
COUNTER_NAME_RE = re.compile(
    r"(?:count|audit|delivered|close|retry|retries|attempt|sent|fault|evict)",
    re.IGNORECASE,
)
TYPEOK_01_RE = re.compile(
    r"(?:([A-Za-z][A-Za-z0-9_]*(?:\s*\[[^\[\]]*\])*)\s*\.\s*)?"
    r"\b([A-Za-z][A-Za-z0-9_]*)\s*\\in\s*(?:\[[^\[\]]*->\s*)*0\s*\.\.\s*1\b"
)
TYPEOK_MAX_RE = re.compile(
    r"(?:([A-Za-z][A-Za-z0-9_]*(?:\s*\[[^\[\]]*\])*)\s*\.\s*)?"
    r"\b([A-Za-z][A-Za-z0-9_]*)\s*\\in\s*(?:\[[^\[\]]*->\s*)*0\s*\.\.\s*((?:Max[A-Za-z0-9_]+|[A-Za-z0-9_]+Cap))\b(?!\s*\+)"
)
TYPEOK_BIND_OP_RE = re.compile(
    r"\b([A-Za-z][A-Za-z0-9_]*)\s*\\in\s*(?:\[[^\[\]]*->\s*)*([A-Za-z][A-Za-z0-9_]*)\b"
)
TYPEOK_BIND_INLINE_REC_RE = re.compile(
    r"\b([A-Za-z][A-Za-z0-9_]*)\s*\\in\s*(?:\[[^\[\]]*->\s*)*\["
)
RECORD_FIELD_01_RE = re.compile(
    r"(?:^|[\[,])\s*([A-Za-z][A-Za-z0-9_]*)\s*:(?!:|=)\s*(?:\[[^\[\]]*->\s*)*0\s*\.\.\s*1\b"
)
RECORD_FIELD_MAX_RE = re.compile(
    r"(?:^|[\[,])\s*([A-Za-z][A-Za-z0-9_]*)\s*:(?!:|=)\s*(?:\[[^\[\]]*->\s*)*0\s*\.\.\s*((?:Max[A-Za-z0-9_]+|[A-Za-z0-9_]+Cap))\b(?!\s*\+)"
)
RECORD_FIELD_OP_RE = re.compile(
    r"(?:^|[\[,])\s*([A-Za-z][A-Za-z0-9_]*)\s*:(?!:|=)\s*(?:\[[^\[\]]*->\s*)*([A-Za-z][A-Za-z0-9_]*)\b"
)
EXEMPTION_TAG_RE = re.compile(
    r"(?<!`)\b(audit:allow-(?:sf|typeok-01|no-deadlock)|cov:defensive-unreachable)(?:-(?:start|begin|end))?(?!-)\b(?:\s*\(([^)]*)\))?"
)


def _iter_exemption_tags(comment: str) -> list[tuple[str, str]]:
    """Extract active exemption `(kind, reason)` tuples outside inline backtick spans."""
    if not comment:
        return []
    cleaned = re.sub(r"`[^`]*`", " ", comment)
    out: list[tuple[str, str]] = []
    for m in EXEMPTION_TAG_RE.finditer(cleaned):
        if m.group(0).startswith("cov:defensive-unreachable-end"):
            continue
        out.append((m.group(1), (m.group(2) or "").strip()))
    return out


def _comment_has_exemption(comment: str, kind: str) -> bool:
    return any(tag == kind for tag, _reason in _iter_exemption_tags(comment))
EXEMPTION_KINDS = (
    "audit:allow-sf",
    "audit:allow-typeok-01",
    "audit:allow-no-deadlock",
    "cov:defensive-unreachable",
)
REL_EXPR_RE = re.compile(r"^\s*(.+?)\s*(>=|<=|==|!=|>|<)\s*(.+?)\s*$")
CARD_OP_RE = re.compile(r"^\|\s*([A-Za-z][A-Za-z0-9_]*)\s*\|$")
GO_LINE_REF_RE = re.compile(r"\b[A-Za-z0-9_.-]+\.go:\d+(?:-\d+)?\b")
DELEGATED_OWNER_LAYERS = ("xopsvet", "unit", "synctest", "dst", "e2e", "design")
FORMAL_TOOLING_FILES = (
    "specs/tla/check.sh",
    "specs/tla/manifest.json",
    "specs/tla/audit_spec.py",
    "specs/tla/test_audit_spec.py",
)
TIER_ORDER = {"tooling": 0, "spec": 1, "contract": 2, "assumption": 3}
DEFAULT_TARGET_LIMITS = {"max_lines": 800, "max_vars": 20, "max_actions": 25}


@dataclass(frozen=True)
class Finding:
    rule: str
    severity: str  # "FAIL" | "WARN"
    location: str
    message: str

    def format(self) -> str:
        return f"{self.severity} [{self.rule}] {self.location}: {self.message}"


@dataclass(frozen=True)
class Exemption:
    kind: str
    location: str
    reason: str

    def format(self) -> str:
        return f"{self.location}: {self.kind} ({self.reason})"


def normalize_rel_path(path: str) -> str:
    cleaned = path.strip().replace("\\", "/")
    posix = PurePosixPath(cleaned).as_posix()
    while posix.startswith("./"):
        posix = posix[2:]
    return posix


def normalize_mode(val: str) -> str:
    return val.strip().strip('"').lower().replace("-", "_")


def scan_tla_line(text: str, block_depth: int) -> tuple[str, str, int]:
    """Split a TLA+ line into (code_text, comment_text, end_block_depth)."""
    code_chars: list[str] = []
    comment_chars: list[str] = []
    i = 0
    n = len(text)
    in_str = False
    while i < n:
        if block_depth > 0:
            if text[i : i + 2] == "(*":
                block_depth += 1
                comment_chars.append("(*")
                i += 2
            elif text[i : i + 2] == "*)":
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
            elif text[i : i + 2] == "\\*":
                comment_chars.append(text[i:])
                break
            elif text[i : i + 2] == "(*":
                block_depth += 1
                comment_chars.append("(*")
                code_chars.append(" ")
                i += 2
            else:
                code_chars.append(text[i])
                i += 1
    return "".join(code_chars), "".join(comment_chars), block_depth


def parse_cov_tag(raw_token: str) -> tuple[str, str, tuple[str, str | None]] | None:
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
    m_prof = PROFILE_TAG_RE.match(base_tag)
    if m_prof:
        return base_tag, kind, ("profile", normalize_mode(m_prof.group(1)))
    m_trans = TRANSPORT_TAG_RE.match(base_tag)
    if m_trans:
        return base_tag, kind, ("transport", normalize_mode(m_trans.group(1)))
    m_cfg = CFG_TAG_RE.match(base_tag)
    if m_cfg:
        return base_tag, kind, ("cfg", normalize_mode(m_cfg.group(1)))
    return None


@dataclass
class ParsedCfg:
    path: str
    constants: dict[str, str]
    invariants: list[str]
    properties: list[str]
    specification: str | None
    init: str | None
    next_op: str | None
    check_deadlock: str | None
    check_deadlock_line: int | None
    check_deadlock_allowed: bool
    pruning_directives: list[tuple[int, str, str]] = field(default_factory=list)


def parse_cfg_text(text: str, path_label: str = "<cfg>") -> ParsedCfg:
    constants: dict[str, str] = {}
    invariants: list[str] = []
    properties: list[str] = []
    specification: str | None = None
    init: str | None = None
    next_op: str | None = None
    check_deadlock: str | None = None
    check_deadlock_line: int | None = None
    check_deadlock_allowed = False
    pruning_directives: list[tuple[int, str, str]] = []

    cur_section: str | None = None
    block_depth = 0
    prev_comment_had_allow = False

    for ln, raw in enumerate(text.splitlines(), start=1):
        code_text, comment_text, block_depth = scan_tla_line(raw, block_depth)
        stripped = code_text.strip()
        has_allow_here = _comment_has_exemption(comment_text, "audit:allow-no-deadlock")

        if not stripped:
            if has_allow_here:
                prev_comment_had_allow = True
            elif not comment_text.strip():
                prev_comment_had_allow = False
            continue

        m_sec = CFG_SECTION_RE.match(stripped)
        if m_sec:
            sec_kw = m_sec.group(1)
            rest = m_sec.group(2).strip()
            cur_section = sec_kw
            if sec_kw == "SPECIFICATION" and rest:
                specification = rest.split()[0]
            elif sec_kw == "INIT" and rest:
                init = rest.split()[0]
            elif sec_kw == "NEXT" and rest:
                next_op = rest.split()[0]
            elif sec_kw == "CHECK_DEADLOCK":
                if rest:
                    check_deadlock = rest.split()[0].upper()
                    check_deadlock_line = ln
                    check_deadlock_allowed = has_allow_here or prev_comment_had_allow
                else:
                    # Multiline `CHECK_DEADLOCK\n    FALSE`: preserve any allow comment on the header line.
                    check_deadlock_line = ln
                    check_deadlock_allowed = has_allow_here or prev_comment_had_allow
                    prev_comment_had_allow = False
                    continue
            elif sec_kw in ("CONSTANT", "CONSTANTS") and rest:
                m_assign = CFG_ASSIGN_RE.match(rest)
                if m_assign:
                    constants[m_assign.group(1)] = _strip_quotes(m_assign.group(2))
            elif sec_kw in ("INVARIANT", "INVARIANTS") and rest:
                invariants.extend(rest.split())
            elif sec_kw in ("PROPERTY", "PROPERTIES") and rest:
                properties.extend(rest.split())
            elif sec_kw in ("SYMMETRY", "CONSTRAINT", "ACTION_CONSTRAINT", "VIEW"):
                if rest:
                    for tok in rest.split():
                        pruning_directives.append((ln, sec_kw, tok))
            prev_comment_had_allow = False
            continue

        if cur_section in ("CONSTANT", "CONSTANTS"):
            m_assign = CFG_ASSIGN_RE.match(stripped)
            if m_assign:
                constants[m_assign.group(1)] = _strip_quotes(m_assign.group(2))
        elif cur_section in ("INVARIANT", "INVARIANTS"):
            invariants.extend(stripped.split())
        elif cur_section in ("PROPERTY", "PROPERTIES"):
            properties.extend(stripped.split())
        elif cur_section == "CHECK_DEADLOCK" and check_deadlock is None:
            check_deadlock = stripped.split()[0].upper()
            check_deadlock_line = ln
            check_deadlock_allowed = check_deadlock_allowed or has_allow_here or prev_comment_had_allow
        elif cur_section in ("SYMMETRY", "CONSTRAINT", "ACTION_CONSTRAINT", "VIEW"):
            for tok in stripped.split():
                pruning_directives.append((ln, cur_section, tok))
        elif cur_section == "SPECIFICATION" and specification is None:
            specification = stripped.split()[0]
        elif cur_section == "INIT" and init is None:
            init = stripped.split()[0]
        elif cur_section == "NEXT" and next_op is None:
            next_op = stripped.split()[0]
        prev_comment_had_allow = False

    return ParsedCfg(
        path=path_label,
        constants=constants,
        invariants=invariants,
        properties=properties,
        specification=specification,
        init=init,
        next_op=next_op,
        check_deadlock=check_deadlock,
        check_deadlock_line=check_deadlock_line,
        check_deadlock_allowed=check_deadlock_allowed,
        pruning_directives=pruning_directives,
    )


def _strip_quotes(val: str) -> str:
    val = val.strip()
    if len(val) >= 2 and val[0] == '"' and val[-1] == '"':
        return val[1:-1]
    return val


def parse_const_int(raw: str) -> int | None:
    s = raw.strip()
    if re.fullmatch(r"-?\d+", s):
        return int(s)
    return None


def parse_const_set_size(raw: str) -> int | None:
    s = raw.strip()
    if len(s) >= 2 and s[0] == "{" and s[-1] == "}":
        inner = s[1:-1].strip()
        if not inner:
            return 0
        items = [x.strip() for x in inner.split(",") if x.strip()]
        return len(items)
    m_range = re.fullmatch(r"(-?\d+)\s*\.\.\s*(-?\d+)", s)
    if m_range:
        lo, hi = int(m_range.group(1)), int(m_range.group(2))
        return max(0, hi - lo + 1)
    return None


@dataclass
class ParsedTla:
    path: str
    line_count: int
    constants: set[str]
    variables: list[str]
    operators: dict[str, tuple[int, int, str]]  # name -> (start_line, end_line, code_body)
    code_lines: dict[int, str]
    comment_lines: dict[int, str]
    cov_tag_errors: list[tuple[int, str]]
    has_hazard_only_tag: bool
    next_action_count: int


def parse_tla_text(text: str, path_label: str = "<tla>") -> ParsedTla:
    code_lines: dict[int, str] = {}
    comment_lines: dict[int, str] = {}
    constants: set[str] = set()
    variables: list[str] = []
    operators: dict[str, tuple[int, int, str]] = {}
    cov_tag_errors: list[tuple[int, str]] = []
    has_hazard_only_tag = False

    open_blocks: dict[str, int] = {}
    block_depth = 0
    lines = text.splitlines()

    for idx, raw in enumerate(lines, start=1):
        code_text, comment_text, block_depth = scan_tla_line(raw, block_depth)
        code_lines[idx] = code_text
        comment_lines[idx] = comment_text

        directive_comment = re.sub(r"`[^`]*`", " ", comment_text)
        tokens = COV_TOKEN_RE.findall(directive_comment)
        ended_on_line: list[str] = []
        for tok in tokens:
            parsed = parse_cov_tag(tok)
            if parsed is None:
                cov_tag_errors.append((idx, f"unrecognized coverage tag `cov:{tok}`"))
                continue
            base_tag, kind, tag_spec = parsed
            if tag_spec[0] == "hazard":
                has_hazard_only_tag = True
            if kind == "start":
                if base_tag in open_blocks:
                    cov_tag_errors.append(
                        (
                            idx,
                            f"nested `cov:{base_tag}-start` (previous opened at line {open_blocks[base_tag]})",
                        )
                    )
                open_blocks[base_tag] = idx
            elif kind == "end":
                if base_tag not in open_blocks:
                    cov_tag_errors.append(
                        (
                            idx,
                            f"stray `cov:{base_tag}-end` without matching `cov:{base_tag}-start`",
                        )
                    )
                ended_on_line.append(base_tag)
        for base_tag in ended_on_line:
            open_blocks.pop(base_tag, None)

    for base_tag, start_ln in sorted(open_blocks.items(), key=lambda kv: kv[1]):
        cov_tag_errors.append((start_ln, f"unclosed `cov:{base_tag}-start` block at EOF"))

    # Parse CONSTANTS / VARIABLES declarations and top-level operator bodies.
    decl_mode: str | None = None
    cur_op: str | None = None
    cur_start = 0
    cur_parts: list[str] = []

    def close_op(end_ln: int) -> None:
        nonlocal cur_op, cur_start, cur_parts
        if cur_op is not None:
            operators[cur_op] = (cur_start, end_ln, "\n".join(cur_parts))
            cur_op = None
            cur_start = 0
            cur_parts = []

    for idx in range(1, len(lines) + 1):
        code = code_lines[idx]
        stripped = code.strip()
        if not stripped:
            if cur_op is not None:
                cur_parts.append("")
            continue

        m_def = TOP_DEF_RE.match(code)
        if m_def:
            decl_mode = None
            close_op(idx - 1)
            cur_op = m_def.group(1)
            cur_start = idx
            cur_parts = [code[m_def.end() :]]
            continue

        m_decl = DECL_KW_RE.match(code)
        if m_decl:
            close_op(idx - 1)
            kw = m_decl.group(1)
            decl_mode = "CONSTANTS" if kw.startswith("CONSTANT") else "VARIABLES"
            rest = m_decl.group(2)
            _collect_decl_names(rest, constants if decl_mode == "CONSTANTS" else variables)
            continue

        if TOP_SECTION_RE.match(code):
            decl_mode = None
            close_op(idx - 1)
            continue

        if decl_mode is not None:
            _collect_decl_names(code, constants if decl_mode == "CONSTANTS" else variables)
        elif cur_op is not None:
            cur_parts.append(code)

    close_op(len(lines))

    next_action_count = _count_next_actions(operators)

    return ParsedTla(
        path=path_label,
        line_count=len(lines),
        constants=constants,
        variables=variables,
        operators=operators,
        code_lines=code_lines,
        comment_lines=comment_lines,
        cov_tag_errors=cov_tag_errors,
        has_hazard_only_tag=has_hazard_only_tag,
        next_action_count=next_action_count,
    )


def _collect_decl_names(fragment: str, target: set[str] | list[str]) -> None:
    cleaned = STRING_LIT_RE.sub('""', fragment)
    # Strip operator arity hints like Foo(_, _)
    cleaned = re.sub(r"\([^)]*\)", "", cleaned)
    for part in cleaned.split(","):
        m = IDENT_RE.match(part.strip())
        if m:
            name = m.group(1)
            if isinstance(target, set):
                target.add(name)
            elif name not in target:
                target.append(name)


def _count_next_actions(operators: dict[str, tuple[int, int, str]]) -> int:
    """Count distinct action-like operators directly or transitively referenced by Next."""
    if "Next" not in operators:
        return 0
    visited: set[str] = set()
    leaf_actions: set[str] = set()
    stack = ["Next"]
    while stack:
        op_name = stack.pop()
        if op_name in visited or op_name not in operators:
            continue
        visited.add(op_name)
        body = STRING_LIT_RE.sub('""', operators[op_name][2])
        # A pure dispatcher (Next or *Step / *Event / *Action union) contains \/ and no primed vars.
        has_prime = bool(re.search(r"[A-Za-z0-9_]+'", body))
        has_unchanged = bool(re.search(r"\bUNCHANGED\b", body))
        if op_name != "Next" and (has_prime or has_unchanged):
            leaf_actions.add(op_name)
            continue
        for tok in IDENT_RE.findall(body):
            if tok in operators and tok not in visited:
                stack.append(tok)
    return len(leaf_actions)


def load_manifest(manifest_path: Path) -> dict[str, Any]:
    with manifest_path.open("r", encoding="utf-8") as f:
        return json.load(f)


def eval_relation(expr: str, cfg: ParsedCfg) -> tuple[bool, str]:
    m = REL_EXPR_RE.match(expr)
    if not m:
        return False, f"unparseable relation expression `{expr}`"
    lhs_raw, op, rhs_raw = m.group(1).strip(), m.group(2), m.group(3).strip()
    lhs_val = _resolve_operand(lhs_raw, cfg)
    rhs_val = _resolve_operand(rhs_raw, cfg)
    if lhs_val is None:
        return False, f"cannot resolve operand `{lhs_raw}` in `{expr}`"
    if rhs_val is None:
        return False, f"cannot resolve operand `{rhs_raw}` in `{expr}`"
    ok = {
        ">": lhs_val > rhs_val,
        ">=": lhs_val >= rhs_val,
        "<": lhs_val < rhs_val,
        "<=": lhs_val <= rhs_val,
        "==": lhs_val == rhs_val,
        "!=": lhs_val != rhs_val,
    }[op]
    return ok, f"{lhs_raw}({lhs_val}) {op} {rhs_raw}({rhs_val})"


def _resolve_operand(tok: str, cfg: ParsedCfg) -> int | None:
    iv = parse_const_int(tok)
    if iv is not None:
        return iv
    m_card = CARD_OP_RE.match(tok)
    if m_card:
        cname = m_card.group(1)
        if cname not in cfg.constants:
            return None
        return parse_const_set_size(cfg.constants[cname])
    if tok in cfg.constants:
        return parse_const_int(cfg.constants[tok])
    return None


def audit_repository(
    repo_root: Path,
    tla_dir: Path | None = None,
    manifest_path: Path | None = None,
    check_readme: bool = True,
) -> list[Finding]:
    if tla_dir is None:
        tla_dir = repo_root / "specs" / "tla"
    if manifest_path is None:
        manifest_path = tla_dir / "manifest.json"

    findings: list[Finding] = []
    if not manifest_path.is_file():
        return [Finding("TLA-01", "FAIL", str(manifest_path), "manifest.json not found")]

    manifest = load_manifest(manifest_path)
    modules = manifest.get("modules", [])
    target_limits, legacy_overrides = parse_complexity_limits(manifest)

    disk_tlas = {p.name for p in tla_dir.glob("*.tla")}
    disk_cfgs = {p.name for p in tla_dir.glob("*.cfg")}

    registered_tlas: set[str] = set()
    registered_cfgs: set[str] = set()
    all_nominal_cfgs: list[str] = []
    all_hazard_cfgs: list[str] = []
    seen_module_names: set[str] = set()

    for mod in modules:
        mod_name = mod["name"]
        spec_name = mod["spec"]
        if mod_name in seen_module_names:
            findings.append(Finding("TLA-01", "FAIL", mod_name, f"duplicate module `{mod_name}` in manifest.json"))
        seen_module_names.add(mod_name)

        if spec_name in registered_tlas:
            findings.append(Finding("TLA-01", "FAIL", spec_name, f"duplicate spec `{spec_name}` in manifest.json"))
        registered_tlas.add(spec_name)

        spec_path = tla_dir / spec_name
        parsed_tla: ParsedTla | None = None
        if not spec_path.is_file():
            findings.append(Finding("TLA-01", "FAIL", spec_name, "registered .tla file does not exist on disk"))
        else:
            parsed_tla = parse_tla_text(spec_path.read_text(encoding="utf-8", errors="replace"), spec_name)

        # TLA-03 & TLA-15: layered Go sources, refinement_contract & delegated_to_go
        contract_sources = mod.get("contract_sources", [])
        assumption_sources = mod.get("assumption_sources", [])
        if "go_sources" in mod:
            findings.append(
                Finding(
                    "TLA-15",
                    "FAIL",
                    mod_name,
                    "deprecated `go_sources` field found; split into `contract_sources` and `assumption_sources` (schema_version 2)",
                )
            )
        findings.extend(_check_source_layer_hygiene(repo_root, mod_name, mod))
        if isinstance(contract_sources, list):
            for src_rel in contract_sources:
                if isinstance(src_rel, str) and src_rel.strip() and not (repo_root / src_rel).exists():
                    findings.append(
                        Finding("TLA-03", "FAIL", mod_name, f"contract_sources path does not exist: `{src_rel}`")
                    )
        if isinstance(assumption_sources, list):
            for src_rel in assumption_sources:
                if isinstance(src_rel, str) and src_rel.strip() and not (repo_root / src_rel).exists():
                    findings.append(
                        Finding("TLA-03", "FAIL", mod_name, f"assumption_sources path does not exist: `{src_rel}`")
                    )

        nominal_entries = mod.get("nominal_configs", [])
        hazard_entries = mod.get("hazard_configs", [])
        if not nominal_entries:
            findings.append(Finding("TLA-01", "FAIL", mod_name, "module has no nominal_configs"))

        # TLA-02: module must have at least one hazard config
        if not hazard_entries:
            findings.append(
                Finding(
                    "TLA-02",
                    "FAIL",
                    mod_name,
                    "module has zero hazard_configs (every formally verified protocol requires >=1 counterexample regression config)",
                )
            )

        parsed_nominals: list[tuple[dict[str, Any], ParsedCfg]] = []
        for entry in nominal_entries:
            cfg_name = entry["cfg"]
            all_nominal_cfgs.append(cfg_name)
            if cfg_name in registered_cfgs:
                findings.append(Finding("TLA-01", "FAIL", cfg_name, f"duplicate cfg `{cfg_name}` in manifest.json"))
            registered_cfgs.add(cfg_name)
            cfg_path = tla_dir / cfg_name
            if not cfg_path.is_file():
                findings.append(Finding("TLA-01", "FAIL", cfg_name, "registered nominal .cfg does not exist on disk"))
                continue
            parsed_cfg = parse_cfg_text(cfg_path.read_text(encoding="utf-8", errors="replace"), cfg_name)
            parsed_nominals.append((entry, parsed_cfg))
            if parsed_tla is not None:
                findings.extend(_check_cfg_symbols(parsed_cfg, parsed_tla))
            findings.extend(_check_budget_rules(entry, parsed_cfg))

        parsed_hazards: list[tuple[dict[str, Any], ParsedCfg]] = []
        seen_fault_consts: dict[str, str] = {}
        for entry in hazard_entries:
            cfg_name = entry["cfg"]
            all_hazard_cfgs.append(cfg_name)
            if cfg_name in registered_cfgs:
                findings.append(Finding("TLA-01", "FAIL", cfg_name, f"duplicate cfg `{cfg_name}` in manifest.json"))
            registered_cfgs.add(cfg_name)
            cfg_path = tla_dir / cfg_name
            if not cfg_path.is_file():
                findings.append(Finding("TLA-01", "FAIL", cfg_name, "registered hazard .cfg does not exist on disk"))
                continue
            parsed_cfg = parse_cfg_text(cfg_path.read_text(encoding="utf-8", errors="replace"), cfg_name)
            parsed_hazards.append((entry, parsed_cfg))
            if parsed_tla is not None:
                findings.extend(_check_cfg_symbols(parsed_cfg, parsed_tla))

            # TLA-02: fault_constant must be TRUE in hazard and FALSE in all nominal configs
            fault_const = entry.get("fault_constant", "")
            expected_prop = entry.get("expected_property", "")
            if not fault_const:
                findings.append(Finding("TLA-02", "FAIL", cfg_name, "hazard entry missing fault_constant"))
            else:
                if fault_const in seen_fault_consts:
                    findings.append(
                        Finding(
                            "TLA-02",
                            "FAIL",
                            cfg_name,
                            f"hazard fault_constant `{fault_const}` duplicates `{seen_fault_consts[fault_const]}` (each hazard must toggle a distinct fault constant)",
                        )
                    )
                else:
                    seen_fault_consts[fault_const] = cfg_name
                haz_val = parsed_cfg.constants.get(fault_const)
                if haz_val != "TRUE":
                    findings.append(
                        Finding(
                            "TLA-02",
                            "FAIL",
                            cfg_name,
                            f"hazard fault_constant `{fault_const}` must be TRUE (got `{haz_val}`)",
                        )
                    )
                for _nom_entry, nom_cfg in parsed_nominals:
                    nom_val = nom_cfg.constants.get(fault_const)
                    if nom_val != "FALSE":
                        findings.append(
                            Finding(
                                "TLA-02",
                                "FAIL",
                                nom_cfg.path,
                                f"nominal config must set hazard fault_constant `{fault_const} = FALSE` (got `{nom_val}`)",
                            )
                        )
            if not expected_prop:
                findings.append(Finding("TLA-02", "FAIL", cfg_name, "hazard entry missing expected_property"))
            elif expected_prop not in parsed_cfg.invariants and expected_prop not in parsed_cfg.properties:
                findings.append(
                    Finding(
                        "TLA-02",
                        "FAIL",
                        cfg_name,
                        f"expected_property `{expected_prop}` is not listed in INVARIANTS or PROPERTIES of {cfg_name}",
                    )
                )
            else:
                prop_kind = entry.get("property_kind", "")
                if prop_kind == "Invariant" and expected_prop not in parsed_cfg.invariants:
                    findings.append(
                        Finding(
                            "TLA-02",
                            "FAIL",
                            cfg_name,
                            f"expected_property `{expected_prop}` has property_kind `Invariant` but is not in INVARIANTS",
                        )
                    )
                elif prop_kind in ("Action property", "Temporal property") and expected_prop not in parsed_cfg.properties:
                    findings.append(
                        Finding(
                            "TLA-02",
                            "FAIL",
                            cfg_name,
                            f"expected_property `{expected_prop}` has property_kind `{prop_kind}` but is not in PROPERTIES",
                        )
                    )
                if parsed_nominals and not any(
                    expected_prop in nom_cfg.invariants or expected_prop in nom_cfg.properties
                    for _nom_entry, nom_cfg in parsed_nominals
                ):
                    findings.append(
                        Finding(
                            "TLA-02",
                            "FAIL",
                            cfg_name,
                            f"hazard expected_property `{expected_prop}` is not checked in any nominal config of `{mod_name}`",
                        )
                    )

            for fix_ref in entry.get("go_fix_refs", []):
                if not (repo_root / fix_ref).exists():
                    findings.append(
                        Finding("TLA-03", "FAIL", cfg_name, f"go_fix_refs path does not exist: `{fix_ref}`")
                    )

            # TLA-13: hazard must anchor to >=1 real Go regression test function
            test_refs = entry.get("go_test_refs", [])
            if not test_refs:
                findings.append(
                    Finding(
                        "TLA-13",
                        "FAIL",
                        cfg_name,
                        "hazard entry must declare at least one `go_test_refs` entry (`path_test.go::TestFunc`) to anchor the spec hazard to a real Go regression test",
                    )
                )
            else:
                for tref in test_refs:
                    findings.extend(_check_go_test_ref(repo_root, cfg_name, tref))

        # TLA-02: each hazard config must set all sibling fault_constants to FALSE (no piggybacking).
        all_mod_faults = [f for f in seen_fault_consts]
        for haz_entry, haz_cfg in parsed_hazards:
            own_fault = haz_entry.get("fault_constant", "")
            for other_fault in all_mod_faults:
                if other_fault == own_fault:
                    continue
                if haz_cfg.constants.get(other_fault) != "FALSE":
                    findings.append(
                        Finding(
                            "TLA-02",
                            "FAIL",
                            haz_cfg.path,
                            f"hazard config must set sibling fault_constant `{other_fault} = FALSE` (got `{haz_cfg.constants.get(other_fault)}`)",
                        )
                    )

        if parsed_tla is not None:
            override = legacy_overrides.get(mod_name)
            findings.extend(
                _check_tla_semantics(
                    parsed_tla,
                    parsed_nominals,
                    bool(hazard_entries),
                    target_limits=target_limits,
                    ratchet_limits=override,
                )
            )

    # TLA-01: unregistered disk files & unknown legacy_overrides keys
    for orphan_tla in sorted(disk_tlas - registered_tlas):
        findings.append(Finding("TLA-01", "FAIL", orphan_tla, "unregistered .tla file on disk (missing from manifest.json)"))
    for orphan_cfg in sorted(disk_cfgs - registered_cfgs):
        findings.append(Finding("TLA-01", "FAIL", orphan_cfg, "unregistered .cfg file on disk (missing from manifest.json)"))
    for override_mod in sorted(set(legacy_overrides.keys()) - seen_module_names):
        findings.append(
            Finding(
                "TLA-01",
                "FAIL",
                "manifest.json",
                f"complexity_limits.legacy_overrides references unknown module `{override_mod}`",
            )
        )

    # TLA-12: exemption ledger, justification requirement & manifest ceiling
    exemption_limits = manifest.get("exemption_limits")
    exemptions = collect_exemptions(tla_dir)
    findings.extend(_check_exemptions(exemptions, exemption_limits))

    # TLA-14: forbid hardcoded `.go:<line>` references in .tla, .cfg, and README.md prose
    findings.extend(_check_no_go_line_numbers(tla_dir, check_readme=check_readme))

    # TLA-08: README parity
    if check_readme:
        readme_path = tla_dir / "README.md"
        if not readme_path.is_file():
            findings.append(Finding("TLA-08", "FAIL", "README.md", "specs/tla/README.md not found"))
        else:
            findings.extend(_check_readme_parity(readme_path.read_text(encoding="utf-8", errors="replace"), all_nominal_cfgs, all_hazard_cfgs))

    return findings


def _check_cfg_symbols(cfg: ParsedCfg, tla: ParsedTla) -> list[Finding]:
    out: list[Finding] = []
    defined_ops = set(tla.operators.keys())
    for cname in cfg.constants:
        if cname not in tla.constants:
            out.append(
                Finding("TLA-04", "FAIL", cfg.path, f"CONSTANT `{cname}` is not declared in {tla.path}")
            )
    if cfg.specification and cfg.specification not in defined_ops:
        out.append(Finding("TLA-04", "FAIL", cfg.path, f"SPECIFICATION `{cfg.specification}` not defined in {tla.path}"))
    if cfg.init and cfg.init not in defined_ops:
        out.append(Finding("TLA-04", "FAIL", cfg.path, f"INIT `{cfg.init}` not defined in {tla.path}"))
    if cfg.next_op and cfg.next_op not in defined_ops:
        out.append(Finding("TLA-04", "FAIL", cfg.path, f"NEXT `{cfg.next_op}` not defined in {tla.path}"))
    for inv in cfg.invariants:
        if inv not in defined_ops:
            out.append(Finding("TLA-04", "FAIL", cfg.path, f"INVARIANT `{inv}` not defined in {tla.path}"))
    for prop in cfg.properties:
        if prop not in defined_ops:
            out.append(Finding("TLA-04", "FAIL", cfg.path, f"PROPERTY `{prop}` not defined in {tla.path}"))
    if cfg.check_deadlock == "FALSE" and not cfg.check_deadlock_allowed:
        out.append(
            Finding(
                "TLA-04",
                "FAIL",
                f"{cfg.path}:{cfg.check_deadlock_line}",
                "CHECK_DEADLOCK FALSE requires explicit `\\* audit:allow-no-deadlock (<reason>)` justification",
            )
        )
    for pln, pkw, ptok in cfg.pruning_directives:
        if ptok not in defined_ops:
            out.append(Finding("TLA-04", "FAIL", f"{cfg.path}:{pln}", f"{pkw} `{ptok}` not defined in {tla.path}"))
        out.append(
            Finding(
                "TLA-04",
                "FAIL",
                f"{cfg.path}:{pln}",
                f"unreviewed .cfg state-space pruning directive `{pkw} {ptok}` is forbidden (model bounds explicitly inside .tla)",
            )
        )
    return out


def _check_budget_rules(entry: dict[str, Any], cfg: ParsedCfg) -> list[Finding]:
    out: list[Finding] = []
    for cname, floor in entry.get("budget_floors", {}).items():
        raw = cfg.constants.get(cname)
        val = parse_const_int(raw) if raw is not None else None
        if val is None:
            out.append(Finding("TLA-07", "FAIL", cfg.path, f"budget_floors constant `{cname}` missing or non-integer"))
        elif val < int(floor):
            out.append(
                Finding("TLA-07", "FAIL", cfg.path, f"budget floor violated: `{cname}` = {val} < floor {floor}")
            )
    for cname, floor in entry.get("set_size_floors", {}).items():
        raw = cfg.constants.get(cname)
        sz = parse_const_set_size(raw) if raw is not None else None
        if sz is None:
            out.append(Finding("TLA-07", "FAIL", cfg.path, f"set_size_floors constant `{cname}` missing or not a set"))
        elif sz < int(floor):
            out.append(
                Finding("TLA-07", "FAIL", cfg.path, f"set size floor violated: |{cname}| = {sz} < floor {floor}")
            )
    for cname, want in entry.get("expected_constants", {}).items():
        actual = cfg.constants.get(cname)
        if actual != str(want):
            out.append(
                Finding(
                    "TLA-07",
                    "FAIL",
                    cfg.path,
                    f"expected_constants mismatch: `{cname}` = `{actual}`, expected `{want}`",
                )
            )
    for rel in entry.get("relations", []):
        ok, detail = eval_relation(rel, cfg)
        if not ok:
            out.append(Finding("TLA-07", "FAIL", cfg.path, f"budget relation violated `{rel}` ({detail})"))
    return out


def parse_complexity_limits(manifest: dict[str, Any]) -> tuple[dict[str, int], dict[str, dict[str, int]]]:
    """Parse (target_limits, legacy_overrides) from manifest.json complexity_limits."""
    raw = manifest.get("complexity_limits", {})
    if not isinstance(raw, dict):
        return dict(DEFAULT_TARGET_LIMITS), {}
    if "target" in raw and isinstance(raw["target"], dict):
        t_raw = raw["target"]
    else:
        t_raw = raw
    target = {
        "max_lines": int(t_raw.get("max_lines", DEFAULT_TARGET_LIMITS["max_lines"])),
        "max_vars": int(t_raw.get("max_vars", DEFAULT_TARGET_LIMITS["max_vars"])),
        "max_actions": int(t_raw.get("max_actions", DEFAULT_TARGET_LIMITS["max_actions"])),
    }
    overrides: dict[str, dict[str, int]] = {}
    raw_ov = raw.get("legacy_overrides", {})
    if isinstance(raw_ov, dict):
        for mname, ov in raw_ov.items():
            if isinstance(ov, dict):
                overrides[mname] = {
                    "max_lines": int(ov.get("max_lines", target["max_lines"])),
                    "max_vars": int(ov.get("max_vars", target["max_vars"])),
                    "max_actions": int(ov.get("max_actions", target["max_actions"])),
                }
    return target, overrides


def _has_typeok01_exemption(tla: ParsedTla, lines: set[int]) -> bool:
    for ln in lines:
        for check_ln in (ln, ln - 1):
            if _comment_has_exemption(tla.comment_lines.get(check_ln, ""), "audit:allow-typeok-01"):
                return True
    return False


def _slice_bracket_lines(tla: ParsedTla, start_ln: int, start_col: int, max_ln: int) -> list[tuple[int, str]]:
    """Return `(line_no, text)` fragments inside the balanced `[...]` starting at `(start_ln, start_col)`."""
    parts: list[tuple[int, str]] = []
    depth = 0
    for ln in range(start_ln, max_ln + 1):
        code = tla.code_lines.get(ln, "")
        begin = start_col if ln == start_ln else 0
        end = len(code)
        for i in range(begin, len(code)):
            ch = code[i]
            if ch == "[":
                depth += 1
            elif ch == "]":
                depth -= 1
                if depth == 0:
                    end = i + 1
                    break
        parts.append((ln, code[begin:end]))
        if depth == 0:
            break
    return parts


def _is_record_set_fragments(parts: list[tuple[int, str]]) -> bool:
    joined = " ".join(text for _, text in parts).strip()
    if not joined.startswith("["):
        return False
    return bool(re.search(r"^\[\s*[A-Za-z][A-Za-z0-9_]*\s*:(?!:|=)", joined))


def _scan_record_fragments_01(
    tla: ParsedTla,
    parts: list[tuple[int, str]],
    root_var: str,
    prefix: tuple[str, ...],
    typeok_ln: int,
    visited: set[str],
    out: list[tuple[int, str, str, tuple[str, ...], set[int]]],
) -> None:
    """Collect `(field_ln, qualified, root_var, field_path, exempt_lns)` for `0..1` fields in a record set."""
    for ln, frag in parts:
        cleaned = STRING_LIT_RE.sub('""', frag)
        for m in RECORD_FIELD_01_RE.finditer(cleaned):
            field = m.group(1)
            path = prefix + (field,)
            qualified = f"{root_var}.{'.'.join(path)}"
            out.append((ln, qualified, root_var, path, {ln, typeok_ln}))
        for m in RECORD_FIELD_OP_RE.finditer(cleaned):
            field, ref_op = m.group(1), m.group(2)
            if ref_op not in tla.operators or ref_op in visited:
                continue
            r_start, r_end, _ = tla.operators[ref_op]
            op_code = tla.code_lines.get(r_start, "")
            eq_idx = op_code.find("==")
            rhs = op_code[eq_idx + 2 :] if eq_idx >= 0 else op_code
            br_idx = rhs.find("[")
            if br_idx < 0:
                continue
            col = (eq_idx + 2 + br_idx) if eq_idx >= 0 else br_idx
            sub_parts = _slice_bracket_lines(tla, r_start, col, r_end)
            if _is_record_set_fragments(sub_parts):
                _scan_record_fragments_01(
                    tla, sub_parts, root_var, prefix + (field,), typeok_ln, visited | {ref_op}, out
                )


def _find_op_record_parts(tla: ParsedTla, ref_op: str) -> list[tuple[int, str]] | None:
    if ref_op not in tla.operators or ref_op == "TypeOK":
        return None
    r_start, r_end, _ = tla.operators[ref_op]
    for sln in range(r_start, r_end + 1):
        op_code = tla.code_lines.get(sln, "")
        if sln == r_start:
            eq_idx = op_code.find("==")
            offset = eq_idx + 2 if eq_idx >= 0 else 0
            rhs = op_code[offset:]
        else:
            offset = 0
            rhs = op_code
        stripped = rhs.lstrip()
        if not stripped:
            continue
        if stripped.startswith("["):
            col = offset + (len(rhs) - len(stripped))
            parts = _slice_bracket_lines(tla, sln, col, r_end)
            return parts if _is_record_set_fragments(parts) else None
        return None
    return None


def _check_tla06_counter_shadowing(
    tla: ParsedTla,
    nominals: list[tuple[dict[str, Any], ParsedCfg]],
) -> list[Finding]:
    """TLA-06: Flag 0..1 TypeOK bounds (flat, inline, or record-domain) shadowing `<= 1` / `< 2` invariants."""
    if "TypeOK" not in tla.operators:
        return []
    inv_names: set[str] = set()
    for _entry, nom_cfg in nominals:
        inv_names.update(nom_cfg.invariants)
    inv_names.discard("TypeOK")
    inv_bodies = "\n".join(tla.operators[name][2] for name in inv_names if name in tla.operators)

    out: list[Finding] = []
    seen: set[tuple[int, str]] = set()
    t_start, t_end, _ = tla.operators["TypeOK"]

    def emit(ln: int, label: str, exempt_lns: set[int]) -> None:
        key = (ln, label)
        if key in seen or _has_typeok01_exemption(tla, exempt_lns):
            return
        seen.add(key)
        out.append(
            Finding(
                "TLA-06",
                "FAIL",
                f"{tla.path}:{ln}",
                f"TypeOK bounds counter `{label}` to `0..1`, shadowing a `<= 1` safety invariant (widen to `0..2` or justify with `\\* audit:allow-typeok-01`)",
            )
        )

    rec_candidates: list[tuple[int, str, str, tuple[str, ...], set[int]]] = []
    for ln in range(t_start, t_end + 1):
        code = tla.code_lines.get(ln, "")
        # 1. Direct `var \in 0..1`, `var \in [Dom -> 0..1]`, and `var[k].field \in 0..1`
        for m in TYPEOK_01_RE.finditer(code):
            raw_prefix, leaf = m.group(1), m.group(2)
            if raw_prefix:
                root_var = re.sub(r"\s*\[[^\[\]]*\]", "", raw_prefix).strip()
                qualified = f"{root_var}.{leaf}"
                access_re = rf"\b{re.escape(root_var)}\b(?:\s*\[[^\]]*\])*\.{re.escape(leaf)}(?:\s*\[[^\]]*\])*"
                if re.search(rf"{access_re}\s*(?:<=\s*1|<\s*2)\b", inv_bodies):
                    emit(ln, qualified, {ln})
                    continue
                if COUNTER_NAME_RE.search(leaf) or COUNTER_NAME_RE.search(qualified):
                    if re.search(rf"\b{re.escape(leaf)}\b[^\n;]*(?:<=\s*1|<\s*2)\b", inv_bodies):
                        emit(ln, leaf, {ln})
            else:
                if not COUNTER_NAME_RE.search(leaf):
                    continue
                if re.search(rf"\b{re.escape(leaf)}\b[^\n;]*(?:<=\s*1|<\s*2)\b", inv_bodies):
                    emit(ln, leaf, {ln})

        # 2. Out-of-line record-set domain operators: `var \in DomainOp` or `var \in [Dom -> DomainOp]`
        for m in TYPEOK_BIND_OP_RE.finditer(code):
            root_var, ref_op = m.group(1), m.group(2)
            parts = _find_op_record_parts(tla, ref_op)
            if parts:
                _scan_record_fragments_01(tla, parts, root_var, (), ln, {ref_op}, rec_candidates)

        # 3. Inline record-set domains inside TypeOK: `var \in [field : 0..1, ...]`
        for m in TYPEOK_BIND_INLINE_REC_RE.finditer(code):
            root_var = m.group(1)
            br_col = m.end() - 1
            parts = _slice_bracket_lines(tla, ln, br_col, t_end)
            if _is_record_set_fragments(parts):
                _scan_record_fragments_01(tla, parts, root_var, (), ln, set(), rec_candidates)

    for field_ln, qualified, root_var, path, exempt_lns in rec_candidates:
        access_re = rf"\b{re.escape(root_var)}\b(?:\s*\[[^\]]*\])*" + "".join(
            rf"\.{re.escape(seg)}(?:\s*\[[^\]]*\])*" for seg in path
        )
        shadowed = bool(re.search(rf"{access_re}\s*(?:<=\s*1|<\s*2)\b", inv_bodies))
        if not shadowed and COUNTER_NAME_RE.search(qualified) and re.search(rf"\b{re.escape(root_var)}\b", inv_bodies):
            leaf = path[-1]
            shadowed = bool(re.search(rf"\.{re.escape(leaf)}(?:\s*\[[^\]]*\])*\s*(?:<=\s*1|<\s*2)\b", inv_bodies))
        if shadowed:
            emit(field_ln, qualified, exempt_lns)

    # 4. Flag `0..MaxFoo` / `0..FooCap` (without `+ 1`) flat, inline-record, and out-of-line record bounds
    # shadowing `<= MaxFoo` safety invariants.
    max_candidates: list[tuple[int, str, str, str, set[int]]] = []
    for ln in range(t_start, t_end + 1):
        code = tla.code_lines.get(ln, "")
        for m in TYPEOK_MAX_RE.finditer(code):
            raw_prefix, leaf, bound = m.group(1), m.group(2), m.group(3)
            if raw_prefix:
                root_var = re.sub(r"\s*\[[^\[\]]*\]", "", raw_prefix).strip()
                qualified = f"{root_var}.{leaf}"
                access_re = rf"\b{re.escape(root_var)}\b(?:\s*\[[^\]]*\])*\.{re.escape(leaf)}(?:\s*\[[^\]]*\])*"
            else:
                qualified = leaf
                access_re = rf"\b{re.escape(leaf)}\b(?:\s*\[[^\]]*\])*"
            max_candidates.append((ln, qualified, access_re, bound, {ln}))
        for m in TYPEOK_BIND_OP_RE.finditer(code):
            root_var, ref_op = m.group(1), m.group(2)
            parts = _find_op_record_parts(tla, ref_op)
            if parts:
                for pln, frag in parts:
                    for fm in RECORD_FIELD_MAX_RE.finditer(STRING_LIT_RE.sub('""', frag)):
                        fld, bound = fm.group(1), fm.group(2)
                        access_re = rf"\b{re.escape(root_var)}\b(?:\s*\[[^\]]*\])*\.{re.escape(fld)}(?:\s*\[[^\]]*\])*"
                        max_candidates.append((pln, f"{root_var}.{fld}", access_re, bound, {pln, ln}))
        for m in TYPEOK_BIND_INLINE_REC_RE.finditer(code):
            root_var = m.group(1)
            parts = _slice_bracket_lines(tla, ln, m.end() - 1, t_end)
            if _is_record_set_fragments(parts):
                for pln, frag in parts:
                    for fm in RECORD_FIELD_MAX_RE.finditer(STRING_LIT_RE.sub('""', frag)):
                        fld, bound = fm.group(1), fm.group(2)
                        access_re = rf"\b{re.escape(root_var)}\b(?:\s*\[[^\]]*\])*\.{re.escape(fld)}(?:\s*\[[^\]]*\])*"
                        max_candidates.append((pln, f"{root_var}.{fld}", access_re, bound, {pln, ln}))
    seen_max: set[tuple[int, str, str]] = set()
    for field_ln, qualified, access_re, bound, exempt_lns in max_candidates:
        key = (field_ln, qualified, bound)
        if key in seen_max:
            continue
        seen_max.add(key)
        if re.search(rf"{access_re}\s*<=\s*{re.escape(bound)}\b", inv_bodies) and not _has_typeok01_exemption(tla, exempt_lns):
            out.append(
                Finding(
                    "TLA-06",
                    "FAIL",
                    f"{tla.path}:{field_ln}",
                    f"TypeOK bounds counter `{qualified}` to `0..{bound}`, shadowing a `<= {bound}` safety invariant (widen to `0..({bound} + 1)`)",
                )
            )
    return out


def _check_tla_semantics(
    tla: ParsedTla,
    nominals: list[tuple[dict[str, Any], ParsedCfg]],
    has_hazards: bool,
    target_limits: dict[str, int],
    ratchet_limits: dict[str, int] | None = None,
) -> list[Finding]:
    out: list[Finding] = []

    # TLA-05: no strong fairness SF_*
    for ln, code in tla.code_lines.items():
        if SF_RE.search(code):
            comment = tla.comment_lines.get(ln, "")
            prev_comment = tla.comment_lines.get(ln - 1, "")
            if not _comment_has_exemption(comment, "audit:allow-sf") and not _comment_has_exemption(
                prev_comment, "audit:allow-sf"
            ):
                out.append(
                    Finding(
                        "TLA-05",
                        "FAIL",
                        f"{tla.path}:{ln}",
                        "unexempted strong fairness `SF_*` found (use pure WF_vars or justify with `\\* audit:allow-sf (<reason>)`)",
                    )
                )

    # TLA-06: TypeOK 0..1 counter shadowing (flat, inline, and record-domain operators)
    out.extend(_check_tla06_counter_shadowing(tla, nominals))

    # TLA-09: cov:* tag hygiene
    for ln, msg in tla.cov_tag_errors:
        out.append(Finding("TLA-09", "FAIL", f"{tla.path}:{ln}", msg))
    if tla.has_hazard_only_tag and not has_hazards:
        out.append(
            Finding(
                "TLA-09",
                "FAIL",
                tla.path,
                "`cov:hazard-only` tag used in a module with no registered hazard_configs",
            )
        )

    # TLA-10: complexity budget (WARN-only signal to avoid Goodhart incentives to merge lock windows)
    effective = ratchet_limits if ratchet_limits is not None else target_limits
    kind_label = "legacy ratchet baseline" if ratchet_limits is not None else "new-spec target"
    metrics = (
        ("max_lines", tla.line_count, "lines"),
        ("max_vars", len(tla.variables), "VARIABLES"),
        ("max_actions", tla.next_action_count, "Next actions"),
    )
    for key, actual, unit in metrics:
        ceiling = effective[key]
        if actual > ceiling:
            target_val = target_limits[key]
            extra = f", target {target_val}" if ratchet_limits is not None else ""
            out.append(
                Finding(
                    "TLA-10",
                    "WARN",
                    tla.path,
                    f"spec has {actual} {unit} > {kind_label} {ceiling}{extra} (abstract or split into layered contracts instead of merging real lock windows or stripping comments)",
                )
            )
    return out


def _is_forbidden_explicit_source(rel_path: str) -> bool:
    return rel_path.endswith("_test.go") or rel_path.endswith(".md")


def _paths_overlap(a: str, b: str) -> bool:
    na = a.rstrip("/")
    nb = b.rstrip("/")
    return na == nb or na.startswith(nb + "/") or nb.startswith(na + "/")


def _check_source_layer_hygiene(repo_root: Path, mod_name: str, mod: dict[str, Any]) -> list[Finding]:
    """TLA-15 (and delegated_to_go refs in TLA-03): validate layered sources and refinement metadata."""
    out: list[Finding] = []
    contract = mod.get("contract_sources")
    assumption = mod.get("assumption_sources")
    if not isinstance(contract, list) or not contract:
        out.append(Finding("TLA-15", "FAIL", mod_name, "module must declare a non-empty `contract_sources` list"))
        contract = []
    if assumption is None:
        out.append(Finding("TLA-15", "FAIL", mod_name, "module must declare `assumption_sources` (may be empty `[]`)"))
        assumption = []
    elif not isinstance(assumption, list):
        out.append(Finding("TLA-15", "FAIL", mod_name, "`assumption_sources` must be a list"))
        assumption = []

    norm_lists: dict[str, list[str]] = {}
    for field_name, entries in (("contract_sources", contract), ("assumption_sources", assumption)):
        seen: list[str] = []
        for raw in entries:
            if not isinstance(raw, str) or not raw.strip():
                out.append(Finding("TLA-15", "FAIL", mod_name, f"{field_name} contains empty or non-string entry"))
                continue
            norm = normalize_rel_path(raw).rstrip("/")
            if _is_forbidden_explicit_source(norm):
                out.append(
                    Finding(
                        "TLA-15",
                        "FAIL",
                        mod_name,
                        f"{field_name} must not explicitly list test or markdown file `{norm}`",
                    )
                )
            for prev in seen:
                if _paths_overlap(norm, prev):
                    out.append(
                        Finding(
                            "TLA-15",
                            "FAIL",
                            mod_name,
                            f"{field_name} contains duplicate or overlapping paths `{prev}` and `{norm}`",
                        )
                    )
            seen.append(norm)
        norm_lists[field_name] = seen

    for c_path in norm_lists.get("contract_sources", []):
        for a_path in norm_lists.get("assumption_sources", []):
            if _paths_overlap(c_path, a_path):
                out.append(
                    Finding(
                        "TLA-15",
                        "FAIL",
                        mod_name,
                        f"contract_sources `{c_path}` overlaps with assumption_sources `{a_path}`",
                    )
                )

    rc = mod.get("refinement_contract")
    if not isinstance(rc, dict):
        out.append(Finding("TLA-15", "FAIL", mod_name, "module must declare `refinement_contract` object"))
    else:
        summary = rc.get("abstract_summary")
        if not isinstance(summary, str) or not summary.strip():
            out.append(Finding("TLA-15", "FAIL", mod_name, "`refinement_contract.abstract_summary` must be a non-empty string"))
        for list_key in ("protocol_seams", "out_of_scope"):
            val = rc.get(list_key)
            if not isinstance(val, list) or not val or not all(isinstance(x, str) and x.strip() for x in val):
                out.append(
                    Finding("TLA-15", "FAIL", mod_name, f"`refinement_contract.{list_key}` must be a non-empty list of strings")
                )

    delegated = mod.get("delegated_to_go")
    if not isinstance(delegated, list) or not delegated:
        out.append(Finding("TLA-15", "FAIL", mod_name, "module must declare a non-empty `delegated_to_go` list"))
    else:
        for idx, item in enumerate(delegated):
            loc = f"{mod_name}.delegated_to_go[{idx}]"
            if not isinstance(item, dict):
                out.append(Finding("TLA-15", "FAIL", loc, "entry must be an object"))
                continue
            desc = item.get("item")
            if not isinstance(desc, str) or not desc.strip():
                out.append(Finding("TLA-15", "FAIL", loc, "entry requires non-empty `item` string"))
            layer = item.get("owner_layer")
            if layer not in DELEGATED_OWNER_LAYERS:
                out.append(
                    Finding(
                        "TLA-15",
                        "FAIL",
                        loc,
                        f"invalid `owner_layer` `{layer}` (expected one of {', '.join(DELEGATED_OWNER_LAYERS)})",
                    )
                )
            refs = item.get("refs", [])
            if not isinstance(refs, list) or not all(isinstance(r, str) and r.strip() for r in refs):
                out.append(Finding("TLA-15", "FAIL", loc, "`refs` must be a list of non-empty strings"))
            else:
                for ref in refs:
                    if not (repo_root / ref).exists():
                        out.append(Finding("TLA-03", "FAIL", loc, f"delegated_to_go ref does not exist: `{ref}`"))
    return out


def _check_no_go_line_numbers(tla_dir: Path, check_readme: bool = True) -> list[Finding]:
    """TLA-14: Reject hardcoded `.go:<line>` references in .tla, .cfg, and README.md prose."""
    out: list[Finding] = []
    targets = sorted(list(tla_dir.glob("*.tla")) + list(tla_dir.glob("*.cfg")), key=lambda p: p.name)
    for path in targets:
        for ln, raw in enumerate(path.read_text(encoding="utf-8", errors="replace").splitlines(), start=1):
            for m in GO_LINE_REF_RE.finditer(raw):
                out.append(
                    Finding(
                        "TLA-14",
                        "FAIL",
                        f"{path.name}:{ln}",
                        f"hardcoded Go line reference `{m.group(0)}` found; cite `file.go (Symbol)` or a contract concept instead",
                    )
                )
    if check_readme:
        readme_path = tla_dir / "README.md"
        if readme_path.is_file():
            in_fence = False
            for ln, raw in enumerate(readme_path.read_text(encoding="utf-8", errors="replace").splitlines(), start=1):
                if raw.lstrip().startswith("```"):
                    in_fence = not in_fence
                    continue
                if in_fence:
                    continue
                prose = re.sub(r"`[^`]*`", " ", raw)
                for m in GO_LINE_REF_RE.finditer(prose):
                    out.append(
                        Finding(
                            "TLA-14",
                            "FAIL",
                            f"README.md:{ln}",
                            f"hardcoded Go line reference `{m.group(0)}` found; cite `file.go (Symbol)` or a contract concept instead",
                        )
                    )
    return out


def collect_exemptions(tla_dir: Path) -> list[Exemption]:
    """Collect all active `audit:allow-*` and `cov:defensive-unreachable` exemptions across .tla/.cfg."""
    out: list[Exemption] = []
    files = sorted(list(tla_dir.glob("*.tla")) + list(tla_dir.glob("*.cfg")), key=lambda p: p.name)
    for path in files:
        block_depth = 0
        for ln, raw in enumerate(path.read_text(encoding="utf-8", errors="replace").splitlines(), start=1):
            _code, comment, block_depth = scan_tla_line(raw, block_depth)
            if not comment:
                continue
            for kind, reason in _iter_exemption_tags(comment):
                out.append(Exemption(kind=kind, location=f"{path.name}:{ln}", reason=reason))
    return out


def _check_exemptions(
    exemptions: list[Exemption],
    exemption_limits: dict[str, Any] | None,
) -> list[Finding]:
    out: list[Finding] = []
    counts: dict[str, int] = collections.Counter()
    for ex in exemptions:
        counts[ex.kind] += 1
        if len(ex.reason.replace(" ", "")) < 3:
            out.append(
                Finding(
                    "TLA-12",
                    "FAIL",
                    ex.location,
                    f"exemption `{ex.kind}` requires a non-empty parenthetical justification `(<reason>)`",
                )
            )
    if exemption_limits is None or not isinstance(exemption_limits, dict):
        out.append(
            Finding(
                "TLA-12",
                "FAIL",
                "manifest.json",
                "manifest.json must explicitly declare `exemption_limits` object (omission cannot disable ceilings)",
            )
        )
        return out
    for unknown in sorted(set(exemption_limits.keys()) - set(EXEMPTION_KINDS)):
        out.append(
            Finding(
                "TLA-12",
                "FAIL",
                "manifest.json",
                f"unknown key `{unknown}` in `exemption_limits`",
            )
        )
    for kind in EXEMPTION_KINDS:
        limit = int(exemption_limits.get(kind, 0))
        actual = counts.get(kind, 0)
        if actual > limit:
            out.append(
                Finding(
                    "TLA-12",
                    "FAIL",
                    "manifest.json",
                    f"exemption `{kind}` count ({actual}) exceeds manifest exemption_limits ({limit}); justify and register explicitly in manifest.json",
                )
            )
    return out


def _check_go_test_ref(repo_root: Path, cfg_name: str, tref: str) -> list[Finding]:
    if "::" not in tref:
        return [
            Finding(
                "TLA-13",
                "FAIL",
                cfg_name,
                f"go_test_refs entry `{tref}` must use `path/to/file_test.go::TestFuncName` format",
            )
        ]
    rel_file, func_name = tref.split("::", 1)
    rel_file = rel_file.strip()
    func_name = func_name.strip()
    if not rel_file.endswith("_test.go") or not re.fullmatch(r"Test[A-Za-z0-9_]+", func_name):
        return [
            Finding(
                "TLA-13",
                "FAIL",
                cfg_name,
                f"go_test_refs entry `{tref}` must reference a `*_test.go` file and a `Test*` function",
            )
        ]
    target = repo_root / rel_file
    if not target.is_file():
        return [Finding("TLA-13", "FAIL", cfg_name, f"go_test_refs file does not exist: `{rel_file}`")]
    content = target.read_text(encoding="utf-8", errors="replace")
    if not re.search(rf"(?m)^func\s+{re.escape(func_name)}\s*\(", content):
        return [
            Finding(
                "TLA-13",
                "FAIL",
                cfg_name,
                f"go_test_refs function `{func_name}` not found in `{rel_file}`",
            )
        ]
    return []


def _check_readme_parity(
    readme_text: str,
    nominal_cfgs: list[str],
    hazard_cfgs: list[str],
) -> list[Finding]:
    out: list[Finding] = []
    for cfg in nominal_cfgs:
        if cfg not in readme_text:
            out.append(Finding("TLA-08", "FAIL", "README.md", f"nominal config `{cfg}` is not documented in specs/tla/README.md"))
    for cfg in hazard_cfgs:
        if cfg not in readme_text:
            out.append(Finding("TLA-08", "FAIL", "README.md", f"hazard config `{cfg}` is not documented in specs/tla/README.md"))

    nom_count = len(nominal_cfgs)
    haz_count = len(hazard_cfgs)
    m_nom = re.search(r"当前实现验证配置（(\d+)\s*份）", readme_text)
    if m_nom and int(m_nom.group(1)) != nom_count:
        out.append(
            Finding(
                "TLA-08",
                "FAIL",
                "README.md",
                f"README nominal count ({m_nom.group(1)}) != manifest.json ({nom_count})",
            )
        )
    m_haz = re.search(r"历史缺陷反例回归配置（(\d+)\s*份）", readme_text)
    if m_haz and int(m_haz.group(1)) != haz_count:
        out.append(
            Finding(
                "TLA-08",
                "FAIL",
                "README.md",
                f"README hazard count ({m_haz.group(1)}) != manifest.json ({haz_count})",
            )
        )
    m_sec3 = re.search(r"历史缺陷/竞态反例回归配置（(\d+)\s*项", readme_text)
    if m_sec3 and int(m_sec3.group(1)) != haz_count:
        out.append(
            Finding(
                "TLA-08",
                "FAIL",
                "README.md",
                f"README section 3 hazard count ({m_sec3.group(1)}) != manifest.json ({haz_count})",
            )
        )
    return out


def _matches_source_entry(changed_file: str, entry: str) -> bool:
    """Match a changed path against a file or directory source entry.

    Directory matches automatically ignore `*_test.go` and `*.md` (but NOT `doc.go`,
    since several packages define core protocol types/helpers in `doc.go`).
    """
    src_norm = normalize_rel_path(entry).rstrip("/")
    if not src_norm:
        return False
    if changed_file == src_norm:
        return True
    if changed_file.startswith(src_norm + "/"):
        return not _is_forbidden_explicit_source(changed_file)
    return False


def classify_changed_files(
    changed_files: list[str],
    manifest: dict[str, Any],
) -> dict[str, dict[str, list[str]]]:
    """Map changed repo-relative paths to impacted module -> {tier: [files]}."""
    impacted: dict[str, dict[str, set[str]]] = collections.defaultdict(lambda: collections.defaultdict(set))
    norm_files = [normalize_rel_path(f) for f in changed_files if f.strip()]
    all_mod_names = [m["name"] for m in manifest.get("modules", [])]

    for f in norm_files:
        if f in FORMAL_TOOLING_FILES:
            for mname in all_mod_names:
                impacted[mname]["tooling"].add(f)
            continue
        if f.startswith("specs/tla/") and f.endswith(".md"):
            continue
        for mod in manifest.get("modules", []):
            mname = mod["name"]
            tla_files = {f"specs/tla/{mod['spec']}"}
            for e in mod.get("nominal_configs", []):
                tla_files.add(f"specs/tla/{e['cfg']}")
            for e in mod.get("hazard_configs", []):
                tla_files.add(f"specs/tla/{e['cfg']}")
            if f in tla_files:
                impacted[mname]["spec"].add(f)
                continue
            matched_contract = any(_matches_source_entry(f, src) for src in mod.get("contract_sources", []))
            if matched_contract:
                impacted[mname]["contract"].add(f)
                continue
            matched_assumption = any(_matches_source_entry(f, src) for src in mod.get("assumption_sources", []))
            if matched_assumption:
                impacted[mname]["assumption"].add(f)

    result: dict[str, dict[str, list[str]]] = {}
    for mname, tier_map in impacted.items():
        ordered = {
            tier: sorted(files)
            for tier, files in sorted(tier_map.items(), key=lambda kv: TIER_ORDER.get(kv[0], 99))
            if files
        }
        if ordered:
            result[mname] = ordered
    return result


def match_changed_files_to_modules(
    changed_files: list[str],
    manifest: dict[str, Any],
) -> dict[str, list[str]]:
    """Map changed repo-relative paths to impacted TLA+ module names -> triggering files."""
    tiered = classify_changed_files(changed_files, manifest)
    out: dict[str, list[str]] = {}
    for mname, tier_map in tiered.items():
        all_files: set[str] = set()
        for files in tier_map.values():
            all_files.update(files)
        out[mname] = sorted(all_files)
    return out


def compute_tlc_modules(
    changed_files: list[str],
    manifest: dict[str, Any],
) -> tuple[bool, list[str]]:
    """Return (run_tlc, modules). Empty modules with run_tlc=True means ALL modules."""
    tiered = classify_changed_files(changed_files, manifest)
    spec_mods: set[str] = set()
    for mname, tier_map in tiered.items():
        if "tooling" in tier_map:
            return True, []
        if "spec" in tier_map:
            spec_mods.add(mname)
    # Also conservatively trigger full TLC if an unregistered non-markdown file under specs/tla/ changed.
    for raw in changed_files:
        f = normalize_rel_path(raw)
        if f.startswith("specs/tla/") and not f.endswith(".md") and f not in FORMAL_TOOLING_FILES:
            if not any(f in tm.get("spec", []) for tm in tiered.values()):
                return True, []
    if spec_mods:
        return True, sorted(spec_mods)
    return False, []


def collect_complexity_summary(tla_dir: Path, manifest: dict[str, Any]) -> dict[str, dict[str, Any]]:
    """Return per-module complexity metrics alongside ratchet baseline and new-spec target."""
    target, overrides = parse_complexity_limits(manifest)
    summary: dict[str, dict[str, Any]] = {}
    for mod in manifest.get("modules", []):
        mname = mod["name"]
        spec_path = tla_dir / mod["spec"]
        if not spec_path.is_file():
            continue
        parsed = parse_tla_text(spec_path.read_text(encoding="utf-8", errors="replace"), mod["spec"])
        actual = {
            "lines": parsed.line_count,
            "vars": len(parsed.variables),
            "actions": parsed.next_action_count,
        }
        ov = overrides.get(mname)
        can_tighten = False
        if ov is not None:
            can_tighten = (
                actual["lines"] < ov["max_lines"]
                or actual["vars"] < ov["max_vars"]
                or actual["actions"] < ov["max_actions"]
            )
        summary[mname] = {
            "actual": actual,
            "ratchet": ov,
            "target": target,
            "can_tighten": can_tighten,
        }
    return summary


def _manifest_budget_changed_for_cfg(
    repo_root: Path, diff_base: str, manifest: dict[str, Any], mod_name: str, cfg_name: str, manifest_changed: bool
) -> bool:
    if not manifest_changed:
        return False
    proc = subprocess.run(
        ["git", "show", f"{diff_base}:specs/tla/manifest.json"],
        cwd=str(repo_root),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        return True
    try:
        old_manifest = json.loads(proc.stdout)
    except json.JSONDecodeError:
        return True
    def _find_entry(m: dict[str, Any]) -> dict[str, Any] | None:
        for mod in m.get("modules", []):
            if mod.get("name") == mod_name:
                for entry in mod.get("nominal_configs", []):
                    if entry.get("cfg") == cfg_name:
                        return entry
        return None
    old_e = _find_entry(old_manifest)
    new_e = _find_entry(manifest)
    if old_e is None or new_e is None:
        return True
    keys = ("budget_floors", "set_size_floors", "budget_notes")
    return any(old_e.get(k) != new_e.get(k) for k in keys)


def check_cfg_budget_shrink(
    repo_root: Path,
    diff_base: str,
    manifest: dict[str, Any],
    changed_files: list[str],
    tla_dir: Path | None = None,
) -> list[Finding]:
    """TLA-11: Flag any decrease in nominal .cfg integer constants or set sizes vs diff_base."""
    if tla_dir is None:
        tla_dir = repo_root / "specs" / "tla"
    norm_set = {normalize_rel_path(f) for f in changed_files}
    findings: list[Finding] = []
    manifest_changed = "specs/tla/manifest.json" in norm_set

    for mod in manifest.get("modules", []):
        for entry in mod.get("nominal_configs", []):
            cfg_rel = f"specs/tla/{entry['cfg']}"
            if cfg_rel not in norm_set:
                continue
            proc = subprocess.run(
                ["git", "show", f"{diff_base}:{cfg_rel}"],
                cwd=str(repo_root),
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                check=False,
            )
            if proc.returncode != 0:
                # Newly added cfg in this branch; budget floors in TLA-07 cover it.
                continue
            old_cfg = parse_cfg_text(proc.stdout, f"{diff_base}:{cfg_rel}")
            new_path = tla_dir / entry["cfg"]
            if not new_path.is_file():
                continue
            new_cfg = parse_cfg_text(new_path.read_text(encoding="utf-8", errors="replace"), cfg_rel)
            entry_budget_updated = _manifest_budget_changed_for_cfg(
                repo_root, diff_base, manifest, mod.get("name", ""), entry["cfg"], manifest_changed
            )
            for cname, old_raw in old_cfg.constants.items():
                if cname not in new_cfg.constants:
                    continue
                new_raw = new_cfg.constants[cname]
                old_i, new_i = parse_const_int(old_raw), parse_const_int(new_raw)
                if old_i is not None and new_i is not None and new_i < old_i:
                    if not entry_budget_updated:
                        findings.append(
                            Finding(
                                "TLA-11",
                                "FAIL",
                                cfg_rel,
                                f"nominal budget constant `{cname}` shrank ({old_i} -> {new_i} vs {diff_base}) without updating specs/tla/manifest.json budget_floors/budget_notes",
                            )
                        )
                old_s, new_s = parse_const_set_size(old_raw), parse_const_set_size(new_raw)
                if old_s is not None and new_s is not None and new_s < old_s:
                    if not entry_budget_updated:
                        findings.append(
                            Finding(
                                "TLA-11",
                                "FAIL",
                                cfg_rel,
                                f"nominal budget set `{cname}` shrank (|{old_s}| -> |{new_s}| vs {diff_base}) without updating specs/tla/manifest.json set_size_floors/budget_notes",
                            )
                        )
    return findings


def git_changed_files(repo_root: Path, diff_base: str) -> list[str]:
    files: set[str] = set()
    for cmd in (
        ["git", "diff", "--name-only", f"{diff_base}...HEAD"],
        ["git", "diff", "--name-only"],
        ["git", "diff", "--name-only", "--cached"],
        ["git", "ls-files", "--others", "--exclude-standard"],
    ):
        proc = subprocess.run(
            cmd,
            cwd=str(repo_root),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            check=False,
        )
        if proc.returncode != 0:
            raise RuntimeError(f"git command failed ({' '.join(cmd)}): {proc.stderr.strip()}")
        for ln in proc.stdout.splitlines():
            if ln.strip():
                    files.add(normalize_rel_path(ln))
    return sorted(files)


def print_check_lists(manifest: dict[str, Any], only_modules: list[str] | None = None) -> int:
    want = set(only_modules or [])
    known = {m["name"] for m in manifest.get("modules", [])}
    unknown = sorted(want - known)
    if unknown:
        print(f"ERROR: unknown --module value(s): {', '.join(unknown)}", file=sys.stderr)
        return 2
    for mod in manifest.get("modules", []):
        if want and mod["name"] not in want:
            continue
        spec = mod["spec"]
        for entry in mod.get("nominal_configs", []):
            print(f"NOMINAL\t{spec}\t{entry['cfg']}")
        for entry in mod.get("hazard_configs", []):
            print(
                f"HAZARD\t{spec}\t{entry['cfg']}\t{entry['expected_property']}\t{entry.get('property_kind', '')}"
            )
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Audit XOps v2 TLA+ specs, manifest, and diff preflight.")
    parser.add_argument("--repo-root", default=None, help="Repository root directory (defaults to auto-detect).")
    parser.add_argument("--tla-dir", default=None, help="Path to specs/tla directory.")
    parser.add_argument("--manifest", default=None, help="Path to manifest.json.")
    parser.add_argument("--no-readme", action="store_true", help="Skip README.md parity check.")
    parser.add_argument(
        "--print-check-lists",
        action="store_true",
        help="Emit tab-separated NOMINAL/HAZARD config lists for check.sh and exit.",
    )
    parser.add_argument(
        "--module",
        action="append",
        default=[],
        help="Filter --print-check-lists output to specific module name(s) (repeatable).",
    )
    parser.add_argument(
        "--preflight",
        action="store_true",
        help="Run diff-aware preflight check showing impacted TLA+ modules and budget regressions.",
    )
    parser.add_argument(
        "--diff-base",
        default="origin/master",
        help="Git ref to diff against in --preflight mode (default: origin/master).",
    )
    parser.add_argument(
        "--changed-files",
        nargs="*",
        default=None,
        help="Explicit changed files list for --preflight (overrides git diff).",
    )
    parser.add_argument("--json", action="store_true", dest="as_json", help="Emit JSON output in --preflight mode.")
    parser.add_argument(
        "--metrics",
        action="store_true",
        help="Print per-module complexity metrics vs legacy ratchet and new-spec target.",
    )
    args = parser.parse_args(argv)

    script_dir = Path(__file__).resolve().parent
    tla_dir = Path(args.tla_dir).resolve() if args.tla_dir else script_dir
    repo_root = Path(args.repo_root).resolve() if args.repo_root else tla_dir.parent.parent
    manifest_path = Path(args.manifest).resolve() if args.manifest else (tla_dir / "manifest.json")

    if args.print_check_lists:
        manifest = load_manifest(manifest_path)
        return print_check_lists(manifest, args.module)

    findings = audit_repository(
        repo_root=repo_root,
        tla_dir=tla_dir,
        manifest_path=manifest_path,
        check_readme=not args.no_readme,
    )

    preflight_report: dict[str, Any] | None = None
    manifest = load_manifest(manifest_path) if manifest_path.is_file() else {"modules": []}
    complexity_summary = collect_complexity_summary(tla_dir, manifest) if (args.preflight or args.metrics) else {}
    if args.preflight:
        try:
            changed = (
                [normalize_rel_path(p) for p in args.changed_files]
                if args.changed_files is not None
                else git_changed_files(repo_root, args.diff_base)
            )
        except RuntimeError as exc:
            print(f"FAIL [TLA-11] {exc}", file=sys.stderr)
            return 1
        tiered = classify_changed_files(changed, manifest)
        impacted = {
            mname: {
                "highest_tier": min(tmap.keys(), key=lambda t: TIER_ORDER.get(t, 99)),
                "tiers": tmap,
                "files": sorted({f for files in tmap.values() for f in files}),
            }
            for mname, tmap in sorted(tiered.items())
        }
        tlc_required, tlc_modules = compute_tlc_modules(changed, manifest)
        if args.changed_files is None or (repo_root / ".git").exists():
            findings.extend(check_cfg_budget_shrink(repo_root, args.diff_base, manifest, changed, tla_dir))
        required_cmds: list[str] = []
        if tlc_required:
            mod_flags = " ".join(f"--module {m}" for m in tlc_modules)
            required_cmds.append(f"./specs/tla/check.sh --with-hazards {mod_flags}".strip())
        if any(f.endswith(".go") or f in ("go.mod", "go.work", "scripts/ci/verify.go") for f in changed):
            required_cmds.append("go run ./scripts/ci/verify.go --stage=all")
        go_only_modules = [
            mname for mname, info in impacted.items() if info["highest_tier"] in ("contract", "assumption")
        ]
        preflight_report = {
            "diff_base": args.diff_base,
            "changed_files_count": len(changed),
            "impacted_modules": impacted,
            "tlc_required": tlc_required,
            "tlc_modules": tlc_modules,
            "go_only_modules": go_only_modules,
            "required_commands": required_cmds,
            "findings": [f.format() for f in findings],
            "ok": not any(f.severity == "FAIL" for f in findings),
        }

    fails = [f for f in findings if f.severity == "FAIL"]
    warns = [f for f in findings if f.severity == "WARN"]
    exemptions = collect_exemptions(tla_dir)

    if args.preflight and args.as_json:
        preflight_report["exemptions"] = [ex.format() for ex in exemptions]
        print(json.dumps(preflight_report, ensure_ascii=False, indent=2))
        return 1 if fails else 0

    for w in warns:
        print(w.format())
    for f in fails:
        print(f.format(), file=sys.stderr)

    if exemptions:
        by_kind = collections.Counter(ex.kind for ex in exemptions)
        breakdown = ", ".join(f"{k}={v}" for k, v in sorted(by_kind.items()))
        print(f"[exemption-ledger] {len(exemptions)} active exemption(s) ({breakdown}):")
        for ex in exemptions:
            print(f"  - {ex.format()}")

    if preflight_report is not None:
        tlc_scope = "ALL" if (preflight_report["tlc_required"] and not preflight_report["tlc_modules"]) else (
            ",".join(preflight_report["tlc_modules"]) if preflight_report["tlc_modules"] else "NONE"
        )
        print(
            f"[preflight] diff_base={preflight_report['diff_base']} "
            f"changed={preflight_report['changed_files_count']} "
            f"impacted_modules={sorted(preflight_report['impacted_modules'].keys())} "
            f"tlc={tlc_scope}"
        )
        for mname, info in sorted(preflight_report["impacted_modules"].items()):
            tier_parts = []
            for tier, files in info["tiers"].items():
                sample = ", ".join(files[:4]) + (" ..." if len(files) > 4 else "")
                tier_parts.append(f"{tier}=[{sample}]")
            print(f"  - {mname} ({info['highest_tier']}): {'; '.join(tier_parts)}")
        if preflight_report["go_only_modules"]:
            print(
                "[preflight] note: Go-only contract/assumption changes do NOT require editing .tla or re-running TLC "
                "unless the change is Contract-Changing or alters an assumption "
                "(see docs/development/formal-abstraction-layering.md)."
            )
        if preflight_report["required_commands"]:
            print("[preflight] required verification commands:")
            for cmd in preflight_report["required_commands"]:
                print(f"  $ {cmd}")

    if args.metrics or (preflight_report is not None and preflight_report["impacted_modules"]):
        mods_to_show = sorted(complexity_summary.keys()) if args.metrics else sorted(
            m for m in preflight_report["impacted_modules"] if m in complexity_summary
        )
        if mods_to_show:
            print("[complexity] actual (lines/vars/actions) vs ratchet vs target:")
            for mname in mods_to_show:
                row = complexity_summary[mname]
                a = row["actual"]
                t = row["target"]
                r = row["ratchet"]
                r_str = f"{r['max_lines']}/{r['max_vars']}/{r['max_actions']}" if r else "none"
                hint = " [can tighten ratchet]" if row["can_tighten"] else ""
                print(
                    f"  - {mname}: {a['lines']}/{a['vars']}/{a['actions']} "
                    f"(ratchet {r_str}, target {t['max_lines']}/{t['max_vars']}/{t['max_actions']}){hint}"
                )

    if fails:
        print(f"TLA+ STATIC AUDIT FAILED: {len(fails)} error(s), {len(warns)} warning(s).", file=sys.stderr)
        return 1

    manifest = load_manifest(manifest_path)
    n_mods = len(manifest.get("modules", []))
    n_nom = sum(len(m.get("nominal_configs", [])) for m in manifest.get("modules", []))
    n_haz = sum(len(m.get("hazard_configs", [])) for m in manifest.get("modules", []))
    print(
        f"OK [tla-audit] {n_mods} modules, {n_nom} nominal configs, {n_haz} hazard configs verified "
        f"(0 errors, {len(warns)} warnings, {len(exemptions)} exemptions)."
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
