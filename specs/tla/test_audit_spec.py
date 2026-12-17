#!/usr/bin/env python3
"""Unit and mutation tests for specs/tla/audit_spec.py (rules TLA-01..TLA-15)."""

from __future__ import annotations

import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

TLA_DIR = Path(__file__).resolve().parent
if str(TLA_DIR) not in sys.path:
    sys.path.insert(0, str(TLA_DIR))

import audit_spec


BASE_TLA = """\
---------------------------- MODULE Demo ----------------------------
EXTENDS Naturals, FiniteSets
CONSTANTS Workers, MaxCap, ModelBug
VARIABLES state, auditCount
vars == <<state, auditCount>>
Init == state = "idle" /\\ auditCount = 0
Step ==
    /\\ state = "idle"
    /\\ state' = "done"
    /\\ auditCount' = IF ModelBug THEN 2 ELSE 1 \\* cov:hazard-only
Done == state = "done" /\\ UNCHANGED vars
Next == Step \\/ Done
Spec == Init /\\ [][Next]_vars /\\ WF_vars(Step)
TypeOK == state \\in {"idle", "done"} /\\ auditCount \\in 0..2
NoDup == auditCount <= 1
=====================================================================
"""

BASE_NOMINAL_CFG = """\
SPECIFICATION Spec
CONSTANTS
    Workers = {w1, w2}
    MaxCap = 1
    ModelBug = FALSE
INVARIANTS
    TypeOK
    NoDup
"""

BASE_HAZARD_CFG = """\
SPECIFICATION Spec
CONSTANTS
    Workers = {w1, w2}
    MaxCap = 1
    ModelBug = TRUE
INVARIANTS
    TypeOK
    NoDup
"""

BASE_README = """\
# Specs
当前实现验证配置（1 份）
历史缺陷反例回归配置（1 份）
历史缺陷/竞态反例回归配置（1 项）
- Demo.cfg
- Demo_BugHazard.cfg
"""


def _write_fixture(
    root: Path,
    *,
    tla_text: str = BASE_TLA,
    nominal_cfg: str = BASE_NOMINAL_CFG,
    hazard_cfg: str = BASE_HAZARD_CFG,
    readme_text: str = BASE_README,
    manifest_override: dict | None = None,
) -> tuple[Path, Path]:
    tla_dir = root / "specs" / "tla"
    tla_dir.mkdir(parents=True, exist_ok=True)
    go_file = root / "core" / "demo" / "demo.go"
    go_file.parent.mkdir(parents=True, exist_ok=True)
    go_file.write_text("package demo\n", encoding="utf-8")
    go_doc = root / "core" / "demo" / "doc.go"
    go_doc.write_text("package demo\n", encoding="utf-8")
    go_assump = root / "core" / "low" / "low.go"
    go_assump.parent.mkdir(parents=True, exist_ok=True)
    go_assump.write_text("package low\n", encoding="utf-8")
    go_test = root / "core" / "demo" / "demo_test.go"
    go_test.write_text("package demo\nimport \"testing\"\nfunc TestDemoNoDup(t *testing.T) {}\n", encoding="utf-8")

    (tla_dir / "Demo.tla").write_text(tla_text, encoding="utf-8")
    (tla_dir / "Demo.cfg").write_text(nominal_cfg, encoding="utf-8")
    (tla_dir / "Demo_BugHazard.cfg").write_text(hazard_cfg, encoding="utf-8")
    (tla_dir / "README.md").write_text(readme_text, encoding="utf-8")

    manifest = manifest_override or {
        "schema_version": 2,
        "complexity_limits": {
            "target": {"max_lines": 200, "max_vars": 10, "max_actions": 10},
            "legacy_overrides": {},
        },
        "exemption_limits": {
            "audit:allow-sf": 0,
            "audit:allow-typeok-01": 0,
            "audit:allow-no-deadlock": 0,
            "cov:defensive-unreachable": 0,
        },
        "modules": [
            {
                "name": "Demo",
                "spec": "Demo.tla",
                "contract_sources": ["core/demo"],
                "assumption_sources": ["core/low/low.go"],
                "refinement_contract": {
                    "abstract_summary": "Demo protocol",
                    "protocol_seams": ["single step seam"],
                    "out_of_scope": ["lower layer details"],
                },
                "delegated_to_go": [
                    {
                        "item": "helper details",
                        "owner_layer": "unit",
                        "refs": ["core/demo/demo_test.go"],
                    }
                ],
                "nominal_configs": [
                    {
                        "cfg": "Demo.cfg",
                        "budget_floors": {"MaxCap": 1},
                        "set_size_floors": {"Workers": 2},
                        "relations": ["|Workers| > MaxCap"],
                        "expected_constants": {"ModelBug": "FALSE"},
                    }
                ],
                "hazard_configs": [
                    {
                        "cfg": "Demo_BugHazard.cfg",
                        "expected_property": "NoDup",
                        "property_kind": "Invariant",
                        "fault_constant": "ModelBug",
                        "go_fix_refs": ["core/demo/demo.go"],
                        "go_test_refs": ["core/demo/demo_test.go::TestDemoNoDup"],
                    }
                ],
            }
        ],
    }
    manifest_path = tla_dir / "manifest.json"
    manifest_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    return tla_dir, manifest_path


class TestAuditSpecRules(unittest.TestCase):
    def test_clean_fixture_passes(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            tla_dir, mpath = _write_fixture(root)
            findings = audit_spec.audit_repository(root, tla_dir, mpath)
            self.assertEqual(findings, [])

    def test_tla01_unregistered_cfg_and_tla(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            tla_dir, mpath = _write_fixture(root)
            (tla_dir / "Orphan.cfg").write_text("SPECIFICATION Spec\n", encoding="utf-8")
            (tla_dir / "Orphan.tla").write_text("---- MODULE Orphan ----\n====\n", encoding="utf-8")
            findings = audit_spec.audit_repository(root, tla_dir, mpath)
            rules = {(f.rule, f.location) for f in findings}
            self.assertIn(("TLA-01", "Orphan.cfg"), rules)
            self.assertIn(("TLA-01", "Orphan.tla"), rules)

    def test_tla02_missing_hazard_and_wrong_fault_constant(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            tla_dir, mpath = _write_fixture(
                root,
                hazard_cfg=BASE_HAZARD_CFG.replace("ModelBug = TRUE", "ModelBug = FALSE"),
            )
            findings = audit_spec.audit_repository(root, tla_dir, mpath)
            self.assertTrue(any(f.rule == "TLA-02" and "must be TRUE" in f.message for f in findings))

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            manifest = {
                "schema_version": 2,
                "modules": [
                    {
                        "name": "Demo",
                        "spec": "Demo.tla",
                        "contract_sources": ["core/demo/demo.go"],
                        "assumption_sources": [],
                        "refinement_contract": {
                            "abstract_summary": "Demo",
                            "protocol_seams": ["seam"],
                            "out_of_scope": ["none"],
                        },
                        "delegated_to_go": [{"item": "x", "owner_layer": "unit", "refs": []}],
                        "nominal_configs": [{"cfg": "Demo.cfg"}],
                        "hazard_configs": [],
                    }
                ],
            }
            tla_dir, mpath = _write_fixture(root, manifest_override=manifest)
            (tla_dir / "Demo_BugHazard.cfg").unlink()
            findings = audit_spec.audit_repository(root, tla_dir, mpath, check_readme=False)
            self.assertTrue(any(f.rule == "TLA-02" and "zero hazard_configs" in f.message for f in findings))
            self.assertTrue(any(f.rule == "TLA-09" and "cov:hazard-only" in f.message for f in findings))

        # Reject duplicate fault_constant across two hazard configs in the same module.
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            tla_dir, mpath = _write_fixture(root)
            (tla_dir / "Demo_DupHazard.cfg").write_text(BASE_HAZARD_CFG, encoding="utf-8")
            manifest = json.loads(mpath.read_text(encoding="utf-8"))
            dup = dict(manifest["modules"][0]["hazard_configs"][0], cfg="Demo_DupHazard.cfg")
            manifest["modules"][0]["hazard_configs"].append(dup)
            mpath.write_text(json.dumps(manifest), encoding="utf-8")
            findings = audit_spec.audit_repository(root, tla_dir, mpath, check_readme=False)
            self.assertTrue(any(f.rule == "TLA-02" and "duplicates" in f.message for f in findings), findings)

    def test_tla03_missing_go_source(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            tla_dir, mpath = _write_fixture(root)
            manifest = json.loads(mpath.read_text(encoding="utf-8"))
            manifest["modules"][0]["contract_sources"] = ["core/demo/demo.go"]
            manifest["modules"][0]["delegated_to_go"][0]["refs"] = ["core/demo/missing.go"]
            mpath.write_text(json.dumps(manifest), encoding="utf-8")
            (root / "core" / "demo" / "demo.go").unlink()
            (root / "core" / "low" / "low.go").unlink()
            findings = audit_spec.audit_repository(root, tla_dir, mpath)
            self.assertTrue(any(f.rule == "TLA-03" and "contract_sources" in f.message for f in findings))
            self.assertTrue(any(f.rule == "TLA-03" and "assumption_sources" in f.message for f in findings))
            self.assertTrue(any(f.rule == "TLA-03" and "go_fix_refs" in f.message for f in findings))
            self.assertTrue(any(f.rule == "TLA-03" and "delegated_to_go" in f.message for f in findings))

    def test_tla04_cfg_symbol_integrity_and_deadlock_guard(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            bad_cfg = BASE_NOMINAL_CFG + "\n    BogusInv\nCHECK_DEADLOCK FALSE\n"
            tla_dir, mpath = _write_fixture(root, nominal_cfg=bad_cfg)
            findings = audit_spec.audit_repository(root, tla_dir, mpath)
            self.assertTrue(any(f.rule == "TLA-04" and "BogusInv" in f.message for f in findings))
            self.assertTrue(any(f.rule == "TLA-04" and "CHECK_DEADLOCK FALSE" in f.message for f in findings))

        # Justified CHECK_DEADLOCK FALSE passes when registered in exemption_limits
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            ok_cfg = BASE_NOMINAL_CFG + "\nCHECK_DEADLOCK FALSE \\* audit:allow-no-deadlock (terminal state)\n"
            tla_dir, mpath = _write_fixture(root, nominal_cfg=ok_cfg)
            manifest = json.loads(mpath.read_text(encoding="utf-8"))
            manifest["exemption_limits"]["audit:allow-no-deadlock"] = 1
            mpath.write_text(json.dumps(manifest), encoding="utf-8")
            findings = audit_spec.audit_repository(root, tla_dir, mpath)
            self.assertEqual(findings, [])

    def test_tla05_strong_fairness_rejected_unless_justified(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            bad_tla = BASE_TLA.replace("WF_vars(Step)", "SF_vars(Step)")
            tla_dir, mpath = _write_fixture(root, tla_text=bad_tla)
            findings = audit_spec.audit_repository(root, tla_dir, mpath)
            self.assertTrue(any(f.rule == "TLA-05" for f in findings))

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            ok_tla = BASE_TLA.replace("WF_vars(Step)", "SF_vars(Step) \\* audit:allow-sf (documented)")
            tla_dir, mpath = _write_fixture(root, tla_text=ok_tla)
            manifest = json.loads(mpath.read_text(encoding="utf-8"))
            manifest["exemption_limits"]["audit:allow-sf"] = 1
            mpath.write_text(json.dumps(manifest), encoding="utf-8")
            findings = audit_spec.audit_repository(root, tla_dir, mpath)
            self.assertEqual(findings, [])

    def test_tla06_typeok_counter_shadowing(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            bad_tla = BASE_TLA.replace("auditCount \\in 0..2", "auditCount \\in 0..1")
            tla_dir, mpath = _write_fixture(root, tla_text=bad_tla)
            findings = audit_spec.audit_repository(root, tla_dir, mpath)
            self.assertTrue(any(f.rule == "TLA-06" and "auditCount" in f.message for f in findings))

        # Also catches `< 2` rewrite
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            bad_tla = BASE_TLA.replace("auditCount \\in 0..2", "auditCount \\in 0..1").replace("auditCount <= 1", "auditCount < 2")
            tla_dir, mpath = _write_fixture(root, tla_text=bad_tla)
            findings = audit_spec.audit_repository(root, tla_dir, mpath)
            self.assertTrue(any(f.rule == "TLA-06" and "auditCount" in f.message for f in findings))

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            ok_tla = BASE_TLA.replace(
                "auditCount \\in 0..2",
                "auditCount \\in 0..1 \\* audit:allow-typeok-01 (intentional)",
            )
            tla_dir, mpath = _write_fixture(root, tla_text=ok_tla)
            manifest = json.loads(mpath.read_text(encoding="utf-8"))
            manifest["exemption_limits"]["audit:allow-typeok-01"] = 1
            mpath.write_text(json.dumps(manifest), encoding="utf-8")
            findings = audit_spec.audit_repository(root, tla_dir, mpath)
            self.assertEqual(findings, [])

        # Also catches 0..1 counters inside out-of-line & nested record-set operators and inline records,
        # even when bare field names omit `count`/`audit` (e.g. `audit[w].auth`), without false-positiving
        # on unrelated 0..1 fields that are not compared against `<= 1` / `< 2`.
        rec_tla = """\
---------------------------- MODULE Demo ----------------------------
EXTENDS Naturals, FiniteSets
CONSTANTS Workers, MaxCap, ModelBug
VARIABLES state, audit, stats, inlineRec
AuditRecs == [auth : 0..1, fin : 0..2, tag : 0..1]
InnerStats == [delivered : [Workers -> 0..1]]
OuterStats == [inner : InnerStats]
vars == <<state, audit, stats, inlineRec>>
Init ==
    /\\ state = [seq |-> 0]
    /\\ audit = [w \\in Workers |-> [auth |-> 0, fin |-> 0, tag |-> 0]]
    /\\ stats = [inner |-> [delivered |-> [w \\in Workers |-> 0]]]
    /\\ inlineRec = [w \\in Workers |-> [hits |-> 0]]
Step == UNCHANGED vars \\* cov:hazard-only
Next == Step
Spec == Init /\\ [][Next]_vars /\\ WF_vars(Step)
TypeOK ==
    /\\ state \\in [seq : 0..1]
    /\\ audit \\in [Workers -> AuditRecs]
    /\\ stats \\in OuterStats
    /\\ \\A w \\in Workers : inlineRec[w].hits \\in 0..1
NoDup ==
    /\\ \\A w \\in Workers : audit[w].auth <= 1 /\\ audit[w].tag = 0 /\\ stats.inner.delivered[w] < 2
    /\\ state.seq <= 1
    /\\ \\A w \\in Workers : inlineRec[w].hits <= 1
=====================================================================
"""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            tla_dir, mpath = _write_fixture(root, tla_text=rec_tla)
            tla06 = [f for f in audit_spec.audit_repository(root, tla_dir, mpath) if f.rule == "TLA-06"]
            msgs = "\n".join(f.message for f in tla06)
            self.assertEqual(len(tla06), 4, msgs)
            self.assertIn("audit.auth", msgs)
            self.assertIn("stats.inner.delivered", msgs)
            self.assertIn("state.seq", msgs)
            self.assertIn("inlineRec.hits", msgs)
            self.assertNotIn("audit.tag", msgs)

        # Also catches `field : 0..MaxCap` shadowing `<= MaxCap` inside record-set operators.
        max_tla = """\
---------------------------- MODULE Demo ----------------------------
EXTENDS Naturals
CONSTANTS Workers, MaxCap, ModelBug
VARIABLES sess, flatCnt, inlRec
SessRecs ==
    [queued : 0..MaxCap]
vars == <<sess, flatCnt, inlRec>>
Init == sess = [queued |-> 0] /\\ flatCnt = 0 /\\ inlRec = [n |-> 0]
Step == UNCHANGED vars \\* cov:hazard-only
Next == Step
Spec == Init /\\ [][Next]_vars /\\ WF_vars(Step)
TypeOK == sess \\in SessRecs /\\ flatCnt \\in 0..MaxCap /\\ inlRec \\in [n : 0..MaxCap]
NoDup == sess.queued <= MaxCap /\\ flatCnt <= MaxCap /\\ inlRec.n <= MaxCap
=====================================================================
"""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            tla_dir, mpath = _write_fixture(root, tla_text=max_tla)
            tla06 = [f for f in audit_spec.audit_repository(root, tla_dir, mpath) if f.rule == "TLA-06"]
            joined = "\n".join(f.message for f in tla06)
            for label in ("sess.queued", "flatCnt", "inlRec.n"):
                self.assertIn(label, joined, tla06)

        # Exemption comment works on either the record-domain field line or the TypeOK binding line.
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            ok_rec = (
                rec_tla
                .replace(
                    "AuditRecs == [auth : 0..1, fin : 0..2, tag : 0..1]",
                    "AuditRecs == [auth : 0..1, fin : 0..2, tag : 0..1] \\* audit:allow-typeok-01 (intentional)",
                )
                .replace(
                    "stats \\in OuterStats",
                    "stats \\in OuterStats \\* audit:allow-typeok-01 (intentional)",
                )
                .replace("seq : 0..1", "seq : 0..2")
                .replace("hits \\in 0..1", "hits \\in 0..2")
            )
            tla_dir, mpath = _write_fixture(root, tla_text=ok_rec)
            manifest = json.loads(mpath.read_text(encoding="utf-8"))
            manifest["exemption_limits"]["audit:allow-typeok-01"] = 2
            mpath.write_text(json.dumps(manifest), encoding="utf-8")
            tla06 = [f for f in audit_spec.audit_repository(root, tla_dir, mpath) if f.rule == "TLA-06"]
            self.assertEqual(tla06, [])

    def test_tla07_budget_floors_and_relations(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            # Shrink Workers from {w1, w2} to {w1} -> violates set_size_floors AND |Workers| > MaxCap
            bad_cfg = BASE_NOMINAL_CFG.replace("Workers = {w1, w2}", "Workers = {w1}")
            tla_dir, mpath = _write_fixture(root, nominal_cfg=bad_cfg)
            findings = audit_spec.audit_repository(root, tla_dir, mpath)
            tla07 = [f for f in findings if f.rule == "TLA-07"]
            self.assertEqual(len(tla07), 2)

    def test_tla08_readme_parity(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            bad_readme = BASE_README.replace("Demo_BugHazard.cfg", "Other.cfg").replace("（1 项）", "（9 项）")
            tla_dir, mpath = _write_fixture(root, readme_text=bad_readme)
            findings = audit_spec.audit_repository(root, tla_dir, mpath)
            self.assertTrue(any(f.rule == "TLA-08" and "Demo_BugHazard.cfg" in f.message for f in findings))
            self.assertTrue(any(f.rule == "TLA-08" and "section 3 hazard count" in f.message for f in findings))

    def test_tla09_cov_tag_hygiene(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            ok_tla = BASE_TLA + "\\* cov:defensive-unreachable (guarded by invariant)\n"
            tla_dir, mpath = _write_fixture(root, tla_text=ok_tla)
            manifest = json.loads(mpath.read_text(encoding="utf-8"))
            manifest["exemption_limits"]["cov:defensive-unreachable"] = 1
            mpath.write_text(json.dumps(manifest), encoding="utf-8")
            findings = audit_spec.audit_repository(root, tla_dir, mpath)
            self.assertEqual(findings, [])

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            bad_tla = BASE_TLA + "\\* cov:bogus-tag\n\\* cov:hazard-only-start\n"
            tla_dir, mpath = _write_fixture(root, tla_text=bad_tla)
            findings = audit_spec.audit_repository(root, tla_dir, mpath)
            self.assertTrue(any(f.rule == "TLA-09" and "unrecognized" in f.message for f in findings))
            self.assertTrue(any(f.rule == "TLA-09" and "unclosed" in f.message for f in findings))

    def test_tla10_complexity_budget_is_warn_only_and_ratchet(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            tla_dir, mpath = _write_fixture(root)
            manifest = json.loads(mpath.read_text(encoding="utf-8"))
            manifest["complexity_limits"] = {
                "target": {"max_lines": 5, "max_vars": 1, "max_actions": 1},
                "legacy_overrides": {},
            }
            mpath.write_text(json.dumps(manifest), encoding="utf-8")
            findings = audit_spec.audit_repository(root, tla_dir, mpath)
            tla10 = [f for f in findings if f.rule == "TLA-10"]
            self.assertEqual(len(tla10), 3)
            self.assertTrue(all(f.severity == "WARN" and "new-spec target" in f.message for f in tla10))

            # Registering a ratchet baseline suppresses target warnings while catching growth past ratchet
            manifest["complexity_limits"]["legacy_overrides"] = {
                "Demo": {"max_lines": 100, "max_vars": 5, "max_actions": 5}
            }
            mpath.write_text(json.dumps(manifest), encoding="utf-8")
            self.assertEqual(audit_spec.audit_repository(root, tla_dir, mpath), [])

            summary = audit_spec.collect_complexity_summary(tla_dir, manifest)
            self.assertTrue(summary["Demo"]["can_tighten"])

            manifest["complexity_limits"]["legacy_overrides"]["Demo"]["max_lines"] = 10
            mpath.write_text(json.dumps(manifest), encoding="utf-8")
            findings = audit_spec.audit_repository(root, tla_dir, mpath)
            tla10 = [f for f in findings if f.rule == "TLA-10"]
            self.assertEqual(len(tla10), 1)
            self.assertIn("legacy ratchet baseline", tla10[0].message)

            # Unknown legacy_overrides key triggers TLA-01
            manifest["complexity_limits"]["legacy_overrides"]["Ghost"] = {
                "max_lines": 10,
                "max_vars": 1,
                "max_actions": 1,
            }
            mpath.write_text(json.dumps(manifest), encoding="utf-8")
            findings = audit_spec.audit_repository(root, tla_dir, mpath)
            self.assertTrue(any(f.rule == "TLA-01" and "Ghost" in f.message for f in findings))

    def test_tla12_exemption_reason_and_limit(self) -> None:
        # Missing parenthetical reason AND exceeding limit 0
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            bad_tla = BASE_TLA + "\\* cov:defensive-unreachable\n"
            tla_dir, mpath = _write_fixture(root, tla_text=bad_tla)
            findings = audit_spec.audit_repository(root, tla_dir, mpath)
            tla12 = [f for f in findings if f.rule == "TLA-12"]
            self.assertTrue(any("parenthetical justification" in f.message for f in tla12))
            self.assertTrue(any("exceeds manifest exemption_limits" in f.message for f in tla12))

        # Backtick-quoted prose does not count as an active exemption
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            ok_tla = BASE_TLA + "\\* note: do not use `audit:allow-sf` lightly\n"
            tla_dir, mpath = _write_fixture(root, tla_text=ok_tla)
            findings = audit_spec.audit_repository(root, tla_dir, mpath)
            self.assertEqual(findings, [])

    def test_tla13_hazard_go_test_anchor(self) -> None:
        # Missing go_test_refs fails TLA-13
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            tla_dir, mpath = _write_fixture(root)
            manifest = json.loads(mpath.read_text(encoding="utf-8"))
            manifest["modules"][0]["hazard_configs"][0]["go_test_refs"] = []
            mpath.write_text(json.dumps(manifest), encoding="utf-8")
            findings = audit_spec.audit_repository(root, tla_dir, mpath)
            self.assertTrue(any(f.rule == "TLA-13" and "must declare" in f.message for f in findings))

        # Non-existent Go test function fails TLA-13
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            tla_dir, mpath = _write_fixture(root)
            manifest = json.loads(mpath.read_text(encoding="utf-8"))
            manifest["modules"][0]["hazard_configs"][0]["go_test_refs"] = ["core/demo/demo_test.go::TestDoesNotExist"]
            mpath.write_text(json.dumps(manifest), encoding="utf-8")
            findings = audit_spec.audit_repository(root, tla_dir, mpath)
            self.assertTrue(any(f.rule == "TLA-13" and "not found" in f.message for f in findings))

    def test_tla14_no_go_line_numbers(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            tla_dir, mpath = _write_fixture(
                root,
                tla_text=BASE_TLA + "\\* see demo.go:12-18 for details\n",
                nominal_cfg=BASE_NOMINAL_CFG + "\\* demo.go:9\n",
                readme_text=BASE_README + "prose ref demo.go:42\ninline `demo.go:99` ok\n```\ndemo.go:77\n```\n",
            )
            findings = audit_spec.audit_repository(root, tla_dir, mpath)
            tla14 = [f for f in findings if f.rule == "TLA-14"]
            locs = {f.location for f in tla14}
            self.assertEqual(len(tla14), 3)
            self.assertTrue(any(loc.startswith("Demo.tla:") for loc in locs))
            self.assertTrue(any(loc.startswith("Demo.cfg:") for loc in locs))
            self.assertTrue(any(loc.startswith("README.md:") for loc in locs))

    def test_tla15_source_layer_hygiene(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            tla_dir, mpath = _write_fixture(root)
            manifest = json.loads(mpath.read_text(encoding="utf-8"))
            mod = manifest["modules"][0]
            mod["go_sources"] = ["core/demo/demo.go"]
            mod["contract_sources"] = ["core/demo", "core/demo/demo.go", "core/demo/demo_test.go"]
            mod["assumption_sources"] = ["core/demo/doc.go"]
            mod["refinement_contract"] = {"abstract_summary": "", "protocol_seams": [], "out_of_scope": []}
            mod["delegated_to_go"] = [{"item": "", "owner_layer": "bogus"}]
            mpath.write_text(json.dumps(manifest), encoding="utf-8")
            findings = audit_spec.audit_repository(root, tla_dir, mpath)
            msgs = [f.message for f in findings if f.rule == "TLA-15"]
            self.assertTrue(any("deprecated `go_sources`" in m for m in msgs))
            self.assertTrue(any("duplicate or overlapping" in m for m in msgs))
            self.assertTrue(any("test or markdown" in m for m in msgs))
            self.assertTrue(any("overlaps with assumption_sources" in m for m in msgs))
            self.assertTrue(any("abstract_summary" in m for m in msgs))
            self.assertTrue(any("protocol_seams" in m for m in msgs))
            self.assertTrue(any("out_of_scope" in m for m in msgs))
            self.assertTrue(any("invalid `owner_layer`" in m for m in msgs))

    def test_tiered_classification_ignores_tests_and_readme_keeps_doc_go(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _, mpath = _write_fixture(root)
            manifest = audit_spec.load_manifest(mpath)

            tiered = audit_spec.classify_changed_files(
                [
                    "core/demo/demo_test.go",
                    "core/demo/README.md",
                    "specs/tla/README.md",
                    "docs/development/formal-abstraction-layering.md",
                ],
                manifest,
            )
            self.assertEqual(tiered, {})
            self.assertEqual(audit_spec.compute_tlc_modules(["core/demo/demo.go", "specs/tla/README.md"], manifest), (False, []))

            # doc.go inside a mapped directory is NOT ignored
            tiered_doc = audit_spec.classify_changed_files(["core/demo/doc.go", "core/low/low.go"], manifest)
            self.assertEqual(
                tiered_doc,
                {"Demo": {"contract": ["core/demo/doc.go"], "assumption": ["core/low/low.go"]}},
            )
            self.assertEqual(audit_spec.compute_tlc_modules(["specs/tla/Demo.tla"], manifest), (True, ["Demo"]))
            self.assertEqual(audit_spec.compute_tlc_modules(["specs/tla/manifest.json"], manifest), (True, []))

    def test_tla11_preflight_mapping_and_budget_shrink(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            tla_dir, mpath = _write_fixture(root)
            manifest = audit_spec.load_manifest(mpath)

            # Impact mapping
            impacted = audit_spec.match_changed_files_to_modules(["core/demo/demo.go", "README.md"], manifest)
            self.assertEqual(impacted, {"Demo": ["core/demo/demo.go"]})

            # Git budget shrink detection
            def run_git(*args: str) -> None:
                subprocess.run(["git", *args], cwd=root, check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)

            run_git("init", "-b", "master")
            run_git("config", "user.name", "Tester")
            run_git("config", "user.email", "tester@example.com")
            run_git("config", "commit.gpgsign", "false")
            run_git("add", ".")
            run_git("commit", "-m", "base")
            base_sha = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=root, text=True).strip()

            # Shrink MaxCap from 2 -> 1 in a second commit without updating manifest.json
            (tla_dir / "Demo.cfg").write_text(BASE_NOMINAL_CFG.replace("MaxCap = 1", "MaxCap = 2"), encoding="utf-8")
            run_git("add", "specs/tla/Demo.cfg")
            run_git("commit", "-m", "raise cap")
            raised_sha = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=root, text=True).strip()

            # Now shrink back 2 -> 1 without touching manifest.json
            (tla_dir / "Demo.cfg").write_text(BASE_NOMINAL_CFG, encoding="utf-8")
            shrink_findings = audit_spec.check_cfg_budget_shrink(
                root, raised_sha, manifest, ["specs/tla/Demo.cfg"], tla_dir
            )
            self.assertTrue(any(f.rule == "TLA-11" and "MaxCap" in f.message for f in shrink_findings))

            # Unrelated manifest.json edit (without updating this cfg's budget_floors/budget_notes)
            # must NOT suppress TLA-11.
            still_bad = audit_spec.check_cfg_budget_shrink(
                root, raised_sha, manifest, ["specs/tla/Demo.cfg", "specs/tla/manifest.json"], tla_dir
            )
            self.assertTrue(any(f.rule == "TLA-11" and "MaxCap" in f.message for f in still_bad))

            # Updating this cfg's budget_notes in manifest.json satisfies TLA-11 (TLA-07 still enforces floors)
            updated_manifest = json.loads(json.dumps(manifest))
            updated_manifest["modules"][0]["nominal_configs"][0]["budget_notes"] = "documented shrink rationale"
            ok_findings = audit_spec.check_cfg_budget_shrink(
                root, raised_sha, updated_manifest, ["specs/tla/Demo.cfg", "specs/tla/manifest.json"], tla_dir
            )
            self.assertEqual(ok_findings, [])
            _ = base_sha

    def test_backtick_quoted_exemption_does_not_bypass_gates(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            tla_text = (
                BASE_TLA.replace(
                    "WF_vars(Step)",
                    "SF_vars(Step) \\* `audit:allow-sf`",
                ).replace(
                    "auditCount \\in 0..2",
                    "auditCount \\in 0..1 \\* `audit:allow-typeok-01`",
                )
            )
            cfg_text = BASE_NOMINAL_CFG + "CHECK_DEADLOCK FALSE \\* `audit:allow-no-deadlock`\n"
            tla_dir, mpath = _write_fixture(root, tla_text=tla_text, nominal_cfg=cfg_text)
            findings = audit_spec.audit_repository(root, tla_dir, mpath)
            rules = {f.rule for f in findings if f.severity == "FAIL"}
            self.assertIn("TLA-04", rules)
            self.assertIn("TLA-05", rules)
            self.assertIn("TLA-06", rules)
            self.assertEqual(audit_spec.collect_exemptions(tla_dir), [])

    def test_tla02_tla04_tla12_hardening(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            # Multiline CHECK_DEADLOCK FALSE, multi-token INVARIANT, and SYMMETRY pruning directive.
            cfg_text = (
                BASE_NOMINAL_CFG.replace("NoDup", "NoDup MissingInv")
                + "CHECK_DEADLOCK\n    FALSE\nSYMMETRY SymOp\n"
            )
            tla_dir, mpath = _write_fixture(root, nominal_cfg=cfg_text)
            findings = audit_spec.audit_repository(root, tla_dir, mpath)
            tla04_msgs = "\n".join(f.message for f in findings if f.rule == "TLA-04")
            self.assertIn("MissingInv", tla04_msgs)
            self.assertIn("CHECK_DEADLOCK FALSE", tla04_msgs)
            self.assertIn("SYMMETRY", tla04_msgs)

        # Missing exemption_limits fails closed under TLA-12; hazard expected_property absent from nominal fails TLA-02.
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            tla_dir, mpath = _write_fixture(
                root,
                tla_text=BASE_TLA.replace("NoDup == auditCount <= 1", "NoDup == auditCount <= 1\nHazOnly == auditCount <= 1"),
                hazard_cfg=BASE_HAZARD_CFG.replace("NoDup", "HazOnly"),
            )
            manifest = json.loads(mpath.read_text(encoding="utf-8"))
            del manifest["exemption_limits"]
            manifest["modules"][0]["hazard_configs"][0]["expected_property"] = "HazOnly"
            mpath.write_text(json.dumps(manifest), encoding="utf-8")
            findings = audit_spec.audit_repository(root, tla_dir, mpath)
            rules = {f.rule for f in findings if f.severity == "FAIL"}
            self.assertIn("TLA-02", rules)
            self.assertIn("TLA-12", rules)


if __name__ == "__main__":
    unittest.main()
