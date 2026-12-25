"""Zero-PII synthetic unit tests for the RWE National/Industry Standard Compliance pipeline."""

from __future__ import annotations

import csv
import json
import os
import subprocess
import sys
import tempfile
import unittest


REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPTS_DIR = os.path.join(REPO_ROOT, "scripts")
if SCRIPTS_DIR not in sys.path:
    sys.path.insert(0, SCRIPTS_DIR)

from engine.integrity import build_integrity_report
from engine.loader import load_mapped_tables
from engine.rule_checker import ComplianceRuleEngine
from engine.rwe_standards import run_national_rwe_extensions
from engine.security_gate import run_security_and_deid_gate


def _write_csv(directory: str, filename: str, headers: list[str], rows: list[list[str]]) -> None:
    with open(os.path.join(directory, filename), "w", encoding="utf-8-sig", newline="") as fp:
        writer = csv.writer(fp)
        writer.writerow(headers)
        writer.writerows(rows)


def _create_synthetic_dataset(data_dir: str, inject_phone_leak: bool = False) -> None:
    """Create a 100% fictitious, zero-real-PII multi-table clinical CSV fixture."""
    _write_csv(
        data_dir,
        "住院患者基本信息.csv",
        ["visit_source_concept_id", "person_id", "visit_occurrence_id", "gender_source_value", "birthday", "race_source_value"],
        [
            ["V001", "P001", "OCC_IN_1", "1", "1990-05-10", "01"],
            ["V002", "P002", "OCC_IN_2", "1", "1990-05-20", "01"],
            ["V003", "P003", "OCC_IN_3", "2", "1985-11-03", "汉族"],
        ],
    )
    _write_csv(
        data_dir,
        "门诊患者基本信息.csv",
        ["visit_source_concept_id", "person_id", "visit_occurrence_id", "gender_source_value", "birthday", "race_source_value"],
        [
            # Deliberately reuse V001 with a separate outpatient visit_occurrence_id to test non-blocking P2
            ["V001", "P001", "OCC_OUT_1", "1", "1990-05-10", "01"],
        ],
    )
    _write_csv(
        data_dir,
        "病案首页.csv",
        [
            "visit_source_concept_id", "person_id", "medical_record_id", "payment_way",
            "gender_source_value", "birth_date", "age", "marital_status",
            "admission_way", "admission_date", "admission_department",
            "discharge_date", "discharge_department", "real_admission_days",
            "discharge_type", "medical_quality", "abo", "rh", "total_cost",
            "phone", "director",
        ],
        [
            [
                "V001", "P001", "MR001", "01", "1", "1990-05-10", "35", "20",
                "2", "2025-06-01 09:00:00", "03", "2025-06-05 10:00:00", "神经内科",
                "4", "1", "1", "1", "2", "1200.50",
                "13900001234" if inject_phone_leak else "**", "*",
            ],
            [
                "V002", "P002", "MR002", "02", "1", "1990-05-20", "35", "10",
                "1", "2025-06-02 08:00:00", "肿瘤二科", "2025-06-04 08:00:00", "肿瘤二科",
                "2", "1", "1", "2", "2", "800.00", "**", "*",
            ],
            [
                "V003", "P003", "MR003", "07", "2", "1985-11-03", "39", "20",
                "2", "2025-06-03 10:00:00", "儿科门诊", "2025-06-06 11:00:00", "07",
                "3", "1", "1", "3", "2", "-50.00", "**", "*",
            ],
        ],
    )
    _write_csv(
        data_dir,
        "住院药品医嘱.csv",
        [
            "visit_source_concept_id", "drug_exposure_start_date", "drug_exposure_end_date",
            "drug_name", "effective_drug_dose", "dose_unit_source_value",
            "route_source_value", "medication_frequency", "provider_name", "department_name",
        ],
        [
            ["V001", "2025-06-01 10:00:00", "2025-06-04 10:00:00", "示例药品A", "10", "mg", "1", "qd", "*", "神经内科"],
            ["V002", "2025-06-02 10:00:00", "2025-06-03 10:00:00", "示例药品B", "5", "ml", "静滴", "bid", "*", "肿瘤二科"],
        ],
    )
    _write_csv(
        data_dir,
        "手术记录.csv",
        [
            "visit_source_concept_id", "operation_date", "operation_name", "operation_code",
            "operation_grade_code", "anaes_method", "wound_healing_grade",
        ],
        [
            ["V001", "2025-06-02 14:00:00", "示例手术", "47.09", "2", "13", "1"],
            ["V002", "2025-06-03 14:00:00", "示例手术2", "47.01", "3", "41", "Ⅰ/甲"],
        ],
    )


class CompliancePipelineTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        with open(os.path.join(REPO_ROOT, "configs", "omop_to_ws445.json"), encoding="utf-8") as fp:
            cls.mapping_cfg = json.load(fp)
        with open(os.path.join(REPO_ROOT, "configs", "code_systems.json"), encoding="utf-8") as fp:
            cls.code_systems = json.load(fp)

    def test_clean_dataset_passes_gate_even_with_visit_occ_reuse(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            _create_synthetic_dataset(tmp, inject_phone_leak=False)
            tables = load_mapped_tables(tmp, self.mapping_cfg)
            sg = run_security_and_deid_gate(tables, self.mapping_cfg)
            # visit_occ_conflict must be P2 non-blocking, NEVER trigger REJECT
            self.assertEqual(sg["decision"], "PASS")
            self.assertEqual(sg["p0_patient_veto_count"], 0)
            self.assertEqual(sg["counts_by_type"].get("visit_occ_conflict"), 1)

    def test_phone_leak_triggers_p0_reject(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            _create_synthetic_dataset(tmp, inject_phone_leak=True)
            tables = load_mapped_tables(tmp, self.mapping_cfg)
            sg = run_security_and_deid_gate(tables, self.mapping_cfg)
            self.assertEqual(sg["decision"], "REJECT")
            self.assertGreaterEqual(sg["counts_by_type"].get("phone_leak", 0), 1)

    def test_aligned_standards_and_four_rwe_extensions(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            _create_synthetic_dataset(tmp, inject_phone_leak=False)
            manifest_path = os.path.join(tmp, "manifest.json")
            with open(manifest_path, "w", encoding="utf-8-sig") as fp:
                json.dump({"ethics_approval_no": "EC-TEST-001"}, fp, ensure_ascii=False)

            integrity = build_integrity_report(tmp)
            self.assertEqual(integrity["watermark_verification"]["status"], "pending_integration")

            tables = load_mapped_tables(tmp, self.mapping_cfg)
            sg = run_security_and_deid_gate(tables, self.mapping_cfg)
            engine = ComplianceRuleEngine(tables, self.mapping_cfg, self.code_systems)
            rr = engine.run_all(security_gate=sg)

            # Verify aligned WS 445 / WS/T 364 rules
            rule_map = {r["rule_id"]: r for r in rr["rules"]}
            self.assertIn("CODE_WS364_CV06_00_102_DRUG_ROUTE", rule_map)
            self.assertIn("CODE_WS364_CV06_00_228_DRUG_FREQ", rule_map)
            self.assertEqual(rule_map["CODE_WS364_CV06_00_103_ANAES_METHOD"]["pass_rate_pct"], 100.0)
            self.assertEqual(rule_map["CODE_WS445_WOUND_HEALING"]["checked_count"], 2)

            ext = run_national_rwe_extensions(
                tables, self.mapping_cfg, self.code_systems, sg, compliance_manifest_path=manifest_path
            )
            # 1. GB/T 42460 k-anonymity: P001 & P002 share (1, 1990-05) -> k=2; P003 -> k=1
            ym_profile = ext["gbt42460_reid_risk"]["profiles"][0]
            self.assertEqual(ym_profile["evaluated_persons"], 3)
            self.assertEqual(ym_profile["min_k"], 1)
            self.assertEqual(ym_profile["k1_unique_count"], 1)

            # 2. Plausibility catches negative total_cost (-50.00)
            plaus = {c["check_id"]: c for c in ext["missingness_and_plausibility"]["logical_plausibility_checks"]}
            self.assertEqual(plaus["PLAUS_NEGATIVE_COST_OR_DOSE"]["failed_count"], 1)

            # 3. NHC department mapping maps 03, 07, 神经内科, 肿瘤二科, 儿科门诊 -> 100% semantic mappable
            dept = ext["nhc_department_mapping"]
            self.assertEqual(dept["overall_semantic_mappable_rate_pct"], 100.0)
            self.assertGreater(dept["overall_strict_code_rate_pct"], 0.0)

            # 4. GB/T 39725 manifest loaded cleanly with UTF-8 BOM
            man = ext["gbt39725_classification_and_manifest"]["offline_compliance_manifest"]
            self.assertEqual(man["status"], "provided")

    def test_cli_end_to_end(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            data_dir = os.path.join(tmp, "input")
            out_dir = os.path.join(tmp, "out")
            os.makedirs(data_dir)
            _create_synthetic_dataset(data_dir, inject_phone_leak=False)
            proc = subprocess.run(
                [
                    sys.executable,
                    os.path.join(SCRIPTS_DIR, "run_eval.py"),
                    "--data-dir", data_dir,
                    "--out-dir", out_dir,
                    "--export-csv",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, msg=proc.stderr)
            for fn in ("compliance_report.json", "compliance_report.md", "violations.csv"):
                self.assertTrue(os.path.isfile(os.path.join(out_dir, fn)))

    def test_false_positive_guards(self) -> None:
        """Verify de-id placeholders, same-day date-only comparisons, lab alt_cols, and slim cost tables."""
        with tempfile.TemporaryDirectory() as tmp:
            _write_csv(
                tmp,
                "病案首页.csv",
                [
                    "visit_source_concept_id", "person_id", "medical_record_id", "payment_way",
                    "gender_source_value", "birth_date", "age", "marital_status",
                    "admission_date", "discharge_date", "discharge_type", "total_cost",
                    "contacts_name", "phone",
                ],
                [
                    [
                        "V100", "P100", "MR100", "医保", "1", "2000-01-01", "25", "10",
                        "2025-05-01 09:00:00", "2025-05-03", "1", "1000.00",
                        "家长脱敏", "138****1234",
                    ]
                ],
            )
            _write_csv(
                tmp,
                "门急诊病历.csv",
                ["visit_source_concept_id", "note_date", "section_name", "section_text"],
                [["V100", "2025-05-01", "姓名", "测试脱敏儿童"]],
            )
            _write_csv(
                tmp,
                "住院检验记录.csv",
                [
                    "visit_source_concept_id", "measurement_date", "measurement_name",
                    "value_as_number", "value_source_value", "sample_name",
                    "receiving_date", "report_date", "range_low", "range_high", "unit_source_value",
                ],
                [
                    [
                        "V100", "2025-05-01", "白细胞计数", "6.5", "", "全血",
                        "2025-05-01 09:00:00", "2025-05-01", "4.0", "10.0", "10^9/L",
                    ]
                ],
            )

            tables = load_mapped_tables(tmp, self.mapping_cfg)
            sg = run_security_and_deid_gate(tables, self.mapping_cfg)
            # 家长脱敏 / 测试脱敏儿童 / 138****1234 must NOT trigger P0 veto
            self.assertEqual(sg["decision"], "PASS")
            self.assertEqual(sg["p0_patient_veto_count"], 0)

            engine = ComplianceRuleEngine(tables, self.mapping_cfg, self.code_systems)
            rr = engine.run_all(security_gate=sg)
            rule_map = {r["rule_id"]: r for r in rr["rules"]}
            # Lab value_as_number satisfies WS 445.4 required result
            self.assertEqual(rule_map["REQ_WS_445_4"]["pass_rate_pct"], 100.0)
            # Same-day 09:00 vs date-only must NOT report inversion
            self.assertEqual(rule_map["TIME_LAB_REPORT_ORDER"]["pass_rate_pct"], 100.0)
            # Slim front page without 24 cost columns skips 24-item cost sum check
            self.assertEqual(rule_map["FP_COST_RECONCILE"]["checked_count"], 0)
            # "医保" is semantically mappable -> etl_mappable, not rwe_critical invalid
            self.assertEqual(rule_map["CODE_CV07_10_005_PAYMENT_WAY"]["rwe_impact"], "etl_mappable")


if __name__ == "__main__":
    unittest.main()
