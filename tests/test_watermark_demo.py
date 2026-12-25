"""Zero-PII synthetic unit tests for the three-layer demo watermark module."""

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

from engine.llm_reviewer import _call_openai_compatible
from engine.watermark_demo import (
    BIT0_HEX,
    BIT1_HEX,
    ZERO_WIDTH_0,
    ZERO_WIDTH_1,
    DocDemoWatermarkVerifier,
    _embed_4bits_after_periods,
    _extract_4bits_after_periods,
    compute_business_content_digest,
    create_simulated_deliveries,
    load_raw_csv_file,
    read_demo_xlsx,
    run_blind_evaluation_suite,
)


def _write_csv(path: str, headers: list[str], rows: list[list[str]]) -> None:
    with open(path, "w", encoding="utf-8-sig", newline="") as fp:
        w = csv.writer(fp)
        w.writerow(headers)
        w.writerows(rows)


def _build_synthetic_dataset(base_dir: str) -> None:
    """Create a synthetic multi-table dataset with >=10 distinct clinical paragraphs."""
    _write_csv(
        os.path.join(base_dir, "病案首页.csv"),
        [
            "visit_source_concept_id",
            "visit_occurrence_id",
            "person_id",
            "gender_source_value",
            "birth_datetime",
            "admission_date",
            "discharge_date",
            "department_name",
        ],
        [
            ["VS1001", "1001", "P_01", "1", "1980-05-01", "2025-01-01", "2025-01-05", "内分泌科"],
            ["VS1002", "1002", "P_01", "1", "1980-05-01", "2025-02-01", "2025-02-04", "内分泌科"],
            ["VS1003", "1003", "P_02", "2", "1975-09-10", "2025-01-03", "2025-01-09", "消化内科"],
            ["VS1004", "1004", "P_03", "1", "1990-11-20", "2025-03-01", "2025-03-06", "心血管内科"],
        ],
    )
    _write_csv(
        os.path.join(base_dir, "住院患者基本信息.csv"),
        ["visit_source_concept_id", "person_id", "gender_source_value", "birthday"],
        [
            ["VS1001", "P_01", "1", "1980-05-01"],
            ["VS1002", "P_01", "1", "1980-05-01"],
            ["VS1003", "P_02", "2", "1975-09-10"],
            ["VS1004", "P_03", "1", "1990-11-20"],
        ],
    )
    _write_csv(
        os.path.join(base_dir, "检验.csv"),
        [
            "visit_occurrence_id",
            "person_id",
            "measurement_source_value",
            "value_as_number",
            "unit_source_value",
        ],
        [
            ["1001", "P_01", "糖化血红蛋白", "7.2", "%"],
            ["1002", "P_01", "糖化血红蛋白", "6.8", "%"],
            ["1003", "P_02", "空腹血糖", "6.1", "mmol/L"],
            ["1004", "P_03", "空腹血糖", "5.4", "mmol/L"],
        ],
    )
    note_rows = []
    for idx in range(1, 13):
        vid = ["1001", "1002", "1003", "1004"][(idx - 1) % 4]
        pid = ["P_01", "P_01", "P_02", "P_03"][(idx - 1) % 4]
        text = (
            f"第{idx}次模拟病程记录按期复诊。\r\n"
            f"已携带近期血糖监测记录数值稳定。"
            f"近期无明显头晕乏力症状。"
            f"否认胸痛心悸及药物不良反应。"
            f"继续原剂量500mg方案随访观察。"
        )
        note_rows.append([vid, pid, text])
    _write_csv(
        os.path.join(base_dir, "病程记录.csv"),
        ["visit_occurrence_id", "person_id", "note_text"],
        note_rows,
    )


class TestThreeLayerWatermarkDemo(unittest.TestCase):
    def test_table7_exact_cell_colors_and_full_blind_suite(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            data_dir = os.path.join(tmp, "src_csv")
            out_dir = os.path.join(tmp, "wm_out")
            os.makedirs(data_dir, exist_ok=True)
            _build_synthetic_dataset(data_dir)

            report = run_blind_evaluation_suite(data_dir=data_dir, out_dir=out_dir)

            # 1. Verify exact Table 7 cell-color layout for 'K' (01001011) in B5:I5 of K7M4
            xlsx_a = os.path.join(out_dir, "delivery_K7M4", "delivery_K7M4_V03.xlsx")
            parsed = read_demo_xlsx(xlsx_a)
            fills = parsed["cover_fills"]
            # B5=col2..I5=col9 -> K = 01001011 -> C5(3), F5(6), H5(8), I5(9) must be BIT1 (#F2F6FB)
            expected_k_bits = "01001011"
            for offset, expected_bit in enumerate(expected_k_bits):
                col = 2 + offset
                expected_hex = BIT1_HEX if expected_bit == "1" else BIT0_HEX
                self.assertEqual(
                    fills.get((5, col)),
                    expected_hex,
                    f"Row 5 Col {col} mismatch for char 'K'",
                )

            # 2. Verify 100% medical losslessness for both deliveries
            for did in ("K7M4", "T9Q2"):
                ml = report["medical_losslessness"][did]
                self.assertTrue(ml["overall_medical_lossless"], f"{did} losslessness failed: {ml}")

            # 3. Verify all 11 blind cases passed with 0 misattribution & 0 negative FPR
            be = report["blind_evaluation"]
            self.assertEqual(be["passed_cases"], be["total_cases"], json.dumps(be["cases"], ensure_ascii=False))
            self.assertEqual(be["overall_misattribution_count"], 0)
            self.assertEqual(be["overall_negative_false_positive_count"], 0)

            # Specifically verify CASE_03 (renamed + col-width changed) had hash change yet HMAC valid
            c3 = next(c for c in be["cases"] if c["case_id"] == "CASE_03_RENAMED_COLWIDTH_A")
            self.assertFalse(c3["layers"]["file_xlsx"]["original_file_sha256_match"])
            self.assertTrue(c3["layers"]["file_xlsx"]["hmac_valid"])

    def test_run_eval_plugin_hook_default_and_explicit(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            data_dir = os.path.join(tmp, "src_csv")
            wm_out = os.path.join(tmp, "wm_out")
            audit_default = os.path.join(tmp, "audit_default")
            audit_wm = os.path.join(tmp, "audit_wm")
            os.makedirs(data_dir, exist_ok=True)
            _build_synthetic_dataset(data_dir)

            report = run_blind_evaluation_suite(data_dir=data_dir, out_dir=wm_out)
            registry_path = report["registry_path"]
            copy_a_csv = os.path.join(wm_out, "delivery_K7M4", "csv")

            run_eval_py = os.path.join(SCRIPTS_DIR, "run_eval.py")

            # Default mode: watermark plugin MUST stay pending_integration (never blocks normal data)
            p1 = subprocess.run(
                [sys.executable, run_eval_py, "--data-dir", data_dir, "--out-dir", audit_default],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(p1.returncode, 0, p1.stderr)
            with open(os.path.join(audit_default, "compliance_report.json"), "r", encoding="utf-8") as fp:
                rep_default = json.load(fp)
            self.assertEqual(
                rep_default["integrity_and_watermark"]["watermark_verification"]["status"],
                "pending_integration",
            )

            # Explicit --watermark-registry mode on Copy A CSV dir -> verified as K7M4
            p2 = subprocess.run(
                [
                    sys.executable,
                    run_eval_py,
                    "--data-dir",
                    copy_a_csv,
                    "--out-dir",
                    audit_wm,
                    "--watermark-registry",
                    registry_path,
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(p2.returncode, 0, p2.stderr)
            with open(os.path.join(audit_wm, "compliance_report.json"), "r", encoding="utf-8") as fp:
                rep_wm = json.load(fp)
            wm_res = rep_wm["integrity_and_watermark"]["watermark_verification"]
            self.assertEqual(wm_res["status"], "verified")
            self.assertEqual(wm_res["details"]["attributed_delivery_id"], "K7M4")

            with open(os.path.join(audit_wm, "compliance_report.md"), "r", encoding="utf-8") as fp:
                md_text = fp.read()
            self.assertIn("doc_demo_three_layer_watermark_verifier", md_text)
            self.assertIn("K7M4", md_text)

    def test_verify_unregistered_copy_returns_not_found(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            data_dir = os.path.join(tmp, "src_csv")
            wm_out = os.path.join(tmp, "wm_out")
            os.makedirs(data_dir, exist_ok=True)
            _build_synthetic_dataset(data_dir)
            report = run_blind_evaluation_suite(data_dir=data_dir, out_dir=wm_out)
            verifier = DocDemoWatermarkVerifier(report["registry_path"])
            res = verifier.verify_target(data_dir)
            self.assertEqual(res.status, "not_found")
            self.assertIsNone(res.details["attributed_delivery_id"])

    def test_security_and_robustness_guards(self) -> None:
        """Regression tests for all 6 audit findings."""
        import shutil

        # Fix #3: Strict zero-width count & first-4-period position check
        para = "第一句。第二句。第三句。第四句。第五句。"
        valid = _embed_4bits_after_periods(para, "0101")
        self.assertEqual(_extract_4bits_after_periods(valid), "0101")
        # Shifted: remove bit after 1st period and put bit after 5th period -> MUST reject
        shifted = f"第一句。第二句。{ZERO_WIDTH_1}第三句。{ZERO_WIDTH_0}第四句。{ZERO_WIDTH_1}第五句。{ZERO_WIDTH_0}"
        self.assertIsNone(_extract_4bits_after_periods(shifted))
        # Extra zero-width char injected -> MUST reject
        duplicated = valid.replace(ZERO_WIDTH_0, ZERO_WIDTH_0 + ZERO_WIDTH_1, 1)
        self.assertIsNone(_extract_4bits_after_periods(duplicated))

        # Fix #4: LLM reviewer rejects non-HTTP(S) URL schemes (e.g., file://)
        with self.assertRaises(ValueError):
            _call_openai_compatible("file:///etc/passwd", "", "dummy", "hello")
        with self.assertRaises(ValueError):
            _call_openai_compatible("ftp://example.com/v1", "", "dummy", "hello")

        with tempfile.TemporaryDirectory() as tmp:
            data_dir = os.path.join(tmp, "src_csv")
            out1 = os.path.join(tmp, "wm_out1")
            out2 = os.path.join(tmp, "wm_out2")
            os.makedirs(data_dir, exist_ok=True)
            _build_synthetic_dataset(data_dir)

            # Fix #6: Default seed=None uses CSPRNG unique HMAC keys per run
            spec = [{"delivery_id": "K7M4"}, {"delivery_id": "T9Q2"}]
            sim1 = create_simulated_deliveries(data_dir, out1, spec)
            sim2 = create_simulated_deliveries(data_dir, out2, spec)
            self.assertNotEqual(sim1["registry"]["hmac_key"], sim2["registry"]["hmac_key"])

            # Fix #1: visit_source_concept_id is replaced disjointly between K7M4 and T9Q2
            a_basic = sim1["deliveries"]["K7M4"]["tables"]["住院患者基本信息.csv"]["rows"]
            b_basic = sim1["deliveries"]["T9Q2"]["tables"]["住院患者基本信息.csv"]["rows"]
            a_vids = {r[0] for r in a_basic}
            b_vids = {r[0] for r in b_basic}
            self.assertEqual(len(a_vids & b_vids), 0)
            self.assertNotIn("VS1001", a_vids)

            verifier = DocDemoWatermarkVerifier(sim1["registry_path"])

            # Fix #2: Multi-xlsx bypass check (00_clean.xlsx + zz_corrupt.xlsx -> MUST be tampered)
            multi_dir = os.path.join(tmp, "multi_xlsx_tamper")
            os.makedirs(multi_dir, exist_ok=True)
            shutil.copyfile(sim1["baseline_xlsx_path"], os.path.join(multi_dir, "00_clean.xlsx"))
            with open(os.path.join(multi_dir, "zz_corrupt.xlsx"), "wb") as fp:
                fp.write(b"NOT_A_VALID_ZIP_FILE")
            res_corrupt = verifier.verify_target(multi_dir)
            self.assertEqual(res_corrupt.status, "tampered")

            # Fix #2b: Multi-xlsx mixed copies (a_K7M4.xlsx + b_T9Q2.xlsx -> MUST be mixed_sources)
            mixed_dir = os.path.join(tmp, "multi_xlsx_mixed")
            os.makedirs(mixed_dir, exist_ok=True)
            shutil.copyfile(sim1["deliveries"]["K7M4"]["xlsx_path"], os.path.join(mixed_dir, "a.xlsx"))
            shutil.copyfile(sim1["deliveries"]["T9Q2"]["xlsx_path"], os.path.join(mixed_dir, "b.xlsx"))
            res_mixed = verifier.verify_target(mixed_dir)
            self.assertEqual(res_mixed.status, "mixed_sources")
            self.assertEqual(res_mixed.details["layers"]["file_xlsx"]["status"], "mixed_sources")

            # Fix #5: Single CSV verification ignores unrelated sibling broken CSV in parent folder
            single_dir = os.path.join(tmp, "single_csv_test")
            os.makedirs(single_dir, exist_ok=True)
            target_csv = os.path.join(single_dir, "住院患者基本信息.csv")
            shutil.copyfile(
                os.path.join(sim1["deliveries"]["K7M4"]["csv_dir"], "住院患者基本信息.csv"),
                target_csv,
            )
            with open(os.path.join(single_dir, "broken_sibling.csv"), "wb") as fp:
                fp.write(b"\xff\xfe\x00\x80invalid_bytes")
            res_single = verifier.verify_target(target_csv)
            self.assertEqual(res_single.status, "verified")
            self.assertEqual(res_single.details["attributed_delivery_id"], "K7M4")

            # Fix #5b: run_eval.py returns exit code 1 cleanly when --watermark-registry is missing
            p_missing = subprocess.run(
                [
                    sys.executable,
                    os.path.join(SCRIPTS_DIR, "run_eval.py"),
                    "--data-dir",
                    data_dir,
                    "--out-dir",
                    os.path.join(tmp, "bad_reg_out"),
                    "--watermark-registry",
                    os.path.join(tmp, "does_not_exist.json"),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(p_missing.returncode, 1)

    def test_second_pass_audit_guards(self) -> None:
        """Regression tests for delimiter collision, registry schema, GBK txt & max_rows."""
        # 1. Delimiter collision immunity in compute_business_content_digest
        d_tab_a = compute_business_content_digest([("S1", ["c1", "c2"], [["A\tB", "C"]])])
        d_tab_b = compute_business_content_digest([("S1", ["c1", "c2"], [["A", "B\tC"]])])
        self.assertNotEqual(d_tab_a, d_tab_b)

        d_nl_a = compute_business_content_digest([("S1", ["c1"], [["X\nY"]])])
        d_nl_b = compute_business_content_digest([("S1", ["c1"], [["X"], ["Y"]])])
        self.assertNotEqual(d_nl_a, d_nl_b)

        with tempfile.TemporaryDirectory() as tmp:
            # 2. Invalid registry JSON rejected immediately in __init__
            bad_reg = os.path.join(tmp, "not_a_registry.json")
            with open(bad_reg, "w", encoding="utf-8") as fp:
                json.dump({"foo": "bar"}, fp)
            with self.assertRaises(ValueError):
                DocDemoWatermarkVerifier(bad_reg)

            # 3. GBK .txt + corrupted .csv in directory does not crash verifier
            data_dir = os.path.join(tmp, "src_csv")
            wm_out = os.path.join(tmp, "wm_out")
            os.makedirs(data_dir, exist_ok=True)
            _build_synthetic_dataset(data_dir)
            sim = create_simulated_deliveries(data_dir, wm_out, [{"delivery_id": "K7M4"}], seed=7)
            verifier = DocDemoWatermarkVerifier(sim["registry_path"])

            mixed_enc_dir = os.path.join(tmp, "gbk_and_broken_dir")
            os.makedirs(mixed_enc_dir, exist_ok=True)
            with open(os.path.join(mixed_enc_dir, "gbk_note.txt"), "w", encoding="gbk") as fp:
                fp.write("这是医院导出的GBK编码普通说明文本。")
            with open(os.path.join(mixed_enc_dir, "broken.csv"), "wb") as fp:
                fp.write(b"\xff\xfe\x00\x80not_valid_csv")
            res_dir = verifier.verify_target(mixed_enc_dir)
            self.assertEqual(res_dir.status, "not_found")

            # 4. max_rows <= 0 rejected cleanly
            with self.assertRaises(ValueError):
                load_raw_csv_file(os.path.join(data_dir, "病案首页.csv"), max_rows=0)
            p_bad_max = subprocess.run(
                [
                    sys.executable,
                    os.path.join(SCRIPTS_DIR, "eval_watermark_demo.py"),
                    "--data-dir",
                    data_dir,
                    "--out-dir",
                    os.path.join(tmp, "bad_max_out"),
                    "--max-rows",
                    "0",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(p_bad_max.returncode, 1)


if __name__ == "__main__":
    unittest.main()
