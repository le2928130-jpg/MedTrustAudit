"""Deterministic National Standard Compliance Rule Engine (WS 445-2014 & GB/T)."""

from __future__ import annotations

import re
from collections import defaultdict
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Tuple

from .common import (
    has_time_component,
    is_deidentified_placeholder,
    parse_dt,
    parse_float,
    pct as _pct,
)
from .loader import LoadedTable


ICD10_PATTERN = re.compile(r"^[A-Z]\d{2}(\.\d{1,4})?([xX]\d{3})?$")
ICD9CM3_PATTERN = re.compile(r"^\d{2}(\.\d{1,4})?([xX]\d{3})?$")
NUMERIC_PATTERN = re.compile(r"^[+-]?\d+(\.\d+)?$")
DIRTY_TEMPLATE_KEYWORDS = ("停用", "模板测试", "测试模板")

EXACT_PLACEHOLDERS = {
    "其他", "其它", "详查病历", "详见病历", "见病历", "见现病史", "见上", "同前", "同上",
    "暂无更新", "暂无", "null", "none", "n/a", "na", "-", "--", "/", ".", "未知", "未提供",
}
EMBEDDED_PLACEHOLDER_PATTERNS = (
    ("主诉：-", re.compile(r"主诉[:：]\s*-(?!\d)")),
    ("暂无更新", re.compile(r"暂无更新")),
    ("详查病历/见现病史", re.compile(r"(详查病历|详见病历|见现病史)")),
)


@dataclass
class ViolationRecord:
    rule_id: str
    standard_ref: str
    category: str
    severity: str  # "info" | "warning" | "violation" (purely descriptive classification)
    table_file: str
    visit_id: str
    field_name: str
    observed_value: str
    detail: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "standard_ref": self.standard_ref,
            "category": self.category,
            "severity": self.severity,
            "table_file": self.table_file,
            "visit_id": self.visit_id,
            "field_name": self.field_name,
            "observed_value": self.observed_value,
            "detail": self.detail,
        }


def normalize_code_value(code_system: Dict[str, Any], raw: str) -> Tuple[str, Optional[str]]:
    """Return (match_type, canonical_code): match_type in {'empty', 'strict', 'semantic', 'invalid'}."""
    val = (raw or "").strip()
    if not val:
        return "empty", None
    strict = code_system.get("strict_codes", {})
    if val in strict:
        return "strict", val
    sem = code_system.get("semantic_map", {})
    if val in sem:
        return "semantic", sem[val]
    low = val.lower()
    if low in sem:
        return "semantic", sem[low]
    return "invalid", None


def _is_masked_or_empty(val: str, mask_tokens: set) -> bool:
    v = (val or "").strip()
    if not v:
        return True
    return is_deidentified_placeholder(v, mask_tokens)


def load_code_dictionary(dict_path: Optional[str]) -> Optional[set]:
    """Load an optional external official ICD-10 / ICD-9-CM-3 code set (TXT/CSV/JSON)."""
    if not dict_path:
        return None
    import csv as _csv
    import json as _json
    import os as _os

    if not _os.path.isfile(dict_path):
        return None
    codes: set = set()
    low = dict_path.lower()
    if low.endswith(".json"):
        with open(dict_path, "r", encoding="utf-8") as fp:
            obj = _json.load(fp)
        if isinstance(obj, list):
            codes.update(str(x).strip() for x in obj if str(x).strip())
        elif isinstance(obj, dict):
            codes.update(str(k).strip() for k in obj.keys() if str(k).strip())
    elif low.endswith(".csv"):
        with open(dict_path, "r", encoding="utf-8-sig", newline="") as fp:
            for row in _csv.reader(fp):
                if row and row[0].strip():
                    codes.add(row[0].strip())
    else:
        with open(dict_path, "r", encoding="utf-8") as fp:
            for line in fp:
                token = line.strip().split(",")[0].split("\t")[0].strip()
                if token:
                    codes.add(token)
    return codes


class ComplianceRuleEngine:
    def __init__(
        self,
        tables: Dict[str, LoadedTable],
        mapping_cfg: Dict[str, Any],
        code_systems: Dict[str, Any],
        top_n: int = 20,
        icd10_dict_path: Optional[str] = None,
        icd9_dict_path: Optional[str] = None,
    ) -> None:
        self.tables = tables
        self.mapping_cfg = mapping_cfg
        self.code_systems = code_systems
        self.top_n = top_n
        self.icd10_dict = load_code_dictionary(icd10_dict_path)
        self.icd9_dict = load_code_dictionary(icd9_dict_path)
        self.mask_tokens = set(mapping_cfg.get("deidentified_mask_tokens", ["*", "**"]))
        self.all_violations: List[ViolationRecord] = []
        self.rule_counters: Dict[str, Dict[str, Any]] = {}

    def _record_rule_summary(
        self,
        rule_id: str,
        standard_ref: str,
        category: str,
        title: str,
        checked: int,
        passed: int,
        failed: int,
        exempt: int = 0,
        rwe_impact: str = "rwe_critical",  # "rwe_critical" | "etl_mappable" | "admin_reference"
        extra: Optional[Dict[str, Any]] = None,
    ) -> None:
        entry: Dict[str, Any] = {
            "rule_id": rule_id,
            "standard_ref": standard_ref,
            "category": category,
            "rwe_impact": rwe_impact,
            "title": title,
            "checked_count": checked,
            "passed_count": passed,
            "failed_count": failed,
            "deidentified_exempt_count": exempt,
            "pass_rate_pct": _pct(passed, checked),
        }
        if extra:
            entry.update(extra)
        self.rule_counters[rule_id] = entry

    def _add_violation(self, v: ViolationRecord) -> None:
        self.all_violations.append(v)

    def run_all(self, security_gate: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        table_inventory = self._check_table_inventory_and_schema()
        required_results = self._check_required_fields_with_exemptions()
        code_results = self._check_dual_mode_code_values()
        clinical_coding = self._check_clinical_code_formats_and_dicts()
        front_page_logic = self._check_front_page_logic_ws445_10()
        cross_table_and_timeliness = self._check_cross_table_and_timeliness()
        section_and_structure = self._check_sections_and_record_structure()
        gbt36344_checks = self._check_gbt36344_universal_quality()
        lab_triad = self._check_lab_triad_completeness()
        placeholders = self._check_meaningless_placeholders()
        rwe_audit = self._check_rwe_fitness_for_use()

        six_dims = self._build_gbt36344_six_dimensions(
            table_inventory=table_inventory,
            required_results=required_results,
            code_results=code_results,
            clinical_coding=clinical_coding,
            front_page_logic=front_page_logic,
            cross_table_and_timeliness=cross_table_and_timeliness,
            section_and_structure=section_and_structure,
            gbt36344_checks=gbt36344_checks,
            lab_triad=lab_triad,
            placeholders=placeholders,
            security_gate=security_gate,
        )

        # Group sample violations per rule_id (bounded by top_n)
        violations_by_rule: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
        violation_counts_by_rule: Dict[str, int] = defaultdict(int)
        for v in self.all_violations:
            violation_counts_by_rule[v.rule_id] += 1
            if len(violations_by_rule[v.rule_id]) < self.top_n:
                violations_by_rule[v.rule_id].append(v.to_dict())

        for rid, summary in self.rule_counters.items():
            summary["violation_sample_count"] = len(violations_by_rule.get(rid, []))
            summary["violation_total_logged"] = violation_counts_by_rule.get(rid, 0)
            summary["violation_samples"] = violations_by_rule.get(rid, [])

        return {
            "table_inventory": table_inventory,
            "required_fields_summary": required_results,
            "dual_mode_code_summary": code_results,
            "clinical_coding_summary": clinical_coding,
            "front_page_logic_summary": front_page_logic,
            "cross_table_and_timeliness": cross_table_and_timeliness,
            "section_and_structure": section_and_structure,
            "gbt36344_universal_quality": gbt36344_checks,
            "gbt36344_six_dimensions": six_dims,
            "lab_triad_completeness": lab_triad,
            "meaningless_placeholders": placeholders,
            "rwe_audit_fitness": rwe_audit,
            "rules": list(self.rule_counters.values()),
            "total_violations_logged": len(self.all_violations),
        }

    # ------------------------------------------------------------------
    # 1. Table Inventory & Schema Checks
    # ------------------------------------------------------------------
    def _check_table_inventory_and_schema(self) -> List[Dict[str, Any]]:
        inventory: List[Dict[str, Any]] = []
        dup_col_checked = 0
        dup_col_passed = 0
        missing_std_col_checked = 0
        missing_std_col_passed = 0

        for tkey, tcfg in self.mapping_cfg["tables"].items():
            tbl = self.tables[tkey]
            dup_col_checked += 1
            if tbl.exists and not tbl.duplicate_headers:
                dup_col_passed += 1
            elif tbl.exists and tbl.duplicate_headers:
                for dcol, cnt in tbl.duplicate_headers.items():
                    self._add_violation(ViolationRecord(
                        rule_id="STRUCT_DUPLICATE_COLUMNS",
                        standard_ref="WS 445 / 数据表结构规范",
                        category="表结构规范",
                        severity="violation",
                        table_file=tbl.file_name,
                        visit_id="TABLE_LEVEL",
                        field_name=dcol,
                        observed_value=f"出现 {cnt} 次",
                        detail=f"CSV表头存在同名重复列 `{dcol}`（重复{cnt}次），易导致解析覆盖。",
                    ))

            for mcol in tcfg.get("missing_standard_columns", []):
                missing_std_col_checked += 1
                self._add_violation(ViolationRecord(
                    rule_id="WS445_MISSING_STANDARD_COLUMN",
                    standard_ref=f"{tcfg['ws445_part']} / {mcol['expected_de']}",
                    category="标准数据元缺失",
                    severity="violation",
                    table_file=tbl.file_name,
                    visit_id="TABLE_LEVEL",
                    field_name=mcol["label"],
                    observed_value="表结构中无此列",
                    detail=f"{tcfg['ws445_part']} 要求的必选数据元 `{mcol['label']}({mcol['expected_de']})` 在源表结构中完全缺失。",
                ))

            inventory.append({
                "table_key": tkey,
                "file_name": tbl.file_name,
                "ws445_part": tcfg["ws445_part"],
                "ws445_name": tcfg["ws445_name"],
                "exists": tbl.exists,
                "encoding": tbl.encoding,
                "row_count": tbl.raw_row_count,
                "column_count": len(tbl.raw_headers),
                "duplicate_headers": tbl.duplicate_headers,
                "malformed_row_count": tbl.malformed_row_count,
            })

        self._record_rule_summary(
            rule_id="STRUCT_DUPLICATE_COLUMNS",
            standard_ref="WS 445 / 数据表结构规范",
            category="表结构规范",
            title="表头无同名重复列校验",
            checked=dup_col_checked,
            passed=dup_col_passed,
            failed=dup_col_checked - dup_col_passed,
        )
        if missing_std_col_checked > 0:
            self._record_rule_summary(
                rule_id="WS445_MISSING_STANDARD_COLUMN",
                standard_ref="WS 445.4 / DE04.30.016.00",
                category="标准数据元缺失",
                title="检查表必备时间数据元（检查/报告时间）列存在性",
                checked=missing_std_col_checked,
                passed=missing_std_col_passed,
                failed=missing_std_col_checked - missing_std_col_passed,
            )
        return inventory

    # ------------------------------------------------------------------
    # 2. Required Fields + De-identification Exemption
    # ------------------------------------------------------------------
    def _check_required_fields_with_exemptions(self) -> Dict[str, Any]:
        by_part: Dict[str, Dict[str, Any]] = {}
        sensitive_report: List[Dict[str, Any]] = []
        non_sensitive_report: List[Dict[str, Any]] = []

        total_clin_checked = 0
        total_clin_passed = 0
        total_sens_checked = 0
        total_sens_exempt = 0
        total_sens_unmasked = 0

        for tkey, tcfg in self.mapping_cfg["tables"].items():
            tbl = self.tables[tkey]
            if not tbl.exists or not tbl.rows:
                continue
            part = tcfg["ws445_part"]
            vkey = tcfg.get("visit_key", "")
            part_entry = by_part.setdefault(part, {
                "ws445_part": part,
                "clinical_checked": 0,
                "clinical_passed": 0,
                "clinical_failed": 0,
                "sensitive_checked": 0,
                "sensitive_deidentified_exempt": 0,
                "sensitive_unmasked_present": 0,
            })

            sensitive_sections = set(tcfg.get("sensitive_sections", []))

            for fspec in tcfg.get("required_fields", []):
                col = fspec["col"]
                alt_cols = fspec.get("alt_cols", [])
                de = fspec["de"]
                label = fspec["label"]
                is_sens = bool(fspec.get("sensitive", False))
                candidate_cols = [c for c in [col, *alt_cols] if c in tbl.unique_headers]
                col_present = bool(candidate_cols)

                # If an entire column is absent from a slim table schema, record once at TABLE_LEVEL
                # rather than exploding into row_count duplicate empty-cell violations.
                if not col_present:
                    if not is_sens:
                        self._add_violation(ViolationRecord(
                            rule_id=f"REQ_{part.replace(' ', '_').replace('.', '_')}",
                            standard_ref=f"{part} / {de}",
                            category="必填数据元完备性",
                            severity="warning",
                            table_file=tbl.file_name,
                            visit_id="TABLE_LEVEL",
                            field_name=f"{col}({label})",
                            observed_value="<源表未导出该列>",
                            detail=f"{part} 非敏感必填数据元 `{label}({de})` 在源表表头中未导出（表级缺失，不按行重复计空值）。",
                        ))
                    continue

                checked = len(tbl.rows)
                filled_real = 0
                masked_or_empty = 0
                row_sens_checked = 0
                row_sens_exempt = 0
                row_sens_unmasked = 0

                for r in tbl.rows:
                    vid = r.get(vkey, "") if vkey else ""
                    raw = ""
                    for cc in candidate_cols:
                        cand_val = r.get(cc, "").strip()
                        if cand_val:
                            raw = cand_val
                            break
                    row_is_sens = is_sens or (
                        col == "section_text" and r.get("section_name", "").strip() in sensitive_sections
                    )
                    if row_is_sens:
                        row_sens_checked += 1
                        if _is_masked_or_empty(raw, self.mask_tokens):
                            row_sens_exempt += 1
                        else:
                            row_sens_unmasked += 1
                    else:
                        if raw and not _is_masked_or_empty(raw, self.mask_tokens):
                            filled_real += 1
                        else:
                            masked_or_empty += 1
                            self._add_violation(ViolationRecord(
                                rule_id=f"REQ_{part.replace(' ', '_').replace('.', '_')}",
                                standard_ref=f"{part} / {de}",
                                category="必填数据元完备性",
                                severity="violation",
                                table_file=tbl.file_name,
                                visit_id=vid or "UNKNOWN",
                                field_name=f"{col}({label})",
                                observed_value=raw if raw else "<空>",
                                detail=f"{part} 非敏感临床必填项 `{label}({de})` 为空或无效占位。",
                            ))

                if row_sens_checked > 0:
                    total_sens_checked += row_sens_checked
                    total_sens_exempt += row_sens_exempt
                    total_sens_unmasked += row_sens_unmasked
                    part_entry["sensitive_checked"] += row_sens_checked
                    part_entry["sensitive_deidentified_exempt"] += row_sens_exempt
                    part_entry["sensitive_unmasked_present"] += row_sens_unmasked
                    sensitive_report.append({
                        "ws445_part": part,
                        "table_file": tbl.file_name,
                        "field": f"{col}[敏感章节]" if not is_sens else col,
                        "de": de,
                        "label": label,
                        "total_rows": row_sens_checked,
                        "deidentified_exempt_count": row_sens_exempt,
                        "deidentified_rate_pct": _pct(row_sens_exempt, row_sens_checked),
                        "unmasked_value_count": row_sens_unmasked,
                    })
                clin_rows = checked - row_sens_checked
                if clin_rows > 0:
                    total_clin_checked += clin_rows
                    total_clin_passed += filled_real
                    part_entry["clinical_checked"] += clin_rows
                    part_entry["clinical_passed"] += filled_real
                    part_entry["clinical_failed"] += masked_or_empty
                    non_sensitive_report.append({
                        "ws445_part": part,
                        "table_file": tbl.file_name,
                        "field": col,
                        "de": de,
                        "label": label,
                        "total_rows": clin_rows,
                        "passed_count": filled_real,
                        "missing_count": masked_or_empty,
                        "pass_rate_pct": _pct(filled_real, clin_rows),
                    })

        for part, pe in sorted(by_part.items()):
            pe["clinical_pass_rate_pct"] = _pct(pe["clinical_passed"], pe["clinical_checked"])
            pe["sensitive_deidentified_rate_pct"] = _pct(pe["sensitive_deidentified_exempt"], pe["sensitive_checked"])
            rid = f"REQ_{part.replace(' ', '_').replace('.', '_')}"
            self._record_rule_summary(
                rule_id=rid,
                standard_ref=part,
                category="必填数据元完备性",
                title=f"{part} 非敏感临床必填项完备率（隐私必填项已脱敏豁免）",
                checked=pe["clinical_checked"],
                passed=pe["clinical_passed"],
                failed=pe["clinical_failed"],
                exempt=pe["sensitive_deidentified_exempt"],
            )

        return {
            "overall_clinical_checked": total_clin_checked,
            "overall_clinical_passed": total_clin_passed,
            "overall_clinical_pass_rate_pct": _pct(total_clin_passed, total_clin_checked),
            "overall_sensitive_checked": total_sens_checked,
            "overall_sensitive_deidentified_exempt": total_sens_exempt,
            "overall_sensitive_deidentified_rate_pct": _pct(total_sens_exempt, total_sens_checked),
            "overall_sensitive_unmasked": total_sens_unmasked,
            "by_ws445_part": list(by_part.values()),
            "clinical_field_details": non_sensitive_report,
            "sensitive_field_exemption_details": sensitive_report,
        }

    # ------------------------------------------------------------------
    # 3. Dual-Mode Value-Set / Code Validation (Strict vs Semantic)
    # ------------------------------------------------------------------
    def _check_dual_mode_code_values(self) -> Dict[str, Any]:
        field_results: List[Dict[str, Any]] = []
        total_non_empty = 0
        total_strict = 0
        total_mappable = 0

        for tkey, tcfg in self.mapping_cfg["tables"].items():
            tbl = self.tables[tkey]
            if not tbl.exists or not tbl.rows:
                continue
            vkey = tcfg.get("visit_key", "")
            for cspec in tcfg.get("code_fields", []):
                col = cspec["col"]
                cs_key = cspec["code_system"]
                cs = self.code_systems[cs_key]
                de = cspec["de"]
                label = cspec["label"]

                non_empty = 0
                strict_ok = 0
                sem_ok = 0
                invalid = 0
                sample_non_strict: List[str] = []

                for r in tbl.rows:
                    vid = r.get(vkey, "") if vkey else ""
                    raw = r.get(col, "")
                    mtype, canonical = normalize_code_value(cs, raw)
                    if mtype == "empty":
                        continue
                    non_empty += 1
                    if mtype == "strict":
                        strict_ok += 1
                        sem_ok += 1
                    elif mtype == "semantic":
                        sem_ok += 1
                        if len(sample_non_strict) < 5 and raw not in sample_non_strict:
                            sample_non_strict.append(f"{raw}→{canonical}")
                        self._add_violation(ViolationRecord(
                            rule_id=f"CODE_{cs_key}",
                            standard_ref=f"{cs['standard_id']} / {de}",
                            category="双口径值域代码",
                            severity="warning",
                            table_file=tbl.file_name,
                            visit_id=vid or "UNKNOWN",
                            field_name=f"{col}({label})",
                            observed_value=raw,
                            detail=f"非严格标准代码（语义可映射至 {cs['standard_id']} 代码 `{canonical}`）。",
                        ))
                    else:
                        invalid += 1
                        self._add_violation(ViolationRecord(
                            rule_id=f"CODE_{cs_key}",
                            standard_ref=f"{cs['standard_id']} / {de}",
                            category="双口径值域代码",
                            severity="violation",
                            table_file=tbl.file_name,
                            visit_id=vid or "UNKNOWN",
                            field_name=f"{col}({label})",
                            observed_value=raw,
                            detail=f"值 `{raw}` 既不符合 {cs['standard_id']} 严格代码，也无法语义映射至有效值域。",
                        ))

                total_non_empty += non_empty
                total_strict += strict_ok
                total_mappable += sem_ok

                field_results.append({
                    "table_file": tbl.file_name,
                    "ws445_part": tcfg["ws445_part"],
                    "field": col,
                    "de": de,
                    "label": label,
                    "code_system": cs_key,
                    "standard_id": cs["standard_id"],
                    "non_empty_count": non_empty,
                    "strict_code_count": strict_ok,
                    "strict_code_rate_pct": _pct(strict_ok, non_empty),
                    "semantic_mappable_count": sem_ok,
                    "semantic_mappable_rate_pct": _pct(sem_ok, non_empty),
                    "invalid_count": invalid,
                    "non_strict_mapping_examples": sample_non_strict,
                })

        # Aggregate rule summaries per code system
        by_cs: Dict[str, Dict[str, Any]] = {}
        for fr in field_results:
            k = fr["code_system"]
            agg = by_cs.setdefault(k, {
                "standard_id": fr["standard_id"],
                "name": self.code_systems[k]["name"],
                "checked": 0,
                "strict": 0,
                "mappable": 0,
                "invalid": 0,
            })
            agg["checked"] += fr["non_empty_count"]
            agg["strict"] += fr["strict_code_count"]
            agg["mappable"] += fr["semantic_mappable_count"]
            agg["invalid"] += fr["invalid_count"]

        for cs_key, agg in by_cs.items():
            impact = "rwe_critical" if agg["invalid"] > 0 else "etl_mappable"
            self._record_rule_summary(
                rule_id=f"CODE_{cs_key}",
                standard_ref=agg["standard_id"],
                category="双口径值域代码",
                title=f"{agg['name']}（严格代码率 vs 语义可映射率）",
                checked=agg["checked"],
                passed=agg["strict"],
                failed=agg["checked"] - agg["strict"],
                rwe_impact=impact,
                extra={
                    "strict_code_rate_pct": _pct(agg["strict"], agg["checked"]),
                    "semantic_mappable_count": agg["mappable"],
                    "semantic_mappable_rate_pct": _pct(agg["mappable"], agg["checked"]),
                    "unmappable_invalid_count": agg["invalid"],
                },
            )

        return {
            "overall_non_empty_checked": total_non_empty,
            "overall_strict_code_count": total_strict,
            "overall_strict_code_rate_pct": _pct(total_strict, total_non_empty),
            "overall_semantic_mappable_count": total_mappable,
            "overall_semantic_mappable_rate_pct": _pct(total_mappable, total_non_empty),
            "field_details": field_results,
        }

    def _check_clinical_code_formats_and_dicts(self) -> Dict[str, Any]:
        icd10_mode = "official_dictionary" if self.icd10_dict is not None else "format_regex_fallback"
        icd9_mode = "official_dictionary" if self.icd9_dict is not None else "format_regex_fallback"
        icd10_chk = icd10_ok = 0
        icd9_chk = icd9_ok = 0

        # ICD-10 check in inpatient_diagnosis
        diag_tbl = self.tables.get("inpatient_diagnosis")
        if diag_tbl and diag_tbl.exists and diag_tbl.rows:
            for r in diag_tbl.rows:
                code = r.get("diagnosis_code", "").strip()
                if not code:
                    continue
                icd10_chk += 1
                valid = (code in self.icd10_dict) if self.icd10_dict is not None else bool(ICD10_PATTERN.match(code))
                if valid:
                    icd10_ok += 1
                else:
                    self._add_violation(ViolationRecord(
                        rule_id="FMT_ICD10_DIAGNOSIS",
                        standard_ref="GB/T 14396 / WS 445.10 疾病编码",
                        category="医疗编码规范",
                        severity="violation",
                        table_file=diag_tbl.file_name,
                        visit_id=r.get("visit_source_concept_id", ""),
                        field_name="diagnosis_code",
                        observed_value=code,
                        detail=f"疾病编码 `{code}` 未通过 {icd10_mode} 校验。",
                    ))
            self._record_rule_summary(
                rule_id="FMT_ICD10_DIAGNOSIS",
                standard_ref="GB/T 14396 / WS 445.10",
                category="医疗编码规范",
                title=f"住院诊断 ICD-10 规范映射率（模式: {icd10_mode}）",
                checked=icd10_chk,
                passed=icd10_ok,
                failed=icd10_chk - icd10_ok,
                extra={"validation_mode": icd10_mode},
            )

        # Outpatient structured ICD-10 coverage check (outpatient_basic visits vs structured diagnosis code)
        op_basic = self.tables.get("outpatient_basic")
        op_visits = len(op_basic.rows) if (op_basic and op_basic.exists) else 0
        if op_visits > 0:
            # Current 17-table package has no structured outpatient diagnosis table
            for r in op_basic.rows:
                self._add_violation(ViolationRecord(
                    rule_id="CODE_OUTPATIENT_ICD_COVERAGE",
                    standard_ref="WS 445.2 / GB/T 14396 门诊结构化诊断编码",
                    category="医疗编码规范",
                    severity="warning",
                    table_file="门诊诊断(缺失结构化表)",
                    visit_id=r.get("visit_source_concept_id", ""),
                    field_name="diagnosis_code",
                    observed_value="<无门诊ICD编码表>",
                    detail="门诊就诊仅有门急诊病历自由文本诊断，缺少独立结构化 ICD-10 编码记录。",
                ))
            self._record_rule_summary(
                rule_id="CODE_OUTPATIENT_ICD_COVERAGE",
                standard_ref="WS 445.2 / GB/T 14396",
                category="医疗编码规范",
                title="门诊就诊结构化 ICD-10 诊断编码覆盖率",
                checked=op_visits,
                passed=0,
                failed=op_visits,
            )

        # ICD-9-CM-3 check in surgery_record
        surg_tbl = self.tables.get("surgery_record")
        if surg_tbl and surg_tbl.exists and surg_tbl.rows:
            for r in surg_tbl.rows:
                code = r.get("operation_code", "").strip()
                if not code:
                    continue
                icd9_chk += 1
                valid = (code in self.icd9_dict) if self.icd9_dict is not None else bool(ICD9CM3_PATTERN.match(code))
                if valid:
                    icd9_ok += 1
                else:
                    self._add_violation(ViolationRecord(
                        rule_id="FMT_ICD9CM3_SURGERY",
                        standard_ref="WS 445.5 / ICD-9-CM-3 手术编码",
                        category="医疗编码规范",
                        severity="violation",
                        table_file=surg_tbl.file_name,
                        visit_id=r.get("visit_source_concept_id", ""),
                        field_name="operation_code",
                        observed_value=code,
                        detail=f"手术操作编码 `{code}` 未通过 {icd9_mode} 校验。",
                    ))
            self._record_rule_summary(
                rule_id="FMT_ICD9CM3_SURGERY",
                standard_ref="WS 445.5 / ICD-9-CM-3",
                category="医疗编码规范",
                title=f"手术操作编码 ICD-9-CM-3 规范映射率（模式: {icd9_mode}）",
                checked=icd9_chk,
                passed=icd9_ok,
                failed=icd9_chk - icd9_ok,
                extra={"validation_mode": icd9_mode},
            )

        return {
            "icd10_validation_mode": icd10_mode,
            "inpatient_icd10_checked": icd10_chk,
            "inpatient_icd10_rate_pct": _pct(icd10_ok, icd10_chk),
            "outpatient_icd10_coverage_pct": 0.0 if op_visits > 0 else None,
            "icd9_validation_mode": icd9_mode,
            "surgery_icd9_checked": icd9_chk,
            "surgery_icd9_rate_pct": _pct(icd9_ok, icd9_chk),
        }

    # ------------------------------------------------------------------
    # 4. WS 445.10 Inpatient Front Page Logic Reconciliation
    # ------------------------------------------------------------------
    def _check_front_page_logic_ws445_10(self) -> Dict[str, Any]:
        tbl = self.tables.get("inpatient_front_page")
        if not tbl or not tbl.exists or not tbl.rows:
            return {"checked_rows": 0}

        tcfg = self.mapping_cfg["tables"]["inpatient_front_page"]
        top_cost_cols = tcfg["top_level_cost_cols"]
        sub_relations = tcfg["sub_cost_relations"]

        days_chk = days_ok = 0
        cost_chk = cost_ok = 0
        subcost_chk = subcost_ok = 0
        age_chk = age_ok = 0
        nb_chk = nb_ok = 0
        time_chk = time_ok = 0
        rescue_chk = rescue_ok = 0

        for r in tbl.rows:
            vid = r.get("visit_source_concept_id", "")
            bdt = parse_dt(r.get("birth_date", ""))
            adt = parse_dt(r.get("admission_date", ""))
            ddt = parse_dt(r.get("discharge_date", ""))
            qdt = parse_dt(r.get("quality_date", ""))

            # 4.1 Real admission days reconciliation (WS 445.10: calendar day diff, min 1 day)
            raw_days = parse_float(r.get("real_admission_days", ""))
            if adt and ddt and raw_days is not None:
                days_chk += 1
                cal_diff = (ddt.date() - adt.date()).days
                expected_days = max(1, cal_diff)
                if int(round(raw_days)) == expected_days:
                    days_ok += 1
                else:
                    self._add_violation(ViolationRecord(
                        rule_id="FP_ADMISSION_DAYS",
                        standard_ref="WS 445.10 / DE06.00.310.00",
                        category="病案首页逻辑勾稽",
                        severity="violation",
                        table_file=tbl.file_name,
                        visit_id=vid,
                        field_name="real_admission_days",
                        observed_value=r.get("real_admission_days", ""),
                        detail=f"入院 `{adt.strftime('%Y-%m-%d %H:%M')}` 至出院 `{ddt.strftime('%Y-%m-%d %H:%M')}`，按国标口径应计 {expected_days} 天（不足1天按1天计），实填 `{raw_days:g}` 天。",
                    ))

            # 4.2 Total cost == sum(top-level cost items) & selfpay <= total & non-negative
            # Only perform 24-item sum reconciliation when the front-page schema actually exports the full breakdown.
            present_cost_cols = [c for c in top_cost_cols if c in tbl.unique_headers]
            full_cost_breakdown = len(present_cost_cols) >= min(20, len(top_cost_cols))
            total_cost = parse_float(r.get("total_cost", ""))
            if total_cost is not None and full_cost_breakdown:
                cost_chk += 1
                sub_sum = 0.0
                neg_cols: List[str] = []
                for c in present_cost_cols:
                    v = parse_float(r.get(c, ""))
                    if v is not None:
                        if v < 0:
                            neg_cols.append(f"{c}={v}")
                        sub_sum += v
                selfpay = parse_float(r.get("selfpay_cost", ""))
                issues: List[str] = []
                if total_cost < 0:
                    issues.append(f"总费用为负({total_cost})")
                if neg_cols:
                    issues.append(f"分项存在负值({','.join(neg_cols)})")
                if selfpay is not None and selfpay > total_cost + 0.01:
                    issues.append(f"自付金额({selfpay})大于总费用({total_cost})")
                if abs(total_cost - sub_sum) > 0.05:
                    issues.append(f"总费用({total_cost:.2f}) ≠ 24项一级费用加和({sub_sum:.2f})，差额 {total_cost - sub_sum:+.2f}")
                if not issues:
                    cost_ok += 1
                else:
                    self._add_violation(ViolationRecord(
                        rule_id="FP_COST_RECONCILE",
                        standard_ref="WS 445.10 / DE07.00.010.00 费用勾稽",
                        category="病案首页逻辑勾稽",
                        severity="violation",
                        table_file=tbl.file_name,
                        visit_id=vid,
                        field_name="total_cost",
                        observed_value=f"{total_cost:.2f}",
                        detail="；".join(issues),
                    ))

            # 4.3 Sub-cost <= parent cost (e.g. anaes + operation <= operation_treat)
            for rel in sub_relations:
                pcol = rel["parent"]
                pval = parse_float(r.get(pcol, ""))
                cvals = [(c, parse_float(r.get(c, ""))) for c in rel["children"]]
                if pval is not None and any(v is not None for _, v in cvals):
                    subcost_chk += 1
                    csum = sum(v for _, v in cvals if v is not None)
                    if csum <= pval + 0.01:
                        subcost_ok += 1
                    else:
                        self._add_violation(ViolationRecord(
                            rule_id="FP_SUBCOST_HIERARCHY",
                            standard_ref="WS 445.10 费用子项包含关系",
                            category="病案首页逻辑勾稽",
                            severity="violation",
                            table_file=tbl.file_name,
                            visit_id=vid,
                            field_name=pcol,
                            observed_value=f"{pval:.2f} < sum({csum:.2f})",
                            detail=f"父项 `{pcol}`({pval:.2f}) 小于子项之和({csum:.2f})。",
                        ))

            # 4.4 Age consistency & Infant/Newborn conditional mandatory (WS 445.10)
            if bdt and adt:
                age_days = (adt.date() - bdt.date()).days
                age_years_floor = (
                    adt.year - bdt.year
                    - ((adt.month, adt.day) < (bdt.month, bdt.day))
                )
                raw_age = parse_float(r.get("age", ""))
                raw_inf = parse_float(r.get("infant_age", ""))
                nb_bw = parse_float(r.get("newborn_birth_weight", ""))
                nb_aw = parse_float(r.get("newborn_adm_weight", ""))

                age_chk += 1
                if age_days >= 365:
                    # >= 1 year old: age (years) should match within ±1 year tolerance for rounding
                    if raw_age is not None and abs(raw_age - age_years_floor) <= 1:
                        age_ok += 1
                    else:
                        self._add_violation(ViolationRecord(
                            rule_id="FP_AGE_CONSISTENCY",
                            standard_ref="WS 445.10 / DE02.01.026.00 年龄填报规范",
                            category="病案首页逻辑勾稽",
                            severity="violation",
                            table_file=tbl.file_name,
                            visit_id=vid,
                            field_name="age",
                            observed_value=r.get("age", "<空>"),
                            detail=f"出生日期 `{bdt.date()}` 至入院 `{adt.date()}` 为 {age_years_floor} 岁，但 `age` 实填 `{r.get('age', '<空>')}`。",
                        ))
                else:
                    # < 1 year old: WS 445.10 specifies age(years) blank/0 and infant_age filled
                    if (raw_age is None or raw_age == 0) and (raw_inf is not None and raw_inf > 0):
                        age_ok += 1
                    else:
                        self._add_violation(ViolationRecord(
                            rule_id="FP_AGE_CONSISTENCY",
                            standard_ref="WS 445.10 / DE02.01.026.00 不足1周岁年龄填报规范",
                            category="病案首页逻辑勾稽",
                            severity="violation",
                            table_file=tbl.file_name,
                            visit_id=vid,
                            field_name="age / infant_age",
                            observed_value=f"age={r.get('age','<空>')}, infant_age={r.get('infant_age','<空>')}",
                            detail=f"患儿入院时仅 {age_days} 天（不足1周岁），WS 445.10 规定应填报 `infant_age` 且不得将天数误填入 `age(岁)`（实填 age={r.get('age','<空>')}, infant_age={r.get('infant_age','<空>')}）。",
                        ))

                # Newborn <= 28 days: birth_weight & adm_weight are conditionally mandatory (100g-10000g)
                if 0 <= age_days <= 28:
                    nb_chk += 1
                    if (nb_bw is not None and 300 <= nb_bw <= 8000) and (nb_aw is not None and 300 <= nb_aw <= 8000):
                        nb_ok += 1
                    else:
                        self._add_violation(ViolationRecord(
                            rule_id="FP_NEWBORN_MANDATORY",
                            standard_ref="WS 445.10 / DE04.10.019.00 新生儿条件必填",
                            category="病案首页逻辑勾稽",
                            severity="violation",
                            table_file=tbl.file_name,
                            visit_id=vid,
                            field_name="newborn_birth_weight / newborn_adm_weight",
                            observed_value=f"birth_w={r.get('newborn_birth_weight','<空>')}, adm_w={r.get('newborn_adm_weight','<空>')}",
                            detail=f"患儿入院时日龄 {age_days} 天（≤28天新生儿），WS 445.10 要求必填新生儿出生体重与入院体重（克）。",
                        ))

            # 4.5 Timeline order: birth <= admission <= discharge <= quality_date
            if bdt and adt and ddt:
                time_chk += 1
                t_issues = []
                if bdt > adt:
                    t_issues.append("出生日期晚于入院日期")
                if adt > ddt:
                    t_issues.append("入院日期晚于出院日期")
                if qdt and qdt < adt:
                    t_issues.append("质控日期早于入院日期")
                if not t_issues:
                    time_ok += 1
                else:
                    self._add_violation(ViolationRecord(
                        rule_id="FP_TIMELINE_ORDER",
                        standard_ref="WS 445.10 时序逻辑",
                        category="病案首页逻辑勾稽",
                        severity="violation",
                        table_file=tbl.file_name,
                        visit_id=vid,
                        field_name="birth/admission/discharge/quality_date",
                        observed_value=f"{r.get('admission_date')} -> {r.get('discharge_date')}",
                        detail="；".join(t_issues),
                    ))

            # 4.6 Rescue success <= rescue times
            rt = parse_float(r.get("rescue_times", ""))
            rs = parse_float(r.get("rescue_success_times", ""))
            if rt is not None and rs is not None:
                rescue_chk += 1
                if 0 <= rs <= rt:
                    rescue_ok += 1
                else:
                    self._add_violation(ViolationRecord(
                        rule_id="FP_RESCUE_CONSISTENCY",
                        standard_ref="WS 445.10 抢救次数逻辑",
                        category="病案首页逻辑勾稽",
                        severity="violation",
                        table_file=tbl.file_name,
                        visit_id=vid,
                        field_name="rescue_times / rescue_success_times",
                        observed_value=f"success={rs:g} / total={rt:g}",
                        detail="抢救成功次数大于抢救次数或为负值。",
                    ))

        self._record_rule_summary("FP_ADMISSION_DAYS", "WS 445.10 / DE06.00.310.00", "病案首页逻辑勾稽", "实际住院天数与出入院日期勾稽", days_chk, days_ok, days_chk - days_ok, rwe_impact="admin_reference")
        self._record_rule_summary("FP_COST_RECONCILE", "WS 445.10 / DE07.00.010.00", "病案首页逻辑勾稽", "住院总费用与24项一级分项费用加和勾稽（HEOR专项）", cost_chk, cost_ok, cost_chk - cost_ok, rwe_impact="admin_reference")
        if subcost_chk:
            self._record_rule_summary("FP_SUBCOST_HIERARCHY", "WS 445.10", "病案首页逻辑勾稽", "费用子项不超过父项包含勾稽", subcost_chk, subcost_ok, subcost_chk - subcost_ok, rwe_impact="admin_reference")
        self._record_rule_summary("FP_AGE_CONSISTENCY", "WS 445.10 / DE02.01.026.00", "病案首页逻辑勾稽", "年龄（岁）与不足1周岁年龄规范填报勾稽", age_chk, age_ok, age_chk - age_ok, rwe_impact="rwe_critical")
        if nb_chk:
            self._record_rule_summary("FP_NEWBORN_MANDATORY", "WS 445.10 / DE04.10.019.00", "病案首页逻辑勾稽", "≤28天新生儿出生体重与入院体重条件必填", nb_chk, nb_ok, nb_chk - nb_ok, rwe_impact="rwe_critical")
        self._record_rule_summary("FP_TIMELINE_ORDER", "WS 445.10", "病案首页逻辑勾稽", "病案首页关键日期先后顺序校验", time_chk, time_ok, time_chk - time_ok, rwe_impact="rwe_critical")
        if rescue_chk:
            self._record_rule_summary("FP_RESCUE_CONSISTENCY", "WS 445.10", "病案首页逻辑勾稽", "抢救成功次数不大于抢救次数校验", rescue_chk, rescue_ok, rescue_chk - rescue_ok, rwe_impact="admin_reference")

        return {
            "checked_rows": len(tbl.rows),
            "admission_days_pass_rate_pct": _pct(days_ok, days_chk),
            "cost_reconcile_pass_rate_pct": _pct(cost_ok, cost_chk),
            "age_consistency_pass_rate_pct": _pct(age_ok, age_chk),
            "newborn_mandatory_pass_rate_pct": _pct(nb_ok, nb_chk),
        }

    # ------------------------------------------------------------------
    # 5. Cross-Table Consistency & 《病历书写基本规范》 Statutory Timeliness
    # ------------------------------------------------------------------
    def _check_cross_table_and_timeliness(self) -> Dict[str, Any]:
        fp_tbl = self.tables.get("inpatient_front_page")
        ib_tbl = self.tables.get("inpatient_basic")
        adm_by_vid: Dict[str, Tuple[Any, bool]] = {}
        dis_by_vid: Dict[str, Any] = {}
        fp_demo_by_vid: Dict[str, Dict[str, str]] = {}

        if fp_tbl and fp_tbl.exists:
            for r in fp_tbl.rows:
                vid = r.get("visit_source_concept_id", "")
                raw_adm = r.get("admission_date", "")
                adt = parse_dt(raw_adm)
                ddt = parse_dt(r.get("discharge_date", ""))
                if adt:
                    adm_by_vid[vid] = (adt, has_time_component(raw_adm))
                if ddt:
                    dis_by_vid[vid] = ddt
                fp_demo_by_vid[vid] = r

        # 5.1 Cross-table demographic consistency (inpatient_basic vs front_page)
        demo_chk = demo_ok = 0
        gender_cs = self.code_systems["GBT_2261_1_GENDER"]
        if ib_tbl and ib_tbl.exists and fp_demo_by_vid:
            for r in ib_tbl.rows:
                vid = r.get("visit_source_concept_id", "")
                if vid not in fp_demo_by_vid:
                    continue
                demo_chk += 1
                fp = fp_demo_by_vid[vid]
                _, g1 = normalize_code_value(gender_cs, r.get("gender_source_value", ""))
                _, g2 = normalize_code_value(gender_cs, fp.get("gender_source_value", ""))
                b1 = parse_dt(r.get("birthday", ""))
                b2 = parse_dt(fp.get("birth_date", ""))
                mismatches = []
                if g1 and g2 and g1 != g2:
                    mismatches.append(f"性别不一致(基本表={r.get('gender_source_value')}, 首页={fp.get('gender_source_value')})")
                if b1 and b2 and b1.date() != b2.date():
                    mismatches.append(f"出生日期不一致(基本表={b1.date()}, 首页={b2.date()})")
                if not mismatches:
                    demo_ok += 1
                else:
                    self._add_violation(ViolationRecord(
                        rule_id="XTABLE_DEMOGRAPHIC_CONSISTENCY",
                        standard_ref="WS 445.10 跨表人口学一致性",
                        category="跨表一致性",
                        severity="violation",
                        table_file="病案首页.csv ↔ 住院患者基本信息.csv",
                        visit_id=vid,
                        field_name="gender / birth_date",
                        observed_value="; ".join(mismatches),
                        detail="同一住院号在基本表与病案首页中的人口学信息不一致。",
                    ))
        self._record_rule_summary(
            "XTABLE_DEMOGRAPHIC_CONSISTENCY", "WS 445.10", "跨表一致性",
            "住院基本信息表与病案首页性别/出生日期一致性", demo_chk, demo_ok, demo_chk - demo_ok
        )

        # 5.2 Statutory timeliness: Admission Note <= 24h, First Course <= 8h
        adm_tbl = self.tables.get("admission_note")
        adm_24_chk = adm_24_ok = 0
        if adm_tbl and adm_tbl.exists and adm_by_vid:
            earliest_by_vid: Dict[str, Tuple[Any, bool]] = {}
            for r in adm_tbl.rows:
                vid = r.get("visit_source_concept_id", "")
                raw_nd = r.get("note_date", "")
                ndt = parse_dt(raw_nd)
                if vid and ndt:
                    if vid not in earliest_by_vid or ndt < earliest_by_vid[vid][0]:
                        earliest_by_vid[vid] = (ndt, has_time_component(raw_nd))
            for vid, (adt, adm_has_t) in adm_by_vid.items():
                adm_24_chk += 1
                rec_n = earliest_by_vid.get(vid)
                if rec_n is None:
                    self._add_violation(ViolationRecord(
                        rule_id="TIME_ADMISSION_NOTE_24H",
                        standard_ref="《病历书写基本规范》第18条 / WS 445.12",
                        category="病历书写时限规范",
                        severity="violation",
                        table_file="入院记录.csv",
                        visit_id=vid,
                        field_name="note_date",
                        observed_value="<缺失入院记录>",
                        detail="住院病案首页存在该就诊，但入院记录表中完全缺失该就诊记录。",
                    ))
                else:
                    ndt, note_has_t = rec_n
                    if not (adm_has_t and note_has_t):
                        day_diff = (ndt.date() - adt.date()).days
                        ok_24 = (0 <= day_diff <= 1)
                        obs_str = f"{day_diff:+d}d (日期精度)"
                    else:
                        hrs = (ndt - adt).total_seconds() / 3600.0
                        ok_24 = (-1.0 <= hrs <= 24.0)
                        obs_str = f"{hrs:+.1f}h"
                    if ok_24:
                        adm_24_ok += 1
                    else:
                        self._add_violation(ViolationRecord(
                            rule_id="TIME_ADMISSION_NOTE_24H",
                            standard_ref="《病历书写基本规范》第18条 / WS 445.12",
                            category="病历书写时限规范",
                            severity="violation",
                            table_file="入院记录.csv",
                            visit_id=vid,
                            field_name="note_date",
                            observed_value=obs_str,
                            detail=f"入院记录书写时间({ndt})距入院({adt})为 {obs_str}，超出规范24小时时限。",
                        ))
        self._record_rule_summary(
            "TIME_ADMISSION_NOTE_24H", "《病历书写基本规范》第18条 / WS 445.12", "病历书写时限规范",
            "住院入院记录完整性及入院24小时内完成时限（医院质控参考）", adm_24_chk, adm_24_ok, adm_24_chk - adm_24_ok,
            rwe_impact="admin_reference",
        )

        fc_tbl = self.tables.get("first_course_note")
        fc_8_chk = fc_8_ok = 0
        if fc_tbl and fc_tbl.exists and adm_by_vid:
            fc_by_vid: Dict[str, Tuple[Any, bool]] = {}
            for r in fc_tbl.rows:
                vid = r.get("visit_source_concept_id", "")
                raw_nd = r.get("note_date", "")
                ndt = parse_dt(raw_nd)
                if vid and ndt and (vid not in fc_by_vid or ndt < fc_by_vid[vid][0]):
                    fc_by_vid[vid] = (ndt, has_time_component(raw_nd))
            for vid, (adt, adm_has_t) in adm_by_vid.items():
                fc_8_chk += 1
                rec_fc = fc_by_vid.get(vid)
                if rec_fc is None:
                    self._add_violation(ViolationRecord(
                        rule_id="TIME_FIRST_COURSE_8H",
                        standard_ref="《病历书写基本规范》第22条 / WS 445.13",
                        category="病历书写时限规范",
                        severity="violation",
                        table_file="首次病程记录.csv",
                        visit_id=vid,
                        field_name="note_date",
                        observed_value="<缺失首次病程记录>",
                        detail="住院病案首页存在该就诊，但首次病程记录表中缺失记录。",
                    ))
                else:
                    ndt, note_has_t = rec_fc
                    if not (adm_has_t and note_has_t):
                        day_diff = (ndt.date() - adt.date()).days
                        ok_8 = (day_diff == 0)
                        obs_str = f"{day_diff:+d}d (日期精度)"
                    else:
                        hrs = (ndt - adt).total_seconds() / 3600.0
                        ok_8 = (-1.0 <= hrs <= 8.0)
                        obs_str = f"{hrs:+.1f}h"
                    if ok_8:
                        fc_8_ok += 1
                    else:
                        self._add_violation(ViolationRecord(
                            rule_id="TIME_FIRST_COURSE_8H",
                            standard_ref="《病历书写基本规范》第22条 / WS 445.13",
                            category="病历书写时限规范",
                            severity="violation",
                            table_file="首次病程记录.csv",
                            visit_id=vid,
                            field_name="note_date",
                            observed_value=obs_str,
                            detail=f"首次病程记录时间({ndt})距入院({adt})为 {obs_str}，超出规范8小时时限。",
                        ))
        self._record_rule_summary(
            "TIME_FIRST_COURSE_8H", "《病历书写基本规范》第22条 / WS 445.13", "病历书写时限规范",
            "住院首次病程完整性及入院8小时内完成时限（医院质控参考）", fc_8_chk, fc_8_ok, fc_8_chk - fc_8_ok,
            rwe_impact="admin_reference",
        )

        # 5.3 Order start <= end & Lab report >= receiving (date-precision-aware to prevent 00:00 false inversions)
        ord_chk = ord_ok = 0
        for tkey, s_col, e_col in [
            ("inpatient_drug_order", "drug_exposure_start_date", "drug_exposure_end_date"),
            ("outpatient_drug_order", "drug_exposure_start_date", "drug_exposure_end_date"),
            ("outpatient_non_drug_order", "order_start_date", "order_end_date"),
        ]:
            t = self.tables.get(tkey)
            if not t or not t.exists:
                continue
            for r in t.rows:
                raw_s, raw_e = r.get(s_col, ""), r.get(e_col, "")
                sd = parse_dt(raw_s)
                ed = parse_dt(raw_e)
                if sd and ed:
                    ord_chk += 1
                    if has_time_component(raw_s) and has_time_component(raw_e):
                        valid_ord = (ed >= sd)
                    else:
                        valid_ord = (ed.date() >= sd.date())
                    if valid_ord:
                        ord_ok += 1
                    else:
                        self._add_violation(ViolationRecord(
                            rule_id="TIME_ORDER_START_END",
                            standard_ref="WS 445.14 医嘱时序规范",
                            category="病历书写时限规范",
                            severity="violation",
                            table_file=t.file_name,
                            visit_id=r.get("visit_source_concept_id", ""),
                            field_name=f"{s_col} / {e_col}",
                            observed_value=f"{raw_s.strip()} > {raw_e.strip()}",
                            detail="医嘱结束时间早于开始时间。",
                        ))
        self._record_rule_summary(
            "TIME_ORDER_START_END", "WS 445.14", "病历书写时限规范",
            "医嘱结束时间不早于开始时间", ord_chk, ord_ok, ord_chk - ord_ok
        )

        lab_t_chk = lab_t_ok = 0
        for tkey in ("inpatient_lab", "outpatient_lab"):
            t = self.tables.get(tkey)
            if not t or not t.exists:
                continue
            for r in t.rows:
                raw_rd, raw_rp = r.get("receiving_date", ""), r.get("report_date", "")
                rd = parse_dt(raw_rd)
                rp = parse_dt(raw_rp)
                if rd and rp:
                    lab_t_chk += 1
                    if has_time_component(raw_rd) and has_time_component(raw_rp):
                        valid_lab = (rp >= rd)
                    else:
                        valid_lab = (rp.date() >= rd.date())
                    if valid_lab:
                        lab_t_ok += 1
                    else:
                        self._add_violation(ViolationRecord(
                            rule_id="TIME_LAB_REPORT_ORDER",
                            standard_ref="WS 445.4 检验报告时序规范",
                            category="病历书写时限规范",
                            severity="violation",
                            table_file=t.file_name,
                            visit_id=r.get("visit_source_concept_id", ""),
                            field_name="receiving_date / report_date",
                            observed_value=f"{raw_rd.strip()} > {raw_rp.strip()}",
                            detail="检验报告时间早于标本接收时间。",
                        ))
        self._record_rule_summary(
            "TIME_LAB_REPORT_ORDER", "WS 445.4", "病历书写时限规范",
            "检验报告时间不早于标本接收时间", lab_t_chk, lab_t_ok, lab_t_chk - lab_t_ok
        )

        return {
            "demographic_consistency_pct": _pct(demo_ok, demo_chk),
            "admission_note_24h_pct": _pct(adm_24_ok, adm_24_chk),
            "first_course_8h_pct": _pct(fc_8_ok, fc_8_chk),
            "order_time_order_pct": _pct(ord_ok, ord_chk),
            "lab_report_time_order_pct": _pct(lab_t_ok, lab_t_chk),
        }

    # ------------------------------------------------------------------
    # 6. Required EMR Sections, Duplicate note_ids, Lab Reference Range, Dirty Templates
    # ------------------------------------------------------------------
    def _check_sections_and_record_structure(self) -> Dict[str, Any]:
        # 6.1 Required sections per visit in outpatient_emr & admission_note
        sec_chk = sec_ok = 0
        for tkey, std_ref in [
            ("outpatient_emr", "WS 445.2 门急诊病历必选章节"),
            ("admission_note", "WS 445.12 入院记录必选章节"),
        ]:
            t = self.tables.get(tkey)
            tcfg = self.mapping_cfg["tables"][tkey]
            req_secs = tcfg.get("required_sections", [])
            if not t or not t.exists or not req_secs:
                continue
            by_visit: Dict[str, set] = defaultdict(set)
            for r in t.rows:
                vid = r.get("visit_source_concept_id", "")
                sn = r.get("section_name", "").strip()
                st = r.get("section_text", "").strip()
                if vid and sn and st and st not in ("-", "--"):
                    by_visit[vid].add(sn)
            for vid, present in by_visit.items():
                for rs in req_secs:
                    sec_chk += 1
                    if rs in present:
                        sec_ok += 1
                    else:
                        self._add_violation(ViolationRecord(
                            rule_id="EMR_REQUIRED_SECTIONS",
                            standard_ref=std_ref,
                            category="病历结构规范",
                            severity="violation",
                            table_file=t.file_name,
                            visit_id=vid,
                            field_name=f"section:{rs}",
                            observed_value="<缺失或空正文>",
                            detail=f"该就诊在 `{t.file_name}` 中缺失必选章节 `{rs}`。",
                        ))
        self._record_rule_summary(
            "EMR_REQUIRED_SECTIONS", "WS 445.2 / WS 445.12", "病历结构规范",
            "门急诊病历与入院记录必选章节完备率", sec_chk, sec_ok, sec_chk - sec_ok
        )

        # 6.2 Cross-table duplicate note_id between course_note and admission_note / first_course_note
        cn = self.tables.get("course_note")
        an = self.tables.get("admission_note")
        fc = self.tables.get("first_course_note")
        dup_note_chk = 0
        dup_note_fail = 0
        if cn and cn.exists:
            cn_ids = {r.get("note_id", ""): r.get("visit_source_concept_id", "") for r in cn.rows if r.get("note_id", "")}
            for other_tbl in (an, fc):
                if not other_tbl or not other_tbl.exists:
                    continue
                other_ids = {r.get("note_id", "") for r in other_tbl.rows if r.get("note_id", "")}
                for nid in sorted(other_ids):
                    dup_note_chk += 1
                    if nid in cn_ids:
                        dup_note_fail += 1
                        self._add_violation(ViolationRecord(
                            rule_id="EMR_CROSS_TABLE_DUP_NOTE_ID",
                            standard_ref="WS 445.12 / WS 445.13 文书唯一性",
                            category="病历结构规范",
                            severity="warning",
                            table_file=f"{other_tbl.file_name} ↔ {cn.file_name}",
                            visit_id=cn_ids[nid],
                            field_name="note_id",
                            observed_value=nid,
                            detail=f"文书 `note_id={nid}` 同时出现在 `{other_tbl.file_name}` 与 `{cn.file_name}` 中，存在跨表重复归档。",
                        ))
        self._record_rule_summary(
            "EMR_CROSS_TABLE_DUP_NOTE_ID", "WS 445.12 / WS 445.13", "病历结构规范",
            "入院/首程文书与综合病程表无 note_id 跨表重复",
            dup_note_chk, dup_note_chk - dup_note_fail, dup_note_fail,
        )

        # 6.3 Lab reference range numeric validity (WS 445.4)
        rng_chk = rng_ok = 0
        for tkey in ("inpatient_lab", "outpatient_lab"):
            t = self.tables.get(tkey)
            if not t or not t.exists:
                continue
            for r in t.rows:
                lo = r.get("range_low", "").strip()
                hi = r.get("range_high", "").strip()
                if not lo and not hi:
                    continue
                rng_chk += 1
                lo_num = parse_float(lo) if NUMERIC_PATTERN.match(lo) else None
                hi_num = parse_float(hi) if NUMERIC_PATTERN.match(hi) else None
                if (lo and lo_num is None) or (hi and hi_num is None):
                    self._add_violation(ViolationRecord(
                        rule_id="WS445_4_LAB_REF_RANGE",
                        standard_ref="WS 445.4 检验参考范围上下限规范",
                        category="检验数据规范",
                        severity="violation",
                        table_file=t.file_name,
                        visit_id=r.get("visit_source_concept_id", ""),
                        field_name="range_low / range_high",
                        observed_value=f"low='{lo}', high='{hi}'",
                        detail=f"检验项目 `{r.get('measurement_name','')}` 的参考值上下限字段混入非数值字符串（如整段区间或文字）。",
                    ))
                elif lo_num is not None and hi_num is not None and lo_num > hi_num:
                    self._add_violation(ViolationRecord(
                        rule_id="WS445_4_LAB_REF_RANGE",
                        standard_ref="WS 445.4 检验参考范围上下限规范",
                        category="检验数据规范",
                        severity="violation",
                        table_file=t.file_name,
                        visit_id=r.get("visit_source_concept_id", ""),
                        field_name="range_low / range_high",
                        observed_value=f"low={lo_num} > high={hi_num}",
                        detail="检验参考范围下限大于上限。",
                    ))
                else:
                    rng_ok += 1
        self._record_rule_summary(
            "WS445_4_LAB_REF_RANGE", "WS 445.4", "检验数据规范",
            "检验参考范围 range_low / range_high 数值边界合法率", rng_chk, rng_ok, rng_chk - rng_ok
        )

        # 6.4 Dirty / deprecated template titles (deduplicated per visit + title for RWE readability)
        tpl_chk = tpl_ok = 0
        seen_dirty_tpl: set = set()
        for tkey in ("outpatient_emr", "course_note", "first_course_note"):
            t = self.tables.get(tkey)
            if not t or not t.exists:
                continue
            seen_visit_title: set = set()
            for r in t.rows:
                vid = r.get("visit_source_concept_id", "")
                title = r.get("note_title", "").strip()
                if not title:
                    continue
                pair = (t.file_name, vid, title)
                if pair in seen_visit_title:
                    continue
                seen_visit_title.add(pair)
                tpl_chk += 1
                if any(kw in title for kw in DIRTY_TEMPLATE_KEYWORDS):
                    if pair not in seen_dirty_tpl:
                        seen_dirty_tpl.add(pair)
                        self._add_violation(ViolationRecord(
                            rule_id="EMR_DIRTY_TEMPLATE_TITLE",
                            standard_ref="工程质控口径（病历标题规范）",
                            category="病历结构规范",
                            severity="info",
                            table_file=t.file_name,
                            visit_id=vid,
                            field_name="note_title",
                            observed_value=title,
                            detail=f"该就诊病历标题包含停用/测试模板标识 `{title}`（已按就诊去重提示；正文临床内容仍有效）。",
                        ))
                else:
                    tpl_ok += 1
        self._record_rule_summary(
            "EMR_DIRTY_TEMPLATE_TITLE", "工程质控口径（病历标题规范）", "病历结构规范",
            "病历文书无停用/测试模板标题污染率（按就诊去重，医院质控参考）", tpl_chk, tpl_ok, tpl_chk - tpl_ok,
            rwe_impact="admin_reference",
        )

        return {
            "required_sections_pass_rate_pct": _pct(sec_ok, sec_chk),
            "cross_table_dup_note_ids": dup_note_fail,
            "lab_ref_range_valid_pct": _pct(rng_ok, rng_chk),
            "clean_template_title_pct": _pct(tpl_ok, tpl_chk),
        }

    # ------------------------------------------------------------------
    # 7. GB/T 36344 Universal Quality Checks (Duplicates, Orphan FKs, Inpatient Visit Window)
    # ------------------------------------------------------------------
    def _check_gbt36344_universal_quality(self) -> Dict[str, Any]:
        # 7.1 Exact duplicate row ratio across all 17 tables (Uniqueness)
        total_rows = 0
        total_dup_rows = 0
        dup_by_table: List[Dict[str, Any]] = []
        for tkey, tbl in self.tables.items():
            if not tbl.exists:
                continue
            seen: set = set()
            table_dups = 0
            vkey = self.mapping_cfg["tables"][tkey].get("visit_key", "")
            for r in tbl.rows:
                sig = tuple(r.get(c, "") for c in tbl.unique_headers)
                if sig in seen:
                    table_dups += 1
                    self._add_violation(ViolationRecord(
                        rule_id="GBT36344_DUPLICATE_ROWS",
                        standard_ref="GB/T 36344-2018 唯一性（重复行）",
                        category="GB/T 36344 通用质量",
                        severity="warning",
                        table_file=tbl.file_name,
                        visit_id=r.get(vkey, "") if vkey else "UNKNOWN",
                        field_name="FULL_ROW",
                        observed_value="完全重复行",
                        detail=f"表 `{tbl.file_name}` 中存在内容完全一致的重复记录行。",
                    ))
                else:
                    seen.add(sig)
            total_rows += len(tbl.rows)
            total_dup_rows += table_dups
            if table_dups > 0:
                dup_by_table.append({
                    "table_file": tbl.file_name,
                    "row_count": len(tbl.rows),
                    "duplicate_rows": table_dups,
                    "duplicate_rate_pct": _pct(table_dups, len(tbl.rows)),
                })

        self._record_rule_summary(
            rule_id="GBT36344_DUPLICATE_ROWS",
            standard_ref="GB/T 36344-2018 唯一性",
            category="GB/T 36344 通用质量",
            title="全17表表内无完全重复行率",
            checked=total_rows,
            passed=total_rows - total_dup_rows,
            failed=total_dup_rows,
            extra={"duplicate_rate_pct": _pct(total_dup_rows, total_rows)},
        )

        # 7.2 Cross-table foreign key orphan record ratio (Consistency)
        master_visits: set = set()
        master_persons: set = set()
        for mkey in ("inpatient_basic", "outpatient_basic"):
            mt = self.tables.get(mkey)
            if mt and mt.exists:
                for r in mt.rows:
                    if r.get("visit_source_concept_id", "").strip():
                        master_visits.add(r["visit_source_concept_id"].strip())
                    if r.get("person_id", "").strip():
                        master_persons.add(r["person_id"].strip())

        fk_checked = 0
        fk_orphans = 0
        for tkey, tbl in self.tables.items():
            if tkey in ("inpatient_basic", "outpatient_basic") or not tbl.exists:
                continue
            vkey = self.mapping_cfg["tables"][tkey].get("visit_key", "")
            has_pid = "person_id" in tbl.unique_headers
            for r in tbl.rows:
                vid = r.get(vkey, "").strip() if vkey else ""
                if vid:
                    fk_checked += 1
                    if vid not in master_visits:
                        fk_orphans += 1
                        self._add_violation(ViolationRecord(
                            rule_id="GBT36344_ORPHAN_FK",
                            standard_ref="GB/T 36344-2018 一致性（外键孤儿记录）",
                            category="GB/T 36344 通用质量",
                            severity="violation",
                            table_file=tbl.file_name,
                            visit_id=vid,
                            field_name=vkey,
                            observed_value=vid,
                            detail=f"明细表外键 `{vkey}={vid}` 在住院/门诊患者基本信息主表中无对应父记录。",
                        ))
                if has_pid and r.get("person_id", "").strip():
                    pid = r["person_id"].strip()
                    fk_checked += 1
                    if pid not in master_persons:
                        fk_orphans += 1
                        self._add_violation(ViolationRecord(
                            rule_id="GBT36344_ORPHAN_FK",
                            standard_ref="GB/T 36344-2018 一致性（外键孤儿记录）",
                            category="GB/T 36344 通用质量",
                            severity="violation",
                            table_file=tbl.file_name,
                            visit_id=vid or "UNKNOWN",
                            field_name="person_id",
                            observed_value=pid,
                            detail=f"明细表 `person_id={pid}` 在住院/门诊患者基本信息主表中无对应患者。",
                        ))

        self._record_rule_summary(
            rule_id="GBT36344_ORPHAN_FK",
            standard_ref="GB/T 36344-2018 一致性",
            category="GB/T 36344 通用质量",
            title="跨表外键非孤儿记录率（visit_id / person_id）",
            checked=fk_checked,
            passed=fk_checked - fk_orphans,
            failed=fk_orphans,
            extra={"orphan_rate_pct": _pct(fk_orphans, fk_checked)},
        )

        # 7.3 Inpatient events within [admission_date, discharge_date] window (Timeliness/Accuracy)
        fp_tbl = self.tables.get("inpatient_front_page")
        windows: Dict[str, Tuple[Any, Any, bool, bool]] = {}
        if fp_tbl and fp_tbl.exists:
            for r in fp_tbl.rows:
                vid = r.get("visit_source_concept_id", "").strip()
                raw_adm = r.get("admission_date", "")
                raw_dis = r.get("discharge_date", "")
                adt = parse_dt(raw_adm)
                ddt = parse_dt(raw_dis)
                if vid and adt and ddt:
                    windows[vid] = (adt, ddt, has_time_component(raw_adm), has_time_component(raw_dis))

        win_checked = 0
        win_passed = 0
        event_specs = [
            ("inpatient_lab", "measurement_date", False),
            ("inpatient_lab", "report_date", False),
            ("inpatient_drug_order", "drug_exposure_start_date", False),
            ("admission_note", "note_date", False),
            ("first_course_note", "note_date", False),
            ("course_note", "note_date", False),
            ("surgery_record", "operation_date", True),  # often date-only 00:00:00
            ("discharge_note", "note_date", False),
        ]
        for tkey, dcol, date_only_tol in event_specs:
            tbl = self.tables.get(tkey)
            if not tbl or not tbl.exists:
                continue
            for r in tbl.rows:
                vid = r.get("visit_source_concept_id", "").strip()
                if vid not in windows:
                    continue
                raw_edt = r.get(dcol, "")
                edt = parse_dt(raw_edt)
                if not edt:
                    continue
                win_checked += 1
                adt, ddt, adm_has_t, dis_has_t = windows[vid]
                evt_has_t = has_time_component(raw_edt)
                low_ok = (adt <= edt) if (not date_only_tol and adm_has_t and evt_has_t) else (adt.date() <= edt.date())
                high_ok = (edt <= ddt) if (not date_only_tol and dis_has_t and evt_has_t) else (edt.date() <= ddt.date())
                ok = low_ok and high_ok
                if ok:
                    win_passed += 1
                else:
                    rel = "早于入院时间" if edt < adt else "晚于出院时间（出院后补录/越界）"
                    ctx = r.get("note_title", r.get("measurement_name", r.get("drug_name", r.get("operation_name", ""))))
                    self._add_violation(ViolationRecord(
                        rule_id="GBT36344_INPATIENT_VISIT_WINDOW",
                        standard_ref="GB/T 36344-2018 时效性与准确性（就诊窗）",
                        category="GB/T 36344 通用质量",
                        severity="warning",
                        table_file=tbl.file_name,
                        visit_id=vid,
                        field_name=dcol,
                        observed_value=f"{edt.strftime('%Y-%m-%d %H:%M')} (窗: {adt.strftime('%m-%d %H:%M')}~{ddt.strftime('%m-%d %H:%M')})",
                        detail=f"事件 `{ctx[:30]}` 时间 {rel}。",
                    ))

        self._record_rule_summary(
            rule_id="GBT36344_INPATIENT_VISIT_WINDOW",
            standard_ref="GB/T 36344-2018 时效性与准确性",
            category="GB/T 36344 通用质量",
            title="住院诊疗事件落在 [入院时间, 出院时间] 就诊窗内率（文书补录属行政参考）",
            checked=win_checked,
            passed=win_passed,
            failed=win_checked - win_passed,
            rwe_impact="admin_reference",
        )

        return {
            "total_rows_scanned": total_rows,
            "exact_duplicate_rows": total_dup_rows,
            "duplicate_row_rate_pct": _pct(total_dup_rows, total_rows),
            "duplicate_by_table": dup_by_table,
            "fk_references_checked": fk_checked,
            "fk_orphan_records": fk_orphans,
            "fk_orphan_rate_pct": _pct(fk_orphans, fk_checked),
            "inpatient_window_events_checked": win_checked,
            "inpatient_window_in_range": win_passed,
            "inpatient_window_pass_rate_pct": _pct(win_passed, win_checked),
        }

    # ------------------------------------------------------------------
    # 8. Quantitative Lab Triad Completeness (Value + Unit + Valid Numeric Reference Range)
    # ------------------------------------------------------------------
    def _check_lab_triad_completeness(self) -> Dict[str, Any]:
        checked = 0
        passed = 0
        by_table: Dict[str, Dict[str, Any]] = {}
        for tkey in ("inpatient_lab", "outpatient_lab"):
            tbl = self.tables.get(tkey)
            if not tbl or not tbl.exists:
                continue
            t_chk = t_ok = 0
            for r in tbl.rows:
                val_num = r.get("value_as_number", "").strip()
                val_src = r.get("value_source_value", "").strip()
                is_quant = bool(val_num) or bool(NUMERIC_PATTERN.match(val_src))
                if not is_quant:
                    continue
                t_chk += 1
                checked += 1
                unit = r.get("unit_source_value", "").strip()
                lo = r.get("range_low", "").strip()
                hi = r.get("range_high", "").strip()
                lo_ok = bool(lo and NUMERIC_PATTERN.match(lo))
                hi_ok = bool(hi and NUMERIC_PATTERN.match(hi))
                unit_ok = bool(unit and unit not in ("/", "-", "--"))
                ref_ok = (lo_ok or hi_ok) and (not lo or lo_ok) and (not hi or hi_ok)
                if unit_ok and ref_ok:
                    t_ok += 1
                    passed += 1
                else:
                    missing_parts = []
                    if not unit_ok:
                        missing_parts.append(f"单位无效('{unit}')")
                    if not ref_ok:
                        missing_parts.append(f"参考区间非规范数值(low='{lo}',high='{hi}')")
                    val_disp = val_src or val_num
                    self._add_violation(ViolationRecord(
                        rule_id="WS445_4_LAB_TRIAD_COMPLETENESS",
                        standard_ref="WS 445.4 / 临床检验数据质控",
                        category="医疗编码规范",
                        severity="violation",
                        table_file=tbl.file_name,
                        visit_id=r.get("visit_source_concept_id", ""),
                        field_name="value / unit / range_low~high",
                        observed_value=f"val={val_disp}, unit={unit}, ref={lo}~{hi}",
                        detail=f"定量检验项目 `{r.get('measurement_name','')}` 缺少完整三要素：" + "；".join(missing_parts),
                    ))
            by_table[tbl.file_name] = {
                "quantitative_rows": t_chk,
                "triad_complete_rows": t_ok,
                "triad_complete_rate_pct": _pct(t_ok, t_chk),
            }

        self._record_rule_summary(
            rule_id="WS445_4_LAB_TRIAD_COMPLETENESS",
            standard_ref="WS 445.4 / 临床检验数据质控",
            category="医疗编码规范",
            title="定量检验（数值 + 有效单位 + 合法数值参考区间）三要素联合齐全率",
            checked=checked,
            passed=passed,
            failed=checked - passed,
        )
        return {
            "quantitative_rows_checked": checked,
            "triad_complete_rows": passed,
            "triad_complete_rate_pct": _pct(passed, checked),
            "by_table": by_table,
        }

    # ------------------------------------------------------------------
    # 9. Meaningless Placeholder Ratio (e.g. "其他", "详查病历", "暂无更新", "主诉：-", "null")
    # ------------------------------------------------------------------
    def _check_meaningless_placeholders(self) -> Dict[str, Any]:
        checked = 0
        hits = 0
        hit_breakdown: Dict[str, int] = defaultdict(int)
        clinical_text_cols = {"section_text", "note_text", "treatment_process", "discharge_situation", "admission_diagnosis", "discharge_diagnosis", "check_result"}

        for tkey, tbl in self.tables.items():
            if not tbl.exists:
                continue
            tcfg = self.mapping_cfg["tables"][tkey]
            vkey = tcfg.get("visit_key", "")
            sens_cols = {f["col"] for f in tcfg.get("required_fields", []) if f.get("sensitive")}
            sens_sections = set(tcfg.get("sensitive_sections", []))
            req_cols = {f["col"] for f in tcfg.get("required_fields", []) if not f.get("sensitive")}
            target_cols = req_cols | (clinical_text_cols & set(tbl.unique_headers))

            for r in tbl.rows:
                vid = r.get(vkey, "") if vkey else ""
                for col in sorted(target_cols):
                    if col in sens_cols:
                        continue
                    if col == "section_text" and r.get("section_name", "").strip() in sens_sections:
                        continue
                    val = r.get(col, "").strip()
                    if not val:
                        continue
                    checked += 1
                    low = val.lower()
                    matched_label: Optional[str] = None
                    if val in EXACT_PLACEHOLDERS or low in EXACT_PLACEHOLDERS:
                        matched_label = val
                    elif col in clinical_text_cols:
                        for lbl, pat in EMBEDDED_PLACEHOLDER_PATTERNS:
                            if pat.search(val):
                                matched_label = lbl
                                break
                    if matched_label:
                        hits += 1
                        hit_breakdown[matched_label] += 1
                        self._add_violation(ViolationRecord(
                            rule_id="MED_MEANINGLESS_PLACEHOLDERS",
                            standard_ref="工程质控口径 / GB/T 36344 准确性",
                            category="医疗编码规范",
                            severity="warning",
                            table_file=tbl.file_name,
                            visit_id=vid or "UNKNOWN",
                            field_name=f"{col}({r.get('section_name','')})" if col == "section_text" else col,
                            observed_value=matched_label,
                            detail=f"字段包含无临床信息量的占位/套话 `{matched_label}`。",
                        ))

        self._record_rule_summary(
            rule_id="MED_MEANINGLESS_PLACEHOLDERS",
            standard_ref="工程质控口径 / GB/T 36344 准确性",
            category="医疗编码规范",
            title="核心临床字段无无意义占位符（洁净率）",
            checked=checked,
            passed=checked - hits,
            failed=hits,
            extra={"placeholder_rate_pct": _pct(hits, checked), "hit_breakdown": dict(hit_breakdown)},
        )
        return {
            "clinical_values_checked": checked,
            "placeholder_hits": hits,
            "placeholder_rate_pct": _pct(hits, checked),
            "clean_rate_pct": _pct(checked - hits, checked),
            "hit_breakdown": dict(hit_breakdown),
        }

    # ------------------------------------------------------------------
    # 9b. Generic RWE Audit Fitness-for-Use Checks (NMPA RWD Guidance)
    #     (No study-specific sex/age/disease protocol hardcoded; protocol slot reserved)
    # ------------------------------------------------------------------
    def _check_rwe_fitness_for_use(self) -> Dict[str, Any]:
        fp_tbl = self.tables.get("inpatient_front_page")
        surg_tbl = self.tables.get("surgery_record")
        in_lab_tbl = self.tables.get("inpatient_lab")
        dis_tbl = self.tables.get("discharge_note")
        adm_tbl = self.tables.get("admission_note")
        cn_tbl = self.tables.get("course_note")

        surg_visits = {r.get("visit_source_concept_id", "").strip() for r in (surg_tbl.rows if surg_tbl and surg_tbl.exists else [])}
        in_lab_visits = {r.get("visit_source_concept_id", "").strip() for r in (in_lab_tbl.rows if in_lab_tbl and in_lab_tbl.exists else [])}
        adm_visits = {r.get("visit_source_concept_id", "").strip() for r in (adm_tbl.rows if adm_tbl and adm_tbl.exists else [])}
        cn_visits = {r.get("visit_source_concept_id", "").strip() for r in (cn_tbl.rows if cn_tbl and cn_tbl.exists else [])}
        dis_visits = {r.get("visit_source_concept_id", "").strip() for r in (dis_tbl.rows if dis_tbl and dis_tbl.exists else [])}

        # (A) Cross-table source-to-extract concordance: Surgery fee > 0 vs surgery_record
        sf_chk = sf_ok = 0
        if fp_tbl and fp_tbl.exists:
            for r in fp_tbl.rows:
                vid = r.get("visit_source_concept_id", "").strip()
                op_fee = (parse_float(r.get("operation_treat_cost", "")) or 0.0) + (parse_float(r.get("operation_cost", "")) or 0.0)
                if op_fee > 0:
                    sf_chk += 1
                    if vid in surg_visits:
                        sf_ok += 1
                    else:
                        self._add_violation(ViolationRecord(
                            rule_id="RWE_CONCORDANCE_SURGERY_EXTRACT",
                            standard_ref="NMPA RWE 源数据抽取完整性对账（手术）",
                            category="RWE 审计适用性",
                            severity="violation",
                            table_file="病案首页.csv ↔ 手术记录.csv",
                            visit_id=vid,
                            field_name="operation_treat_cost / surgery_record",
                            observed_value=f"手术治疗费={parse_float(r.get('operation_treat_cost','')) or 0:.2f}, 手术表=0条",
                            detail="病案首页明确发生手术治疗费，但结构化 `手术记录.csv` 中完全缺失该就诊记录（疑似源数据漏抽）。",
                        ))
        self._record_rule_summary(
            "RWE_CONCORDANCE_SURGERY_EXTRACT", "NMPA RWE 数据抽取完整性", "RWE 审计适用性",
            "病案首页产生手术费的病例在手术记录表中有对应抽取记录率", sf_chk, sf_ok, sf_chk - sf_ok,
            rwe_impact="rwe_critical",
        )

        # (B) Cross-table concordance: Discharge note cites lab results vs inpatient_lab table
        lab_kw = re.compile(r"(血常规|尿常规|乳酸脱氢酶|肌酸激酶|丙氨酸氨基转移酶|C-反应蛋白|钠尿肽|肌钙蛋白|补体)")
        dl_chk = dl_ok = 0
        if dis_tbl and dis_tbl.exists:
            lab_mentioned_visits: set = set()
            for r in dis_tbl.rows:
                vid = r.get("visit_source_concept_id", "").strip()
                tp = r.get("treatment_process", "")
                if vid and lab_kw.search(tp):
                    lab_mentioned_visits.add(vid)
            for vid in sorted(lab_mentioned_visits):
                dl_chk += 1
                if vid in in_lab_visits:
                    dl_ok += 1
                else:
                    self._add_violation(ViolationRecord(
                        rule_id="RWE_CONCORDANCE_LAB_EXTRACT",
                        standard_ref="NMPA RWE 源数据抽取完整性对账（检验）",
                        category="RWE 审计适用性",
                        severity="violation",
                        table_file="出院记录.csv ↔ 住院检验记录.csv",
                        visit_id=vid,
                        field_name="treatment_process / inpatient_lab",
                        observed_value="出院正文记载多项化验，住院检验表=0条",
                        detail="出院小结诊疗经过明确引用多项实验室检验结果，但结构化 `住院检验记录.csv` 中该就诊记录为 0 条（源数据漏抽）。",
                    ))
        self._record_rule_summary(
            "RWE_CONCORDANCE_LAB_EXTRACT", "NMPA RWE 数据抽取完整性", "RWE 审计适用性",
            "出院小结提及实验室检查的病例在住院检验表中有对应抽取记录率", dl_chk, dl_ok, dl_chk - dl_ok,
            rwe_impact="rwe_critical",
        )

        # (C) Inpatient core clinical documentation entity coverage (Admission + Course + Discharge)
        doc_chk = doc_ok = 0
        if fp_tbl and fp_tbl.exists:
            for r in fp_tbl.rows:
                vid = r.get("visit_source_concept_id", "").strip()
                if not vid:
                    continue
                doc_chk += 1
                missing_docs = []
                if vid not in adm_visits:
                    missing_docs.append("入院记录")
                if vid not in cn_visits:
                    missing_docs.append("病程记录")
                if vid not in dis_visits:
                    missing_docs.append("出院记录")
                if not missing_docs:
                    doc_ok += 1
                else:
                    self._add_violation(ViolationRecord(
                        rule_id="RWE_INPATIENT_DOC_ENTITY_COVERAGE",
                        standard_ref="NMPA RWE 临床实体文书完备性",
                        category="RWE 审计适用性",
                        severity="violation",
                        table_file="住院核心文书表",
                        visit_id=vid,
                        field_name="admission/course/discharge",
                        observed_value=f"缺失: {','.join(missing_docs)}",
                        detail=f"该住院实体缺失核心临床文书（{', '.join(missing_docs)}），无法构建完整诊疗轨迹。",
                    ))
        self._record_rule_summary(
            "RWE_INPATIENT_DOC_ENTITY_COVERAGE", "NMPA RWE 临床实体完备性", "RWE 审计适用性",
            "住院实体同时具备入院/病程/出院三类核心文书率", doc_chk, doc_ok, doc_chk - doc_ok,
            rwe_impact="rwe_critical",
        )

        # (D) Drug Exposure Calculability (Drug Name + Dose/Unit + Frequency + Duration/End Date)
        exp_chk = exp_ok = 0
        exp_by_table: Dict[str, Dict[str, Any]] = {}
        for tkey in ("inpatient_drug_order", "outpatient_drug_order"):
            t = self.tables.get(tkey)
            if not t or not t.exists:
                continue
            tc = to = 0
            for r in t.rows:
                tc += 1
                exp_chk += 1
                has_name = bool(r.get("drug_name", "").strip())
                has_dose = bool(r.get("effective_drug_dose", "").strip() and r.get("dose_unit_source_value", "").strip())
                has_freq = bool(r.get("medication_frequency", "").strip())
                has_dur = bool(
                    (r.get("drug_exposure_start_date", "").strip() and r.get("drug_exposure_end_date", "").strip())
                    or (parse_float(r.get("days_supply", "")) is not None and (parse_float(r.get("days_supply", "")) or 0) > 0)
                )
                if has_name and has_dose and has_freq and has_dur:
                    to += 1
                    exp_ok += 1
                else:
                    miss = []
                    if not has_name: miss.append("药名")
                    if not has_dose: miss.append("剂量/单位")
                    if not has_freq: miss.append("频次")
                    if not has_dur: miss.append("用药结束时间或疗程天数")
                    self._add_violation(ViolationRecord(
                        rule_id="RWE_EXPOSURE_CALCULABILITY",
                        standard_ref="NMPA RWE 暴露变量可计算性（药物暴露）",
                        category="RWE 审计适用性",
                        severity="violation",
                        table_file=t.file_name,
                        visit_id=r.get("visit_source_concept_id", ""),
                        field_name="drug_exposure_quad",
                        observed_value=f"缺: {','.join(miss)}",
                        detail=f"药品 `{r.get('drug_name','')}` 缺失暴露计算要素（{', '.join(miss)}），无法精确核算疗程或累积剂量。",
                    ))
            exp_by_table[t.file_name] = {
                "total_orders": tc,
                "calculable_orders": to,
                "calculability_rate_pct": _pct(to, tc),
            }
        self._record_rule_summary(
            "RWE_EXPOSURE_CALCULABILITY", "NMPA RWE 药物暴露可计算性", "RWE 审计适用性",
            "药品医嘱（药名+剂量单位+频次+起止时间/疗程天数）四要素可计算率", exp_chk, exp_ok, exp_chk - exp_ok,
            rwe_impact="rwe_critical",
        )

        # (E) Longitudinal Follow-up Linkage (Inpatient vs Outpatient person_id overlap & visits per patient)
        in_persons = {r.get("person_id", "").strip() for r in (self.tables["inpatient_basic"].rows if self.tables["inpatient_basic"].exists else []) if r.get("person_id", "").strip()}
        out_persons = {r.get("person_id", "").strip() for r in (self.tables["outpatient_basic"].rows if self.tables["outpatient_basic"].exists else []) if r.get("person_id", "").strip()}
        all_persons = in_persons | out_persons
        overlap_persons = in_persons & out_persons

        visit_counts_per_person: Dict[str, set] = defaultdict(set)
        for mkey in ("inpatient_basic", "outpatient_basic"):
            mt = self.tables.get(mkey)
            if mt and mt.exists:
                for r in mt.rows:
                    p = r.get("person_id", "").strip()
                    v = r.get("visit_source_concept_id", "").strip()
                    if p and v:
                        visit_counts_per_person[p].add(v)
        multi_visit_persons = sum(1 for vs in visit_counts_per_person.values() if len(vs) > 1)
        avg_visits = round(sum(len(vs) for vs in visit_counts_per_person.values()) / len(visit_counts_per_person), 2) if visit_counts_per_person else 0.0

        # (F) Interop Closed-Loop Check (Outpatient Non-Drug Orders <-> Exam & Lab Result Return)
        nd_tbl = self.tables.get("outpatient_non_drug_order")
        op_exam_tbl = self.tables.get("outpatient_exam")
        op_lab_tbl = self.tables.get("outpatient_lab")

        exam_ord_by_v: Dict[str, List[str]] = defaultdict(list)
        lab_ord_by_v: Dict[str, List[str]] = defaultdict(list)
        if nd_tbl and nd_tbl.exists:
            for r in nd_tbl.rows:
                vid = r.get("visit_source_concept_id", "").strip()
                otype = r.get("order_type", "").strip()
                oname = r.get("order_name", "").strip()
                if not vid:
                    continue
                if "检查" in otype:
                    exam_ord_by_v[vid].append(oname)
                elif "化验" in otype or "检验" in otype:
                    lab_ord_by_v[vid].append(oname)

        exam_res_by_v: Dict[str, int] = defaultdict(int)
        if op_exam_tbl and op_exam_tbl.exists:
            for r in op_exam_tbl.rows:
                vid = r.get("visit_source_concept_id", "").strip()
                if vid:
                    exam_res_by_v[vid] += 1

        lab_res_by_v: Dict[str, int] = defaultdict(int)
        if op_lab_tbl and op_lab_tbl.exists:
            for r in op_lab_tbl.rows:
                vid = r.get("visit_source_concept_id", "").strip()
                if vid:
                    lab_res_by_v[vid] += 1

        # Check exam order-to-report closed loop (unique exam orders vs returned exam reports)
        ex_loop_visits = sorted(exam_ord_by_v.keys())
        ex_loop_chk = len(ex_loop_visits)
        ex_loop_ok = 0
        ex_ord_total = 0
        ex_ord_unique_total = 0
        ex_res_total = 0
        for vid in ex_loop_visits:
            raw_cnt = len(exam_ord_by_v[vid])
            uniq_cnt = len(set(exam_ord_by_v[vid]))
            res_cnt = exam_res_by_v.get(vid, 0)
            ex_ord_total += raw_cnt
            ex_ord_unique_total += uniq_cnt
            ex_res_total += res_cnt
            if res_cnt >= uniq_cnt:
                ex_loop_ok += 1
            else:
                self._add_violation(ViolationRecord(
                    rule_id="RWE_INTEROP_EXAM_ORDER_LOOP",
                    standard_ref="互联互通闭环行标 / NMPA RWE 源数据回传完整性",
                    category="RWE 审计适用性",
                    severity="violation",
                    table_file="门诊非药品医嘱记录.csv ↔ 门诊检查记录.csv",
                    visit_id=vid,
                    field_name="order_type=检查费 / exam_report",
                    observed_value=f"开单检查={raw_cnt}条(去重{uniq_cnt}项), 检查报告={res_cnt}条",
                    detail=f"该门诊就诊开出 {raw_cnt} 条检查医嘱（去重 {uniq_cnt} 项），但检查报告表仅回传 {res_cnt} 条，存在检查报告未闭环/漏回传风险。",
                ))

        self._record_rule_summary(
            "RWE_INTEROP_EXAM_ORDER_LOOP", "互联互通闭环行标 / RWE", "RWE 审计适用性",
            "门诊检查医嘱开单与检查报告回传闭环率（按就诊核算去重项目数）",
            ex_loop_chk, ex_loop_ok, ex_loop_chk - ex_loop_ok,
            rwe_impact="rwe_critical",
        )

        # Check lab order-to-report visit closed loop + item-level FK presence
        lb_loop_visits = sorted(lab_ord_by_v.keys())
        lb_loop_chk = len(lb_loop_visits)
        lb_loop_ok = 0
        for vid in lb_loop_visits:
            if lab_res_by_v.get(vid, 0) > 0:
                lb_loop_ok += 1
            else:
                self._add_violation(ViolationRecord(
                    rule_id="RWE_INTEROP_LAB_ORDER_LOOP",
                    standard_ref="互联互通闭环行标 / NMPA RWE 源数据回传完整性",
                    category="RWE 审计适用性",
                    severity="violation",
                    table_file="门诊非药品医嘱记录.csv ↔ 门诊检验记录.csv",
                    visit_id=vid,
                    field_name="order_type=化验费 / lab_report",
                    observed_value=f"开单化验={len(lab_ord_by_v[vid])}条, 检验报告=0条",
                    detail="该门诊就诊开出化验医嘱，但检验报告表中无任何回传记录。",
                ))
        self._record_rule_summary(
            "RWE_INTEROP_LAB_ORDER_LOOP", "互联互通闭环行标 / RWE", "RWE 审计适用性",
            "门诊检验医嘱开单在检验报告表中有回传记录率（就诊级闭环）",
            lb_loop_chk, lb_loop_ok, lb_loop_chk - lb_loop_ok,
            rwe_impact="rwe_critical",
        )

        # Check item-level FK linkage (does exam/lab table carry order_record_id?)
        has_exam_item_fk = bool(op_exam_tbl and op_exam_tbl.exists and "order_record_id" in op_exam_tbl.unique_headers)
        has_lab_item_fk = bool(op_lab_tbl and op_lab_tbl.exists and "order_record_id" in op_lab_tbl.unique_headers)

        return {
            "source_to_extract_concordance": {
                "surgery_fee_vs_record_pct": _pct(sf_ok, sf_chk),
                "surgery_fee_checked": sf_chk,
                "discharge_lab_vs_table_pct": _pct(dl_ok, dl_chk),
                "discharge_lab_checked": dl_chk,
                "inpatient_core_doc_entity_coverage_pct": _pct(doc_ok, doc_chk),
                "inpatient_entities_checked": doc_chk,
            },
            "interop_order_result_loop": {
                "exam_visits_checked": ex_loop_chk,
                "exam_visits_closed_loop": ex_loop_ok,
                "exam_visit_loop_rate_pct": _pct(ex_loop_ok, ex_loop_chk),
                "exam_orders_raw_total": ex_ord_total,
                "exam_orders_unique_total": ex_ord_unique_total,
                "exam_reports_total": ex_res_total,
                "lab_visits_checked": lb_loop_chk,
                "lab_visits_closed_loop": lb_loop_ok,
                "lab_visit_loop_rate_pct": _pct(lb_loop_ok, lb_loop_chk),
                "item_level_order_id_fk_present": {
                    "outpatient_exam": has_exam_item_fk,
                    "outpatient_lab": has_lab_item_fk,
                },
            },
            "drug_exposure_calculability": {
                "overall_checked": exp_chk,
                "overall_calculable": exp_ok,
                "overall_rate_pct": _pct(exp_ok, exp_chk),
                "by_table": exp_by_table,
            },
            "longitudinal_traceability": {
                "unique_inpatient_persons": len(in_persons),
                "unique_outpatient_persons": len(out_persons),
                "unique_total_persons": len(all_persons),
                "inpatient_outpatient_overlap_persons": len(overlap_persons),
                "inpatient_outpatient_linkage_pct": _pct(len(overlap_persons), len(all_persons)),
                "multi_visit_persons": multi_visit_persons,
                "avg_visits_per_person": avg_visits,
                "cohort_pattern": "横断面单次切片（门住零交集、无纵向随访）" if multi_visit_persons == 0 else "含纵向多就诊轨迹",
            },
            "study_protocol_criteria": {
                "status": "not_configured",
                "message": "甲方特定 RWE 方案入排条件（如目标性别比例、年龄范围、目标 ICD 病种队列、必需协变量清单）尚未配置，待后续通过 --study-protocol 接入后自动执行。",
            },
        }

    # ------------------------------------------------------------------
    # 10. Explicit GB/T 36344 Six-Dimension Summary View
    # ------------------------------------------------------------------
    def _build_gbt36344_six_dimensions(
        self,
        table_inventory: List[Dict[str, Any]],
        required_results: Dict[str, Any],
        code_results: Dict[str, Any],
        clinical_coding: Dict[str, Any],
        front_page_logic: Dict[str, Any],
        cross_table_and_timeliness: Dict[str, Any],
        section_and_structure: Dict[str, Any],
        gbt36344_checks: Dict[str, Any],
        lab_triad: Dict[str, Any],
        placeholders: Dict[str, Any],
        security_gate: Optional[Dict[str, Any]],
    ) -> List[Dict[str, Any]]:
        tables_ok = sum(1 for t in table_inventory if t["exists"] and t["encoding"] is not None)
        malformed_total = sum(t["malformed_row_count"] for t in table_inventory)
        total_rows = max(1, sum(t["row_count"] for t in table_inventory))
        dup_col_clean_pct = _pct(sum(1 for t in table_inventory if t["exists"] and not t["duplicate_headers"]), len(table_inventory))
        pid_cons = (
            security_gate["cross_table_identity_consistency"]["visit_person_id_consistency_pct"]
            if security_gate else None
        )

        return [
            {
                "dimension": "规范性 (Standardization)",
                "metrics": {
                    "严格国标值域代码率": code_results["overall_strict_code_rate_pct"],
                    "值域语义可映射率": code_results["overall_semantic_mappable_rate_pct"],
                    "住院ICD-10规范率": clinical_coding["inpatient_icd10_rate_pct"],
                    "手术ICD-9-CM-3规范率": clinical_coding["surgery_icd9_rate_pct"],
                    "表头无同名重复列率": dup_col_clean_pct,
                    "检验参考区间数值化率": section_and_structure["lab_ref_range_valid_pct"],
                },
            },
            {
                "dimension": "完整性 (Completeness)",
                "metrics": {
                    "WS445临床必填项完备率": required_results["overall_clinical_pass_rate_pct"],
                    "病历必选章节完备率": section_and_structure["required_sections_pass_rate_pct"],
                    "定量检验三要素联合齐全率": lab_triad["triad_complete_rate_pct"],
                    "门诊结构化ICD覆盖率": clinical_coding["outpatient_icd10_coverage_pct"],
                },
            },
            {
                "dimension": "准确性 (Accuracy)",
                "metrics": {
                    "病案首页住院天数勾稽率": front_page_logic.get("admission_days_pass_rate_pct"),
                    "病案首页费用平账勾稽率": front_page_logic.get("cost_reconcile_pass_rate_pct"),
                    "病案首页年龄规范勾稽率": front_page_logic.get("age_consistency_pass_rate_pct"),
                    "新生儿体重条件必填率": front_page_logic.get("newborn_mandatory_pass_rate_pct"),
                    "无意义占位符洁净率": placeholders["clean_rate_pct"],
                },
            },
            {
                "dimension": "一致性 (Consistency & Uniqueness)",
                "metrics": {
                    "全表非重复行率(唯一性)": _pct(gbt36344_checks["total_rows_scanned"] - gbt36344_checks["exact_duplicate_rows"], gbt36344_checks["total_rows_scanned"]),
                    "跨表外键非孤儿率": _pct(gbt36344_checks["fk_references_checked"] - gbt36344_checks["fk_orphan_records"], gbt36344_checks["fk_references_checked"]),
                    "跨表人口学一致率": cross_table_and_timeliness.get("demographic_consistency_pct"),
                    "跨表person_id一致率": pid_cons,
                },
            },
            {
                "dimension": "时效性 (Timeliness)",
                "metrics": {
                    "住院事件[入院,出院]就诊窗内率": gbt36344_checks["inpatient_window_pass_rate_pct"],
                    "入院记录24h完成率": cross_table_and_timeliness.get("admission_note_24h_pct"),
                    "首次病程8h完成率": cross_table_and_timeliness.get("first_course_8h_pct"),
                    "医嘱与检验报告时序合法率": cross_table_and_timeliness.get("lab_report_time_order_pct"),
                },
            },
            {
                "dimension": "可访问性 (Accessibility)",
                "metrics": {
                    "目标表存在且可解码率": _pct(tables_ok, len(table_inventory)),
                    "CSV行列格式无错位率": _pct(total_rows - malformed_total, total_rows),
                },
            },
        ]
