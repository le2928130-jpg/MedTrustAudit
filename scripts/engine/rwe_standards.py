"""National-Standard Objective RWE Compliance Modules (Strictly Non-Blocking, No Fabricated Thresholds).

Covers 4 standard-aligned objective measurement modules:
1. GB/T 42460-2023 Re-identification Risk Quantitative Assessment (k-anonymity distribution & level reference)
2. NMPA RWE / GB/T 36344-2018 Field-Level Missingness Profile & Absolute Logical Plausibility
3. NHC Clinical Department Catalog (《医疗机构诊疗科目名录》) Dual-Mode Mapping
4. GB/T 39725-2020 Six-Category Data Asset Classification & Offline Compliance Manifest Slot
"""

from __future__ import annotations

import json
import os
import re
from collections import Counter
from datetime import datetime, timedelta
from statistics import median
from typing import Any, Dict, List, Optional, Tuple

from .common import parse_dt, parse_float, pct as _pct
from .loader import LoadedTable


_RE_OFFICIAL_DEPT_CODE = re.compile(r"^(0[1-9]|1[0-9]|2[0-8]|3[0-2]|5[0-2])(\.\d{2})?$")
_DEPT_SUFFIX_STRIP = re.compile(r"(?:一|二|三|四|五|六|七|八|九|十|\d+)?(?:病区|病房|门诊|急诊|特需|专家|普通|专科|住院部|诊室|中心|科门诊|科病区)$")
_DEPT_NUMBERED_WARD = re.compile(r"(?:一|二|三|四|五|六|七|八|九|十|\d+)科$")
_DEPT_COLS = ("admission_department", "discharge_department", "transfer_department", "department_name")

_EVENT_DATE_COLS: Dict[str, List[str]] = {
    "inpatient_front_page": ["admission_date", "discharge_date"],
    "inpatient_diagnosis": ["diagnosis_date"],
    "outpatient_emr": ["note_date"],
    "outpatient_drug_order": ["drug_exposure_start_date", "drug_exposure_end_date"],
    "inpatient_drug_order": ["drug_exposure_start_date", "drug_exposure_end_date"],
    "outpatient_non_drug_order": ["order_start_date", "order_end_date"],
    "inpatient_lab": ["measurement_date", "receiving_date", "report_date"],
    "outpatient_lab": ["measurement_date", "receiving_date", "report_date"],
    "surgery_record": ["operation_date"],
    "admission_note": ["note_date"],
    "first_course_note": ["note_date"],
    "course_note": ["note_date"],
    "discharge_note": ["note_date"],
}

_GBT39725_OFFICIAL_SIX_CATEGORIES = (
    "个人属性数据",
    "健康状况数据",
    "医疗应用数据",
    "医疗支付数据",
    "卫生资源数据",
    "公共卫生数据",
)

_MANIFEST_FIELDS = (
    ("ethics_approval_no", "伦理委员会审查批件编号"),
    ("informed_consent_mode", "知情同意 / 泛知情同意 / 伦理豁免状态"),
    ("data_governance_sop_ref", "数据提取与治理 SOP 文档编号"),
    ("audit_trail_available", "源系统与抽取过程审计轨迹（Audit Trail）可查状态"),
    ("hgr_involved", "是否涉及人类遗传资源（HGR）及审批/备案状态"),
    ("cross_border_transfer", "是否涉及数据出境及安全评估/SCC 备案状态"),
)


def _normalize_gender_qi(raw: str) -> str:
    s = (raw or "").strip()
    if s in ("1", "男", "男性", "M", "m"):
        return "1"
    if s in ("2", "女", "女性", "F", "f"):
        return "2"
    if s in ("0", "9", "未知", "未说明"):
        return "9"
    return s


def _extract_ym_ymd(raw: str) -> Tuple[str, str]:
    dt = parse_dt(raw)
    if not dt:
        return "", ""
    return dt.strftime("%Y-%m"), dt.strftime("%Y-%m-%d")


# ----------------------------------------------------------------------
# Module 1: GB/T 42460-2023 Re-identification Risk Quantitative Assessment
# ----------------------------------------------------------------------
def evaluate_gbt42460_reid_risk(
    tables: Dict[str, LoadedTable],
    security_gate: Dict[str, Any],
) -> Dict[str, Any]:
    """Compute objective k-anonymity distributions across standard quasi-identifier profiles.

    Strictly follows GB/T 42460-2023: reports objective risk metrics and identification-level reference
    without imposing a fabricated universal k cutoff.
    """
    persons: Dict[str, Dict[str, str]] = {}

    def ensure_p(pid: str) -> Dict[str, str]:
        return persons.setdefault(pid, {
            "gender": "",
            "birth_ym": "",
            "birth_ymd": "",
            "ethnicity": "",
            "department": "",
        })

    # Collect patient-level demographics from basic & front-page tables
    for tkey, bcol in (
        ("inpatient_basic", "birthday"),
        ("outpatient_basic", "birthday"),
        ("inpatient_front_page", "birth_date"),
    ):
        tbl = tables.get(tkey)
        if not tbl or not tbl.exists:
            continue
        for r in tbl.rows:
            pid = (r.get("person_id") or r.get("visit_source_concept_id") or "").strip()
            if not pid:
                continue
            rec = ensure_p(pid)
            if not rec["gender"] and r.get("gender_source_value"):
                rec["gender"] = _normalize_gender_qi(r.get("gender_source_value", ""))
            if not rec["birth_ymd"] and r.get(bcol):
                ym, ymd = _extract_ym_ymd(r.get(bcol, ""))
                if ym:
                    rec["birth_ym"] = ym
                    rec["birth_ymd"] = ymd
            if not rec["ethnicity"] and r.get("race_source_value"):
                rec["ethnicity"] = r.get("race_source_value", "").strip()
            if not rec["department"] and r.get("admission_department"):
                rec["department"] = r.get("admission_department", "").strip()

    # Map visit_id -> person_id so department can be linked from visit tables without person_id
    visit_to_pid: Dict[str, str] = {}
    for tkey in ("inpatient_basic", "outpatient_basic", "inpatient_front_page"):
        tbl = tables.get(tkey)
        if not tbl or not tbl.exists:
            continue
        for r in tbl.rows:
            vid = r.get("visit_source_concept_id", "").strip()
            pid = (r.get("person_id") or vid).strip()
            if vid and pid:
                visit_to_pid[vid] = pid

    for tkey in ("outpatient_drug_order", "inpatient_drug_order", "outpatient_non_drug_order", "first_course_note", "course_note"):
        tbl = tables.get(tkey)
        if not tbl or not tbl.exists:
            continue
        for r in tbl.rows:
            vid = r.get("visit_source_concept_id", "").strip()
            pid = (r.get("person_id") or visit_to_pid.get(vid, "")).strip()
            dept = r.get("department_name", "").strip()
            if pid and dept and pid in persons and not persons[pid]["department"]:
                persons[pid]["department"] = dept

    profiles_spec = [
        ("QI_GENDER_BIRTH_YM", "性别 + 出生年月", ("gender", "birth_ym")),
        ("QI_GENDER_BIRTH_YMD", "性别 + 出生年月日", ("gender", "birth_ymd")),
        ("QI_GENDER_BIRTH_YM_DEPT", "性别 + 出生年月 + 就诊科室", ("gender", "birth_ym", "department")),
    ]

    profile_results: List[Dict[str, Any]] = []
    for code, label, cols in profiles_spec:
        tuples = [
            tuple(rec[c] for c in cols)
            for rec in persons.values()
            if all(rec[c] for c in cols)
        ]
        n = len(tuples)
        if n == 0:
            profile_results.append({
                "profile_id": code,
                "quasi_identifiers": label,
                "evaluated_persons": 0,
                "equivalence_classes": 0,
                "min_k": None,
                "median_k": None,
                "k1_unique_count": 0,
                "k1_unique_rate_pct": None,
                "k_lt5_count": 0,
                "k_lt5_rate_pct": None,
            })
            continue

        counts = Counter(tuples)
        eq_sizes = list(counts.values())
        k1_cnt = sum(c for c in eq_sizes if c == 1)
        k_lt5_cnt = sum(c for c in eq_sizes if c < 5)
        profile_results.append({
            "profile_id": code,
            "quasi_identifiers": label,
            "evaluated_persons": n,
            "equivalence_classes": len(counts),
            "min_k": min(eq_sizes),
            "median_k": round(float(median(eq_sizes)), 2),
            "k1_unique_count": k1_cnt,
            "k1_unique_rate_pct": _pct(k1_cnt, n),
            "k_lt5_count": k_lt5_cnt,
            "k_lt5_rate_pct": _pct(k_lt5_cnt, n),
        })

    has_direct_id_leak = security_gate.get("p0_patient_veto_count", 0) > 0
    if has_direct_id_leak:
        level_ref = "1 级（高标识度：存在患者直接标识符明文未脱敏，不符合合规去标识化要求）"
    else:
        level_ref = "无患者直接标识符明文；按 GB/T 42460-2023 须结合具体数据接收环境的可接受风险阈值在 2~3 级之间界定（本工具仅客观输出 k-匿名分布，不自设硬否决线）"

    return {
        "standard_ref": "GB/T 42460-2023《信息安全技术 个人信息去标识化效果评估指南》",
        "blocking": False,
        "unique_persons_indexed": len(persons),
        "identification_level_reference": level_ref,
        "profiles": profile_results,
    }


# ----------------------------------------------------------------------
# Module 2: Field-Level Missingness Profile & Absolute Logical Plausibility
# ----------------------------------------------------------------------
def evaluate_missingness_and_plausibility(
    tables: Dict[str, LoadedTable],
    mapping_cfg: Dict[str, Any],
    top_n: int = 20,
) -> Dict[str, Any]:
    """Profile field-level missing rates (descriptive only) and check indisputable logical contradictions."""
    now_limit = datetime.now() + timedelta(days=1)
    min_era = datetime(1900, 1, 1)

    # 2A. Field-level missingness profile per table
    table_missing_summary: List[Dict[str, Any]] = []
    for tkey, tbl in tables.items():
        if not tbl.exists or not tbl.rows:
            continue
        row_cnt = len(tbl.rows)
        col_stats: List[Dict[str, Any]] = []
        full_empty_cols = 0
        partial_missing_cols: List[Dict[str, Any]] = []
        total_missing_cells = 0
        total_cells = row_cnt * len(tbl.unique_headers)

        for col in tbl.unique_headers:
            non_empty = sum(1 for r in tbl.rows if r.get(col, "").strip() != "")
            missing = row_cnt - non_empty
            total_missing_cells += missing
            rate = _pct(missing, row_cnt) or 0.0
            st = {
                "column": col,
                "missing_count": missing,
                "missing_rate_pct": rate,
            }
            col_stats.append(st)
            if missing == row_cnt:
                full_empty_cols += 1
            elif missing > 0:
                partial_missing_cols.append(st)

        partial_missing_cols.sort(key=lambda x: (-x["missing_rate_pct"], x["column"]))
        table_missing_summary.append({
            "table_file": tbl.file_name,
            "row_count": row_cnt,
            "column_count": len(tbl.unique_headers),
            "overall_cell_missing_rate_pct": _pct(total_missing_cells, total_cells),
            "completely_empty_columns": full_empty_cols,
            "partial_missing_columns_count": len(partial_missing_cols),
            "top_partial_missing_columns": partial_missing_cols[:5],
        })

    # 2B. Indisputable logical plausibility checks (zero fabricated clinical cutoffs)
    # Build visit_id -> birth_date index
    visit_birth: Dict[str, datetime] = {}
    person_birth: Dict[str, datetime] = {}
    for tkey, bcol in (
        ("inpatient_basic", "birthday"),
        ("outpatient_basic", "birthday"),
        ("inpatient_front_page", "birth_date"),
    ):
        tbl = tables.get(tkey)
        if not tbl or not tbl.exists:
            continue
        for r in tbl.rows:
            bdt = parse_dt(r.get(bcol, ""))
            if not bdt:
                continue
            vid = r.get("visit_source_concept_id", "").strip()
            pid = r.get("person_id", "").strip()
            if vid and vid not in visit_birth:
                visit_birth[vid] = bdt
            if pid and pid not in person_birth:
                person_birth[pid] = bdt

    checks: Dict[str, Dict[str, Any]] = {
        "PLAUS_BIRTH_AFTER_EVENT": {
            "title": "临床事件日期不早于患者出生日期",
            "standard_ref": "GB/T 36344-2018 准确性 / 客观时间逻辑",
            "checked": 0, "failed": 0, "samples": [],
        },
        "PLAUS_INVALID_AGE": {
            "title": "结构化年龄处于客观合理范围 [0, 150]",
            "standard_ref": "GB/T 36344-2018 准确性 / WS 445.10",
            "checked": 0, "failed": 0, "samples": [],
        },
        "PLAUS_DATE_OUT_OF_ERA": {
            "title": "临床日期处于客观纪年范围 [1900-01-01, 当前日期]",
            "standard_ref": "GB/T 36344-2018 准确性 / 客观时间逻辑",
            "checked": 0, "failed": 0, "samples": [],
        },
        "PLAUS_NEGATIVE_COST_OR_DOSE": {
            "title": "病案首页总费用与药品单次剂量非负",
            "standard_ref": "GB/T 36344-2018 准确性 / WS 445",
            "checked": 0, "failed": 0, "samples": [],
        },
    }

    def log_plaus(key: str, table_file: str, vid: str, field: str, obs: str, detail: str) -> None:
        c = checks[key]
        c["failed"] += 1
        if len(c["samples"]) < top_n:
            c["samples"].append({
                "table_file": table_file,
                "visit_id": vid,
                "field_name": field,
                "observed_value": obs,
                "detail": detail,
            })

    # Check era & birth_date <= event_date across all event tables
    for tkey, date_cols in _EVENT_DATE_COLS.items():
        tbl = tables.get(tkey)
        if not tbl or not tbl.exists:
            continue
        for r in tbl.rows:
            vid = r.get("visit_source_concept_id", "").strip()
            pid = r.get("person_id", "").strip()
            bdt = visit_birth.get(vid) or person_birth.get(pid)
            for dcol in date_cols:
                raw = r.get(dcol, "").strip()
                if not raw:
                    continue
                dt = parse_dt(raw)
                if not dt:
                    continue
                checks["PLAUS_DATE_OUT_OF_ERA"]["checked"] += 1
                if dt < min_era or dt > now_limit:
                    log_plaus(
                        "PLAUS_DATE_OUT_OF_ERA", tbl.file_name, vid, dcol, raw,
                        f"日期 `{raw}` 超出客观合理范围 [1900-01-01, {now_limit.date()}]。",
                    )
                if bdt:
                    checks["PLAUS_BIRTH_AFTER_EVENT"]["checked"] += 1
                    if dt.date() < bdt.date():
                        log_plaus(
                            "PLAUS_BIRTH_AFTER_EVENT", tbl.file_name, vid, dcol,
                            f"event={dt.date()} < birth={bdt.date()}",
                            f"临床事件日期 `{dt.date()}` 早于患者出生日期 `{bdt.date()}`。",
                        )

    # Check birth_date era itself + age in [0, 150] + total_cost >= 0
    fp = tables.get("inpatient_front_page")
    if fp and fp.exists:
        for r in fp.rows:
            vid = r.get("visit_source_concept_id", "").strip()
            braw = r.get("birth_date", "").strip()
            bdt = parse_dt(braw)
            if bdt:
                checks["PLAUS_DATE_OUT_OF_ERA"]["checked"] += 1
                if bdt < min_era or bdt > now_limit:
                    log_plaus(
                        "PLAUS_DATE_OUT_OF_ERA", fp.file_name, vid, "birth_date", braw,
                        f"出生日期 `{braw}` 超出客观合理范围 [1900-01-01, {now_limit.date()}]。",
                    )
            age_val = parse_float(r.get("age", ""))
            if age_val is not None:
                checks["PLAUS_INVALID_AGE"]["checked"] += 1
                if age_val < 0 or age_val > 150:
                    log_plaus(
                        "PLAUS_INVALID_AGE", fp.file_name, vid, "age", r.get("age", ""),
                        f"年龄 `{age_val}` 超出客观人类年龄范围 [0, 150]。",
                    )
            tc = parse_float(r.get("total_cost", ""))
            if tc is not None:
                checks["PLAUS_NEGATIVE_COST_OR_DOSE"]["checked"] += 1
                if tc < 0:
                    log_plaus(
                        "PLAUS_NEGATIVE_COST_OR_DOSE", fp.file_name, vid, "total_cost", r.get("total_cost", ""),
                        f"病案首页住院总费用 `{tc}` 为负数。",
                    )

    for tkey in ("inpatient_drug_order", "outpatient_drug_order"):
        tbl = tables.get(tkey)
        if not tbl or not tbl.exists:
            continue
        for r in tbl.rows:
            vid = r.get("visit_source_concept_id", "").strip()
            dose = parse_float(r.get("effective_drug_dose", ""))
            if dose is not None:
                checks["PLAUS_NEGATIVE_COST_OR_DOSE"]["checked"] += 1
                if dose < 0:
                    log_plaus(
                        "PLAUS_NEGATIVE_COST_OR_DOSE", tbl.file_name, vid, "effective_drug_dose",
                        r.get("effective_drug_dose", ""), f"药品单次剂量 `{dose}` 为负数。",
                    )

    plausibility_summary = []
    for k, c in checks.items():
        passed = c["checked"] - c["failed"]
        plausibility_summary.append({
            "check_id": k,
            "title": c["title"],
            "standard_ref": c["standard_ref"],
            "checked_count": c["checked"],
            "passed_count": passed,
            "failed_count": c["failed"],
            "pass_rate_pct": _pct(passed, c["checked"]),
            "samples": c["samples"],
        })

    return {
        "standard_ref": "NMPA/CDE RWE 指导原则（可靠性）/ GB/T 36344-2018",
        "blocking": False,
        "missingness_profile_by_table": table_missing_summary,
        "logical_plausibility_checks": plausibility_summary,
    }


# ----------------------------------------------------------------------
# Module 3: NHC Clinical Department Catalog Dual-Mode Mapping
# ----------------------------------------------------------------------
def _map_department_semantic(raw: str, strict_codes: Dict[str, str], sem_map: Dict[str, str]) -> Optional[str]:
    s = raw.strip()
    low = s.lower()
    if low in sem_map:
        return sem_map[low]
    # Strip common hospital ward/outpatient suffixes (e.g., 儿科门诊 -> 儿科, 肿瘤二科 -> 肿瘤科)
    stripped = _DEPT_SUFFIX_STRIP.sub("", s).strip()
    if stripped and stripped.lower() in sem_map:
        return sem_map[stripped.lower()]
    normalized_ward = _DEPT_NUMBERED_WARD.sub("科", stripped or s).strip()
    if normalized_ward and normalized_ward.lower() in sem_map:
        return sem_map[normalized_ward.lower()]
    # Longest-first keyword match against official specialty names
    for kw in sorted(sem_map.keys(), key=len, reverse=True):
        if len(kw) >= 2 and kw in low:
            return sem_map[kw]
    return None


def evaluate_nhc_department_mapping(
    tables: Dict[str, LoadedTable],
    mapping_cfg: Dict[str, Any],
    code_systems: Dict[str, Any],
    top_n: int = 20,
) -> Dict[str, Any]:
    """Evaluate department fields against the official NHC Clinical Department Catalog (non-blocking)."""
    dept_cs = code_systems.get("NHC_CLINICAL_DEPT", {})
    strict_codes: Dict[str, str] = dept_cs.get("strict_codes", {})
    sem_map: Dict[str, str] = {k.lower(): v for k, v in dept_cs.get("semantic_map", {}).items()}
    # Also allow exact official primary department names in semantic_map
    for code, name in strict_codes.items():
        sem_map.setdefault(name.lower(), code)

    total_checked = 0
    total_strict = 0
    total_mappable = 0
    total_unmapped = 0
    by_table_col: List[Dict[str, Any]] = []
    unmapped_counter: Counter = Counter()

    for tkey, tbl in tables.items():
        if not tbl.exists or not tbl.rows:
            continue
        present_dept_cols = [c for c in _DEPT_COLS if c in tbl.unique_headers]
        for col in present_dept_cols:
            chk = strict_ok = sem_ok = unmapped = 0
            sample_maps: List[str] = []
            seen_maps: set = set()
            for r in tbl.rows:
                val = r.get(col, "").strip()
                if not val:
                    continue
                chk += 1
                if _RE_OFFICIAL_DEPT_CODE.match(val):
                    primary = val.split(".")[0]
                    if primary in strict_codes:
                        strict_ok += 1
                        sem_ok += 1
                        continue
                mapped = _map_department_semantic(val, strict_codes, sem_map)
                if mapped:
                    sem_ok += 1
                    pair = f"{val}→{mapped}({strict_codes.get(mapped, '')})"
                    if pair not in seen_maps and len(sample_maps) < 5:
                        seen_maps.add(pair)
                        sample_maps.append(pair)
                else:
                    unmapped += 1
                    unmapped_counter[val] += 1
            if chk == 0:
                continue
            total_checked += chk
            total_strict += strict_ok
            total_mappable += sem_ok
            total_unmapped += unmapped
            by_table_col.append({
                "table_file": tbl.file_name,
                "field": col,
                "non_empty_count": chk,
                "strict_code_count": strict_ok,
                "strict_code_rate_pct": _pct(strict_ok, chk),
                "semantic_mappable_count": sem_ok,
                "semantic_mappable_rate_pct": _pct(sem_ok, chk),
                "unmapped_count": unmapped,
                "mapping_examples": sample_maps,
            })

    return {
        "standard_ref": dept_cs.get("standard_id", "卫健委《医疗机构诊疗科目名录》"),
        "blocking": False,
        "note": "仅作科室编码标准化程度客观度量（院内自定义科室名称/内部编号属 ETL 映射参考项，不触发合规驳回）。",
        "overall_checked": total_checked,
        "overall_strict_code_rate_pct": _pct(total_strict, total_checked),
        "overall_semantic_mappable_rate_pct": _pct(total_mappable, total_checked),
        "overall_unmapped_count": total_unmapped,
        "top_unmapped_values": [{"value": k, "count": v} for k, v in unmapped_counter.most_common(top_n)],
        "by_table_field": by_table_col,
    }


# ----------------------------------------------------------------------
# Module 4: GB/T 39725-2020 Data Asset Classification & Compliance Manifest Slot
# ----------------------------------------------------------------------
def evaluate_gbt39725_classification_and_manifest(
    tables: Dict[str, LoadedTable],
    mapping_cfg: Dict[str, Any],
    manifest_path: Optional[str] = None,
) -> Dict[str, Any]:
    """Classify tables under GB/T 39725-2020 six official categories and load optional offline manifest."""
    cat_tables: Dict[str, List[str]] = {c: [] for c in _GBT39725_OFFICIAL_SIX_CATEGORIES}
    cat_rows: Dict[str, int] = {c: 0 for c in _GBT39725_OFFICIAL_SIX_CATEGORIES}
    table_classifications: List[Dict[str, Any]] = []

    for tkey, tbl in tables.items():
        if not tbl.exists:
            continue
        tcfg = mapping_cfg["tables"][tkey]
        cats = [c for c in tcfg.get("gbt39725_categories", []) if c in cat_tables]
        for c in cats:
            cat_tables[c].append(tbl.file_name)
            cat_rows[c] += tbl.raw_row_count
        table_classifications.append({
            "table_file": tbl.file_name,
            "ws445_part": tcfg.get("ws445_part", ""),
            "row_count": tbl.raw_row_count,
            "gbt39725_categories": cats,
        })

    category_summary = [
        {
            "category": c,
            "table_count": len(cat_tables[c]),
            "total_rows": cat_rows[c],
            "tables": cat_tables[c],
        }
        for c in _GBT39725_OFFICIAL_SIX_CATEGORIES
    ]

    # Optional offline compliance manifest (ethics / consent / HGR / cross-border / Audit Trail)
    manifest_data: Dict[str, Any] = {}
    manifest_status = "not_provided"
    manifest_error: Optional[str] = None
    if manifest_path:
        if os.path.isfile(manifest_path):
            try:
                with open(manifest_path, "r", encoding="utf-8-sig") as fp:
                    loaded = json.load(fp)
                if isinstance(loaded, dict):
                    manifest_data = loaded
                    manifest_status = "provided"
                else:
                    manifest_status = "invalid_format"
                    manifest_error = "合规声明文件必须为 JSON 对象"
            except Exception as exc:
                manifest_status = "load_error"
                manifest_error = str(exc)
        else:
            manifest_status = "file_not_found"
            manifest_error = f"未找到指定的合规声明文件: {manifest_path}"

    manifest_items = []
    for key, label in _MANIFEST_FIELDS:
        val = manifest_data.get(key)
        manifest_items.append({
            "field": key,
            "label": label,
            "status": "已声明" if (val is not None and str(val).strip() != "") else "待线下补充确认（非阻塞）",
            "value": val if (val is not None and str(val).strip() != "") else None,
        })

    return {
        "standard_ref": "GB/T 39725-2020《信息安全技术 健康医疗数据安全指南》",
        "blocking": False,
        "grading_note": (
            "本清单仅依据 GB/T 39725-2020 横向六大类对数据表进行客观归类；"
            "纵向 1~5 级安全定级及《卫生健康行业数据分类分级指南》一般/重要/核心数据认定须结合线下业务场景与审批确认，本工具不擅自裁决。"
        ),
        "category_summary": category_summary,
        "table_classifications": table_classifications,
        "offline_compliance_manifest": {
            "status": manifest_status,
            "manifest_path": os.path.abspath(manifest_path) if manifest_path else None,
            "error": manifest_error,
            "items": manifest_items,
        },
    }


def run_national_rwe_extensions(
    tables: Dict[str, LoadedTable],
    mapping_cfg: Dict[str, Any],
    code_systems: Dict[str, Any],
    security_gate: Dict[str, Any],
    compliance_manifest_path: Optional[str] = None,
    top_n: int = 20,
) -> Dict[str, Any]:
    """Run all 4 standard-aligned, strictly non-blocking objective RWE measurement modules."""
    return {
        "gbt42460_reid_risk": evaluate_gbt42460_reid_risk(tables, security_gate),
        "missingness_and_plausibility": evaluate_missingness_and_plausibility(tables, mapping_cfg, top_n=top_n),
        "nhc_department_mapping": evaluate_nhc_department_mapping(tables, mapping_cfg, code_systems, top_n=top_n),
        "gbt39725_classification_and_manifest": evaluate_gbt39725_classification_and_manifest(
            tables, mapping_cfg, manifest_path=compliance_manifest_path
        ),
    }
