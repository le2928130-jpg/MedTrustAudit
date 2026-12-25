"""Layer 1: Security & De-identification Veto Gate (GB/T 39725 + GB/T 37964 / 42460)."""

from __future__ import annotations

import abc
import re
from collections import defaultdict
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Tuple

from .common import (
    GENERIC_HOSPITAL_PHRASES,
    RE_HOSPITAL_NAME,
    RE_IDCARD,
    RE_PHONE,
    RE_STAFF_NAME,
    clean_hospital_mention,
    is_deidentified_placeholder,
    parse_dt,
)
from .loader import LoadedTable


# Narrative relative-time anchor: e.g. "3年余前...2023.7.8" or "3年前（2023年10月）"
_RE_NARRATIVE_YEAR_AGO = re.compile(r"(\d{1,2})\s*年(?:余)?前[^\n。]{0,60}?(20\d{2})\s*[年.\-/]\s*(\d{1,2})")

_NON_NAME_WORDS = {
    "无", "空", "缺", "签名", "日期", "时间", "记录", "医师", "医生", "护士",
    "审核", "主治", "主任", "住院", "本人", "家属", "患者", "患儿", "未填",
}


def _mask_name(name: str) -> str:
    if len(name) <= 1:
        return "*"
    return name[0] + "*" * (len(name) - 1)


def _mask_idcard(val: str) -> str:
    return f"{val[:6]}********{val[-4:]}"


def _mask_phone(val: str) -> str:
    return f"{val[:3]}****{val[-4:]}"


class NERScanner(abc.ABC):
    """Pluggable local NER scanner interface (e.g., HanLP / LTP / medical BERT NER)."""

    @property
    @abc.abstractmethod
    def name(self) -> str:
        raise NotImplementedError

    @abc.abstractmethod
    def scan_text(self, text: str) -> List[Dict[str, str]]:
        """Return list of {'entity_type': 'PERSON'|'ORG'|'LOC', 'text': '...'}."""
        raise NotImplementedError


class RegexOnlyNERPlaceholder(NERScanner):
    @property
    def name(self) -> str:
        return "regex_only_default (local_ner_plugin_slot_ready)"

    def scan_text(self, text: str) -> List[Dict[str, str]]:
        return []


@dataclass
class SecurityFinding:
    finding_type: str  # "idcard_leak" | "phone_leak" | "patient_name_leak" | "staff_name_leak" | "unmasked_sensitive_field" | "hospital_quasi_id" | "person_id_conflict" | "relative_time_drift"
    tier: str  # "P0_PATIENT_VETO" | "P1_STAFF_REMEDIATION" | "P2_QUASI_ID_NOTICE"
    blocking: bool
    standard_ref: str
    table_file: str
    visit_id: str
    field_name: str
    raw_length: int
    redacted_evidence: str
    detail: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "finding_type": self.finding_type,
            "tier": self.tier,
            "blocking": self.blocking,
            "standard_ref": self.standard_ref,
            "table_file": self.table_file,
            "visit_id": self.visit_id,
            "field_name": self.field_name,
            "raw_length": self.raw_length,
            "redacted_evidence": self.redacted_evidence,
            "detail": self.detail,
        }


def run_security_and_deid_gate(
    tables: Dict[str, LoadedTable],
    mapping_cfg: Dict[str, Any],
    ner_scanner: Optional[NERScanner] = None,
    top_n: int = 20,
) -> Dict[str, Any]:
    """Run GB/T 39725 + GB/T 37964 / 42460 security & de-identification veto gate."""
    scanner = ner_scanner or RegexOnlyNERPlaceholder()
    mask_tokens = set(mapping_cfg.get("deidentified_mask_tokens", ["*", "**"]))

    findings: List[SecurityFinding] = []
    counts_by_type: Dict[str, int] = defaultdict(int)
    seen_dedup: set = set()

    def add_finding(f: SecurityFinding, dedup_key: Optional[Tuple] = None) -> None:
        if dedup_key is not None:
            if dedup_key in seen_dedup:
                return
            seen_dedup.add(dedup_key)
        findings.append(f)
        counts_by_type[f.finding_type] += 1

    # 1. Full-table & free-text PII scan (Regex + optional NER plugin)
    checked_cells = 0
    free_text_cols = {"section_text", "note_text", "treatment_process", "discharge_situation", "objective_view", "subjective_hints", "check_result"}
    hospital_mentions: set = set()

    for tkey, tbl in tables.items():
        if not tbl.exists:
            continue
        tcfg = mapping_cfg["tables"][tkey]
        vkey = tcfg.get("visit_key", "")
        sens_cols = {f["col"] for f in tcfg.get("required_fields", []) if f.get("sensitive")}
        sens_sections = set(tcfg.get("sensitive_sections", []))

        for row_idx, r in enumerate(tbl.rows):
            vid = r.get(vkey, "") if vkey else f"row_{row_idx}"
            for col, val in r.items():
                if not val:
                    continue
                checked_cells += 1

                # 1a. Unmasked structured sensitive field (e.g., 医生工号 in 门急诊病历)
                is_sens_row_field = (col in sens_cols) or (
                    col == "section_text" and r.get("section_name", "").strip() in sens_sections
                )
                if is_sens_row_field:
                    vstrip = val.strip()
                    if vstrip and not is_deidentified_placeholder(vstrip, mask_tokens):
                        label = r.get("section_name", col) if col == "section_text" else col
                        is_staff_field = any(k in label for k in ("医生", "医师", "护士", "工号", "executor", "provider", "doctor", "director"))
                        tier = "P1_STAFF_REMEDIATION" if is_staff_field else "P0_PATIENT_VETO"
                        red = f"{vstrip[:1]}***" if len(vstrip) > 1 else "*"
                        add_finding(SecurityFinding(
                            finding_type="unmasked_sensitive_field",
                            tier=tier,
                            blocking=(tier == "P0_PATIENT_VETO"),
                            standard_ref="GB/T 39725-2020 / GB/T 37964-2019",
                            table_file=tbl.file_name,
                            visit_id=vid,
                            field_name=label,
                            raw_length=len(vstrip),
                            redacted_evidence=red,
                            detail=f"原表字段 `{label}` 为未脱敏明文（原长 {len(vstrip)} 字符；本报告展示时已二次打码为 `{red}`）。",
                        ))

                # 1b. 18-digit National ID card anywhere
                for m in RE_IDCARD.findall(val):
                    red = _mask_idcard(m)
                    add_finding(SecurityFinding(
                        finding_type="idcard_leak",
                        tier="P0_PATIENT_VETO",
                        blocking=True,
                        standard_ref="GB/T 39725-2020 / GB/T 37964-2019 患者直接标识符",
                        table_file=tbl.file_name,
                        visit_id=vid,
                        field_name=col,
                        raw_length=len(m),
                        redacted_evidence=red,
                        detail=f"原表 `{col}` 存有完整 18 位未脱敏身份证号明文（本报告展示时已二次打码为 `{red}`）。",
                    ))

                # 1c. 11-digit Phone number anywhere
                for m in RE_PHONE.findall(val):
                    red = _mask_phone(m)
                    add_finding(SecurityFinding(
                        finding_type="phone_leak",
                        tier="P0_PATIENT_VETO",
                        blocking=True,
                        standard_ref="GB/T 39725-2020 / GB/T 37964-2019 患者直接标识符",
                        table_file=tbl.file_name,
                        visit_id=vid,
                        field_name=col,
                        raw_length=len(m),
                        redacted_evidence=red,
                        detail=f"原表 `{col}` 存有完整 11 位未脱敏手机号明文（本报告展示时已二次打码为 `{red}`）。",
                    ))

                # 1d. Free-text clinical staff names, hospital quasi-identifiers & optional NER scan
                if col in free_text_cols or len(val) >= 30:
                    for role, name in RE_STAFF_NAME.findall(val):
                        if name not in _NON_NAME_WORDS:
                            red = _mask_name(name)
                            add_finding(
                                SecurityFinding(
                                    finding_type="staff_name_leak",
                                    tier="P1_STAFF_REMEDIATION",
                                    blocking=False,
                                    standard_ref="GB/T 39725-2020 医护人员标识脱敏",
                                    table_file=tbl.file_name,
                                    visit_id=vid,
                                    field_name=col,
                                    raw_length=len(name),
                                    redacted_evidence=f"{role}:{red}",
                                    detail=f"原表自由文本 `{col}` 残留完整未脱敏医护姓名（{role}，原长 {len(name)} 字；本报告二次打码为 `{red}`）。",
                                ),
                                dedup_key=("staff_name", tbl.file_name, vid, role, name),
                            )

                    for raw_hname in RE_HOSPITAL_NAME.findall(val):
                        hname = clean_hospital_mention(raw_hname)
                        if len(hname) < 4 or hname in GENERIC_HOSPITAL_PHRASES:
                            continue
                        hospital_mentions.add(hname)
                        add_finding(
                            SecurityFinding(
                                finding_type="hospital_quasi_id",
                                tier="P2_QUASI_ID_NOTICE",
                                blocking=False,
                                standard_ref="GB/T 37964-2019 准标识符(机构名称)",
                                table_file=tbl.file_name,
                                visit_id=vid,
                                field_name=col,
                                raw_length=len(hname),
                                redacted_evidence=hname,
                                detail=f"原表文本保留医疗机构名称准标识符 `{hname}`（重标识风险提示）。",
                            ),
                            dedup_key=("hospital", tbl.file_name, vid, hname),
                        )

                    # Optional pluggable NER hook
                    for ent in scanner.scan_text(val):
                        if ent.get("entity_type") == "PERSON" and ent.get("text"):
                            red = _mask_name(ent["text"])
                            add_finding(SecurityFinding(
                                finding_type="ner_person_leak",
                                tier="P0_PATIENT_VETO",
                                blocking=True,
                                standard_ref="GB/T 37964-2019 NER去标识化检测",
                                table_file=tbl.file_name,
                                visit_id=vid,
                                field_name=col,
                                raw_length=len(ent["text"]),
                                redacted_evidence=red,
                                detail=f"NER 插件 `{scanner.name}` 检出原表未脱敏人名实体（本报告二次打码为 `{red}`）。",
                            ))

    # 2. Cross-17-table patient_id (person_id) & visit_occurrence_id consistency check
    visit_to_persons: Dict[str, Dict[str, set]] = defaultdict(lambda: defaultdict(set))
    visit_to_occ: Dict[str, Dict[str, set]] = defaultdict(lambda: defaultdict(set))
    tables_with_person_id = 0
    tables_without_person_id = 0

    for tkey, tbl in tables.items():
        if not tbl.exists or not tbl.rows:
            continue
        tcfg = mapping_cfg["tables"][tkey]
        vkey = tcfg.get("visit_key", "")
        has_pid = "person_id" in tbl.unique_headers
        if has_pid:
            tables_with_person_id += 1
        else:
            tables_without_person_id += 1
        for r in tbl.rows:
            vid = r.get(vkey, "").strip()
            if not vid:
                continue
            pid = r.get("person_id", "").strip()
            oid = r.get("visit_occurrence_id", "").strip()
            if pid:
                visit_to_persons[vid][pid].add(tbl.file_name)
            if oid:
                visit_to_occ[vid][oid].add(tbl.file_name)

    person_id_checked = len(visit_to_persons)
    person_id_consistent = 0
    for vid, pid_map in visit_to_persons.items():
        if len(pid_map) == 1:
            person_id_consistent += 1
        else:
            detail_str = ", ".join(f"{p}({','.join(sorted(fs))})" for p, fs in pid_map.items())
            add_finding(SecurityFinding(
                finding_type="person_id_conflict",
                tier="P0_PATIENT_VETO",
                blocking=True,
                standard_ref="GB/T 37964-2019 / GB/T 42460 假名化标识一致性",
                table_file="跨表",
                visit_id=vid,
                field_name="person_id",
                raw_length=len(detail_str),
                redacted_evidence=detail_str,
                detail=f"同一就诊号 `{vid}` 在多表中映射到多个不同 `person_id`，存在串号或假名化映射不一致。",
            ))

    occ_checked = len(visit_to_occ)
    occ_consistent = sum(1 for m in visit_to_occ.values() if len(m) == 1)
    for vid, occ_map in visit_to_occ.items():
        if len(occ_map) > 1:
            detail_str = ", ".join(f"{o}({','.join(sorted(fs))})" for o, fs in occ_map.items())
            add_finding(SecurityFinding(
                finding_type="visit_occ_conflict",
                tier="P2_QUASI_ID_NOTICE",
                blocking=False,
                standard_ref="GB/T 36344-2018 跨表关联一致性（非隐私否决项）",
                table_file="跨表",
                visit_id=vid,
                field_name="visit_occurrence_id",
                raw_length=len(detail_str),
                redacted_evidence=detail_str,
                detail=f"同一就诊号 `{vid}` 对应多个 `visit_occurrence_id`（常见于门/住号段复用或 ETL 映射差异；属数据关联一致性提示，不触发隐私安全驳回）。",
            ))

    # 3. Relative time interval preservation check (detects un-synchronized date shifting)
    rel_time_checked = 0
    rel_time_passed = 0
    for tkey, text_col, date_col in [
        ("admission_note", "section_text", "note_date"),
        ("outpatient_emr", "section_text", "note_date"),
    ]:
        tbl = tables.get(tkey)
        if not tbl or not tbl.exists:
            continue
        for r in tbl.rows:
            txt = r.get(text_col, "")
            ndt = parse_dt(r.get(date_col, ""))
            if not txt or not ndt:
                continue
            for yrs_str, y_str, m_str in _RE_NARRATIVE_YEAR_AGO.findall(txt):
                rel_time_checked += 1
                yrs = int(yrs_str)
                ref_y = int(y_str)
                ref_m = min(max(int(m_str), 1), 12)
                actual_diff_yrs = (ndt.year + (ndt.month - 1) / 12.0) - (ref_y + (ref_m - 1) / 12.0)
                # Allow +-1.5 years tolerance for "X年余前" colloquial rounding
                if abs(actual_diff_yrs - yrs) <= 1.5:
                    rel_time_passed += 1
                else:
                    add_finding(SecurityFinding(
                        finding_type="relative_time_drift",
                        tier="P2_QUASI_ID_NOTICE",
                        blocking=False,
                        standard_ref="GB/T 37964-2019 日期偏移相对间隔保留",
                        table_file=tbl.file_name,
                        visit_id=r.get("visit_source_concept_id", ""),
                        field_name=f"{date_col} ↔ {text_col}",
                        raw_length=len(yrs_str),
                        redacted_evidence=f"文本'{yrs}年前({ref_y}-{ref_m:02d})' vs 记录日期 {ndt.date()}",
                        detail=f"病历正文提及的相对时间与记录日期实际跨度({actual_diff_yrs:.1f}年)存在明显偏差，疑似日期脱敏偏移未同步正文。",
                    ))

    # 4. Compute Tiered Veto Gate Decision (P0 Patient Hard Veto vs P1 Staff Remediation vs P2 Quasi-ID Notice)
    p0_findings = [f for f in findings if f.tier == "P0_PATIENT_VETO"]
    p1_findings = [f for f in findings if f.tier == "P1_STAFF_REMEDIATION"]
    p2_findings = [f for f in findings if f.tier == "P2_QUASI_ID_NOTICE"]
    decision = "REJECT" if p0_findings else "PASS"

    p0_summary: Dict[str, int] = defaultdict(int)
    for bf in p0_findings:
        p0_summary[bf.finding_type] += 1
    p1_summary: Dict[str, int] = defaultdict(int)
    for pf in p1_findings:
        p1_summary[pf.finding_type] += 1

    blocking_reasons = [f"{k}: {v} 处" for k, v in sorted(p0_summary.items())]
    p1_reasons = [f"{k}: {v} 处" for k, v in sorted(p1_summary.items())]

    # Bounded samples grouped by finding_type (legacy) and by (tier, finding_type) for accurate report display
    samples_by_type: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    counts_by_tier_and_type: Dict[str, int] = defaultdict(int)
    samples_by_tier_and_type: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    for f in findings:
        fd = f.to_dict()
        if len(samples_by_type[f.finding_type]) < top_n:
            samples_by_type[f.finding_type].append(fd)
        tt_key = f"{f.tier}|{f.finding_type}"
        counts_by_tier_and_type[tt_key] += 1
        if len(samples_by_tier_and_type[tt_key]) < top_n:
            samples_by_tier_and_type[tt_key].append(fd)

    return {
        "standard_refs": ["GB/T 39725-2020", "GB/T 37964-2019", "GB/T 42460-2023"],
        "decision": decision,
        "gate_action": "拦截（命中 P0 患者直接标识符/串号硬红线，禁止进入下游 RWE 审计，须先完成彻底脱敏）" if decision == "REJECT" else "放行（P0 患者直识硬红线通过；如存在 P1 医护标识项请按伦理批件要求决定是否限期脱敏）",
        "p0_patient_veto_count": len(p0_findings),
        "p1_staff_remediation_count": len(p1_findings),
        "p2_quasi_id_notice_count": len(p2_findings),
        "blocking_finding_count": len(p0_findings),
        "non_blocking_warning_count": len(p1_findings) + len(p2_findings),
        "blocking_reasons": blocking_reasons,
        "p1_remediation_reasons": p1_reasons,
        "ner_scanner": scanner.name,
        "checked_non_empty_cells": checked_cells,
        "cross_table_identity_consistency": {
            "tables_with_person_id": tables_with_person_id,
            "tables_without_person_id": tables_without_person_id,
            "visit_person_id_checked": person_id_checked,
            "visit_person_id_consistent": person_id_consistent,
            "visit_person_id_consistency_pct": round(person_id_consistent * 100.0 / person_id_checked, 2) if person_id_checked else None,
            "visit_occurrence_id_checked": occ_checked,
            "visit_occurrence_id_consistent": occ_consistent,
            "visit_occurrence_id_consistency_pct": round(occ_consistent * 100.0 / occ_checked, 2) if occ_checked else None,
        },
        "relative_time_preservation": {
            "narrative_anchors_checked": rel_time_checked,
            "narrative_anchors_consistent": rel_time_passed,
            "consistency_pct": round(rel_time_passed * 100.0 / rel_time_checked, 2) if rel_time_checked else None,
        },
        "hospital_quasi_identifiers_detected": sorted(hospital_mentions),
        "counts_by_type": dict(counts_by_type),
        "samples_by_type": dict(samples_by_type),
        "counts_by_tier_and_type": dict(counts_by_tier_and_type),
        "samples_by_tier_and_type": dict(samples_by_tier_and_type),
        "all_findings": [f.to_dict() for f in findings],
    }
